import { DEFAULT_LICENSE_PREFIX, DOMAIN_LICENSE_V1 } from '../constants.js';
import { PqcInvalidArgumentError, PqcLicenseError } from '../errors.js';
import {
  constantTimeStringEqual,
  decodeUtf8,
  encodeUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toHex,
} from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import {
  deriveSigningPublicKey,
  normalizeSigningPublicKey,
  signWithDomainContext,
  verifyWithDomainContext,
  type SigningKeyPair,
} from './hybrid-sign.js';

const PREFIX_REGEX = /^[A-Z0-9]{2,20}$/;
const CERT_HEADER = '-----BEGIN PQC LICENSE CERTIFICATE-----';
const CERT_FOOTER = '-----END PQC LICENSE CERTIFICATE-----';
const QR_URI_SCHEME = 'pqc-lic://v1/';

export interface GenerateLicenseParams {
  /** Product or SKU identifier (e.g. `"monoframe-pro"`, `"warranty-iphone17"`) */
  productId: string;
  /** Customer ID, account email hash, or invoice serial */
  customerId: string;
  /** Plan tier or entitlement level (e.g. `"pro"`, `"enterprise"`, `"2yr-warranty"`) */
  tier: string;
  /**
   * Expiration time as ISO-8601 UTC string, Unix timestamp in seconds, or `null` for perpetual licenses.
   */
  expiresAt: string | number | null;
  /** Maximum offline device activations allowed (`>= 1`, default: `1`) */
  maxActivations?: number;
  /** Custom uppercase alphanumeric key prefix (default: `"PQLIC"`) */
  prefix?: string;
  /** Optional custom entitlement features or warranty serial attributes */
  features?: Record<string, unknown>;
  /** Override issuance Unix timestamp in seconds */
  issuedAtUnixSeconds?: number;
}

export interface LicenseClaims {
  v: 'pqlic1';
  licenseId: string;
  kid: string;
  productId: string;
  customerId: string;
  tier: string;
  issuedAt: number;
  expiresAt: number | null;
  maxActivations: number;
  features?: Record<string, unknown>;
}

export interface GeneratedLicenseBundle {
  /** Compact license key string: `PREFIX-PayloadBase64Url.HybridSigBase64Url` */
  licenseKey: string;
  /** Copy-pasteable `.pqlic` offline license certificate file contents */
  certificatePem: string;
  /** Compact QR-code URI (`pqc-lic://v1/...`) for digital warranty invoices & gift vouchers */
  qrPayload: string;
  /** Structured claims embedded inside the license */
  claims: LicenseClaims;
}

export interface VerifyLicenseOptions {
  /** Require `claims.productId` to match this exact product ID */
  expectedProductId?: string;
  /** Require the key prefix (e.g. `"PQLIC"`) to match */
  expectedPrefix?: string;
  /** Override current Unix timestamp in seconds */
  nowUnixSeconds?: number;
}

function normalizeExpiresAt(expiresAt: string | number | null): number | null {
  if (expiresAt === null) {
    return null;
  }
  if (typeof expiresAt === 'number') {
    if (!Number.isFinite(expiresAt) || expiresAt <= 0) {
      throw new PqcInvalidArgumentError('expiresAt timestamp must be a positive Unix second value');
    }
    return Math.floor(expiresAt);
  }
  if (typeof expiresAt === 'string') {
    const ms = Date.parse(expiresAt);
    if (Number.isNaN(ms)) {
      throw new PqcInvalidArgumentError(`Invalid ISO-8601 expiresAt date string: "${expiresAt}"`);
    }
    return Math.floor(ms / 1000);
  }
  throw new PqcInvalidArgumentError('expiresAt must be an ISO string, Unix timestamp, or null');
}

function wrapLines(text: string, width: number = 72): string {
  const lines: string[] = [];
  for (let i = 0; i < text.length; i += width) {
    lines.push(text.slice(i, i + width));
  }
  return lines.join('\n');
}

function extractRawLicenseKey(input: string): string | null {
  const trimmed = input.trim();
  if (trimmed.startsWith(QR_URI_SCHEME)) {
    return trimmed.slice(QR_URI_SCHEME.length).trim();
  }
  if (trimmed.includes(CERT_HEADER) && trimmed.includes(CERT_FOOTER)) {
    const start = trimmed.indexOf(CERT_HEADER) + CERT_HEADER.length;
    const end = trimmed.indexOf(CERT_FOOTER);
    if (end <= start) {
      return null;
    }
    const innerLines = trimmed
      .slice(start, end)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.includes(':'));
    return innerLines.join('');
  }
  return trimmed;
}

/**
 * Generates an offline-verifiable quantum-safe SaaS license key, `.pqlic` certificate file,
 * and QR-ready digital warranty/voucher payload.
 *
 * Wire key format: `PREFIX-PayloadBase64Url.HybridSignatureBase64Url`
 * Domain separation context: `"pqc-vibe:license:v1"`
 */
export function generateLicense(
  params: GenerateLicenseParams,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>
): GeneratedLicenseBundle {
  if (!params || typeof params !== 'object') {
    throw new PqcInvalidArgumentError('License parameters object is required');
  }
  const prefix = (params.prefix ?? DEFAULT_LICENSE_PREFIX).toUpperCase();
  if (!PREFIX_REGEX.test(prefix)) {
    throw new PqcInvalidArgumentError(
      'License prefix must be 2..20 uppercase alphanumeric characters (A-Z, 0-9)'
    );
  }
  if (typeof params.productId !== 'string' || params.productId.trim().length === 0) {
    throw new PqcInvalidArgumentError('productId must be a non-empty string');
  }
  if (typeof params.customerId !== 'string' || params.customerId.trim().length === 0) {
    throw new PqcInvalidArgumentError('customerId must be a non-empty string');
  }
  if (typeof params.tier !== 'string' || params.tier.trim().length === 0) {
    throw new PqcInvalidArgumentError('tier must be a non-empty string');
  }

  const maxActivations = params.maxActivations ?? 1;
  if (!Number.isInteger(maxActivations) || maxActivations < 1) {
    throw new PqcInvalidArgumentError('maxActivations must be a positive integer >= 1');
  }

  const issuedAt =
    params.issuedAtUnixSeconds !== undefined
      ? Math.floor(params.issuedAtUnixSeconds)
      : Math.floor(Date.now() / 1000);
  const expiresAtUnix = normalizeExpiresAt(params.expiresAt);

  const publicKey = deriveSigningPublicKey(secretKey);
  const kidHex = formatKeyId(computeKeyId(publicKey));
  const licenseId = `lic_${toHex(randomBytes(12))}`;

  const claims: LicenseClaims = {
    v: 'pqlic1',
    licenseId,
    kid: kidHex,
    productId: params.productId.trim(),
    customerId: params.customerId.trim(),
    tier: params.tier.trim(),
    issuedAt,
    expiresAt: expiresAtUnix,
    maxActivations,
    ...(params.features !== undefined ? { features: params.features } : {}),
  };

  const payloadB64 = toBase64Url(encodeUtf8(JSON.stringify(claims)));
  const signedTranscript = `${prefix}-${payloadB64}`;
  const sigBytes = signWithDomainContext(signedTranscript, secretKey, DOMAIN_LICENSE_V1);
  const sigB64 = toBase64Url(sigBytes);

  const licenseKey = `${signedTranscript}.${sigB64}`;
  const qrPayload = `${QR_URI_SCHEME}${licenseKey}`;

  const expiryDisplay =
    expiresAtUnix === null ? 'PERPETUAL' : new Date(expiresAtUnix * 1000).toISOString();

  const certificatePem = [
    CERT_HEADER,
    `Product: ${claims.productId}`,
    `Customer: ${claims.customerId}`,
    `Tier: ${claims.tier}`,
    `Expires: ${expiryDisplay}`,
    `Key-ID: ${kidHex}`,
    '',
    wrapLines(licenseKey, 72),
    CERT_FOOTER,
  ].join('\n');

  return {
    licenseKey,
    certificatePem,
    qrPayload,
    claims,
  };
}

function internalVerifyLicense(
  licenseInput: string,
  publicKey: Uint8Array | string,
  options: VerifyLicenseOptions = {}
): { ok: true; claims: LicenseClaims; prefix: string } | { ok: false; reason: string } {
  const pkBytes = normalizeSigningPublicKey(publicKey);

  if (typeof licenseInput !== 'string' || licenseInput.trim().length === 0) {
    return { ok: false, reason: 'License input must be a non-empty string' };
  }

  const rawKey = extractRawLicenseKey(licenseInput);
  if (!rawKey) {
    return { ok: false, reason: 'Malformed license certificate block' };
  }

  const dotIdx = rawKey.indexOf('.');
  if (dotIdx <= 0 || dotIdx !== rawKey.lastIndexOf('.')) {
    return { ok: false, reason: 'Malformed license key structure' };
  }

  const prefixAndPayload = rawKey.slice(0, dotIdx);
  const sigB64 = rawKey.slice(dotIdx + 1);

  const dashIdx = prefixAndPayload.indexOf('-');
  if (dashIdx <= 0) {
    return { ok: false, reason: 'Missing license key prefix' };
  }

  const prefix = prefixAndPayload.slice(0, dashIdx);
  const payloadB64 = prefixAndPayload.slice(dashIdx + 1);

  if (!PREFIX_REGEX.test(prefix) || payloadB64.length === 0 || sigB64.length === 0) {
    return { ok: false, reason: 'Invalid license prefix or segment encoding' };
  }

  if (
    options.expectedPrefix !== undefined &&
    !constantTimeStringEqual(prefix, options.expectedPrefix.toUpperCase())
  ) {
    return { ok: false, reason: 'License prefix mismatch' };
  }

  // Verify hybrid Ed25519 + ML-DSA-65 signature BEFORE decoding JSON payload
  const sigValid = verifyWithDomainContext(
    sigB64,
    prefixAndPayload,
    pkBytes,
    DOMAIN_LICENSE_V1
  );
  if (!sigValid) {
    return { ok: false, reason: 'Hybrid license signature verification failed' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(decodeUtf8(fromBase64Url(payloadB64)));
  } catch {
    return { ok: false, reason: 'Invalid license payload JSON' };
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { ok: false, reason: 'Invalid license claims structure' };
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.v !== 'pqlic1') {
    return { ok: false, reason: 'Unsupported license version' };
  }

  const expectedKidHex = formatKeyId(computeKeyId(pkBytes));
  if (typeof obj.kid !== 'string' || !constantTimeStringEqual(obj.kid, expectedKidHex)) {
    return { ok: false, reason: 'License kid mismatch' };
  }

  if (
    typeof obj.productId !== 'string' ||
    typeof obj.customerId !== 'string' ||
    typeof obj.tier !== 'string' ||
    typeof obj.maxActivations !== 'number' ||
    obj.maxActivations < 1
  ) {
    return { ok: false, reason: 'Incomplete required license claims' };
  }

  if (
    options.expectedProductId !== undefined &&
    !constantTimeStringEqual(obj.productId, options.expectedProductId)
  ) {
    return { ok: false, reason: 'License productId mismatch' };
  }

  const now =
    options.nowUnixSeconds !== undefined
      ? Math.floor(options.nowUnixSeconds)
      : Math.floor(Date.now() / 1000);

  if (obj.expiresAt !== null) {
    if (typeof obj.expiresAt !== 'number' || !Number.isFinite(obj.expiresAt) || now > obj.expiresAt) {
      return { ok: false, reason: 'License has expired' };
    }
  }

  return {
    ok: true,
    prefix,
    claims: obj as unknown as LicenseClaims,
  };
}

/**
 * Verifies a license key (`PREFIX-Payload.Signature`), `.pqlic` certificate file, or `pqc-lic://` QR URI
 * completely offline using only the embedded 1,984-byte hybrid public key.
 *
 * Returns `LicenseClaims` when authentic and unexpired, or `false` otherwise.
 */
export function verifyLicense(
  licenseInput: string,
  publicKey: Uint8Array | string,
  options: VerifyLicenseOptions = {}
): LicenseClaims | false {
  const res = internalVerifyLicense(licenseInput, publicKey, options);
  return res.ok ? res.claims : false;
}

/**
 * Exception-throwing variant of `verifyLicense`.
 */
export function verifyLicenseOrThrow(
  licenseInput: string,
  publicKey: Uint8Array | string,
  options: VerifyLicenseOptions = {}
): LicenseClaims {
  const res = internalVerifyLicense(licenseInput, publicKey, options);
  if (!res.ok) {
    throw new PqcLicenseError(res.reason);
  }
  return res.claims;
}

export const pqcLicense = {
  generate: generateLicense,
  verify: verifyLicense,
  verifyOrThrow: verifyLicenseOrThrow,
} as const;
