import { sha512 } from '@noble/hashes/sha2.js';
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  DOMAIN_WEBHOOK_V1,
  WEBHOOK_NONCE_BYTE_LENGTH,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcWebhookError } from '../errors.js';
import { encodeUtf8, randomBytes, toBase64Url, toBytes, toHex } from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import {
  deriveSigningPublicKey,
  normalizeSigningPublicKey,
  signWithDomainContext,
  verifyWithDomainContext,
  type SigningKeyPair,
} from './hybrid-sign.js';

const NONCE_HEX_REGEX = /^[0-9a-fA-F]{16,128}$/;

export interface SignWebhookOptions {
  /** Override Unix timestamp in seconds (defaults to current time) */
  timestampUnixSeconds?: number;
  /** Optional custom hex nonce (defaults to 16 CSPRNG bytes = 32 hex chars) */
  nonceHex?: string;
}

export interface SignedWebhookHeaders {
  /** Combined single-header representation: `v1,t=<ts>,n=<nonce>,kid=<kid>,sig=<b64url>` */
  headerValue: string;
  /** Base64URL-encoded 3,373-byte hybrid signature */
  signature: string;
  /** Unix timestamp in seconds bound into the signed transcript */
  timestamp: number;
  /** 32-char lowercase hex random nonce (16 bytes) */
  nonce: string;
  /** 16-char hex Key ID */
  kidHex: string;
  /** Ready-to-attach HTTP request headers */
  headers: {
    'x-pqc-webhook-signature': string;
    'x-pqc-webhook-timestamp': string;
    'x-pqc-webhook-nonce': string;
    'x-pqc-webhook-kid': string;
  };
}

export type WebhookSignatureInput =
  | string
  | SignedWebhookHeaders
  | Record<string, string | string[] | undefined>
  | {
      signature: string;
      timestamp: number | string;
      nonce: string;
    };

export interface VerifyWebhookOptions {
  /** Maximum allowed age / clock drift in seconds (default: `300` = 5 minutes) */
  toleranceSeconds?: number;
  /** Override current Unix timestamp in seconds */
  nowUnixSeconds?: number;
  /**
   * Optional idempotency / replay cache (e.g. Redis-backed or in-memory `Set<string>`).
   * If a verified `nonce` is already present in `seenNonces`, verification rejects as a replay!
   */
  seenNonces?: Set<string>;
}

function buildWebhookTranscript(
  timestamp: number,
  nonce: string,
  rawBody: Uint8Array | string
): Uint8Array {
  const bodyDigestHex = toHex(sha512(toBytes(rawBody)));
  return encodeUtf8(`v1:${timestamp}:${nonce.toLowerCase()}:${bodyDigestHex}`);
}

function parseCombinedHeaderString(headerValue: string): {
  timestamp: number;
  nonce: string;
  signature: string;
} | null {
  const parts = headerValue.split(',').map((s) => s.trim());
  if (parts[0] !== 'v1') {
    return null;
  }
  const kv = new Map<string, string>();
  for (let i = 1; i < parts.length; i++) {
    const eqIdx = parts[i]!.indexOf('=');
    if (eqIdx <= 0) {
      return null;
    }
    kv.set(parts[i]!.slice(0, eqIdx), parts[i]!.slice(eqIdx + 1));
  }
  const tStr = kv.get('t');
  const nonce = kv.get('n');
  const signature = kv.get('sig');
  if (!tStr || !/^\d+$/.test(tStr) || !nonce || !signature) {
    return null;
  }
  return {
    timestamp: Number(tStr),
    nonce,
    signature,
  };
}

function extractWebhookComponents(input: WebhookSignatureInput): {
  timestamp: number;
  nonce: string;
  signature: string;
} | null {
  if (typeof input === 'string') {
    return parseCombinedHeaderString(input);
  }
  if (typeof input !== 'object' || input === null) {
    return null;
  }

  if ('headerValue' in input && typeof input.headerValue === 'string') {
    return parseCombinedHeaderString(input.headerValue);
  }

  if (
    'signature' in input &&
    typeof input.signature === 'string' &&
    'nonce' in input &&
    typeof input.nonce === 'string' &&
    'timestamp' in input
  ) {
    const ts =
      typeof input.timestamp === 'number'
        ? input.timestamp
        : /^\d+$/.test(String(input.timestamp))
          ? Number(input.timestamp)
          : NaN;
    if (!Number.isInteger(ts)) {
      return null;
    }
    return {
      timestamp: ts,
      nonce: input.nonce,
      signature: input.signature,
    };
  }

  // Case-insensitive HTTP headers dictionary lookup
  const normalizedHeaders = new Map<string, string>();
  for (const [k, v] of Object.entries(input)) {
    const val = Array.isArray(v) ? v[0] : v;
    if (typeof val === 'string') {
      normalizedHeaders.set(k.toLowerCase(), val);
    }
  }

  const combined = normalizedHeaders.get('x-pqc-webhook-signature');
  if (combined && combined.startsWith('v1,')) {
    return parseCombinedHeaderString(combined);
  }

  const sig = combined ?? normalizedHeaders.get('x-pqc-signature');
  const tsRaw =
    normalizedHeaders.get('x-pqc-webhook-timestamp') ??
    normalizedHeaders.get('x-pqc-timestamp');
  const nonce =
    normalizedHeaders.get('x-pqc-webhook-nonce') ?? normalizedHeaders.get('x-pqc-nonce');

  if (!sig || !tsRaw || !/^\d+$/.test(tsRaw) || !nonce) {
    return null;
  }

  return {
    timestamp: Number(tsRaw),
    nonce,
    signature: sig,
  };
}

/**
 * Signs a raw webhook HTTP body with replay protection (`timestamp` + 16-byte CSPRNG `nonce`).
 *
 * Signed transcript: `v1:${timestamp}:${nonce}:${sha512(rawBody)}`
 * Domain separation context: `"pqc-vibe:webhook:v1"`
 */
export function signWebhookPayload(
  rawBody: Uint8Array | string,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>,
  options: SignWebhookOptions = {}
): SignedWebhookHeaders {
  const timestamp =
    options.timestampUnixSeconds !== undefined
      ? Math.floor(options.timestampUnixSeconds)
      : Math.floor(Date.now() / 1000);

  if (!Number.isInteger(timestamp) || timestamp < 0) {
    throw new PqcInvalidArgumentError('timestampUnixSeconds must be a non-negative integer');
  }

  const nonce = (options.nonceHex ?? toHex(randomBytes(WEBHOOK_NONCE_BYTE_LENGTH))).toLowerCase();
  if (!NONCE_HEX_REGEX.test(nonce)) {
    throw new PqcInvalidArgumentError(
      'nonceHex must be a hexadecimal string of at least 16 hex characters'
    );
  }

  const publicKey = deriveSigningPublicKey(secretKey);
  const kidHex = formatKeyId(computeKeyId(publicKey));

  const transcript = buildWebhookTranscript(timestamp, nonce, rawBody);
  const sigBytes = signWithDomainContext(transcript, secretKey, DOMAIN_WEBHOOK_V1);
  const signature = toBase64Url(sigBytes);
  const headerValue = `v1,t=${timestamp},n=${nonce},kid=${kidHex},sig=${signature}`;

  return {
    headerValue,
    signature,
    timestamp,
    nonce,
    kidHex,
    headers: {
      'x-pqc-webhook-signature': headerValue,
      'x-pqc-webhook-timestamp': String(timestamp),
      'x-pqc-webhook-nonce': nonce,
      'x-pqc-webhook-kid': kidHex,
    },
  };
}

/**
 * Verifies a signed webhook payload against tampering, replay windows, and cross-domain attacks.
 *
 * Enforces:
 * 1. Timestamp freshness window (`toleranceSeconds`, default `300` seconds).
 * 2. Hex nonce structure and optional replay-set deduplication (`seenNonces`).
 * 3. Strict AND-Verification of `Ed25519 + ML-DSA-65` over `v1:${timestamp}:${nonce}:${sha512(rawBody)}`
 *    under FIPS 204 context `"pqc-vibe:webhook:v1"`.
 */
export function verifyWebhookPayload(
  rawBody: Uint8Array | string,
  signatureOrHeaders: WebhookSignatureInput,
  publicKey: Uint8Array | string,
  options: VerifyWebhookOptions = {}
): boolean {
  const pkBytes = normalizeSigningPublicKey(publicKey);
  const tolerance = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  if (!Number.isFinite(tolerance) || tolerance < 0) {
    throw new PqcInvalidArgumentError('toleranceSeconds must be a non-negative number');
  }

  const extracted = extractWebhookComponents(signatureOrHeaders);
  if (!extracted) {
    return false;
  }

  const { timestamp, nonce, signature } = extracted;
  if (!NONCE_HEX_REGEX.test(nonce)) {
    return false;
  }

  const now =
    options.nowUnixSeconds !== undefined
      ? Math.floor(options.nowUnixSeconds)
      : Math.floor(Date.now() / 1000);

  if (Math.abs(now - timestamp) > tolerance) {
    return false;
  }

  const normalizedNonce = nonce.toLowerCase();
  if (options.seenNonces?.has(normalizedNonce)) {
    return false;
  }

  const transcript = buildWebhookTranscript(timestamp, normalizedNonce, rawBody);
  const isValid = verifyWithDomainContext(signature, transcript, pkBytes, DOMAIN_WEBHOOK_V1);

  if (!isValid) {
    return false;
  }

  // Record nonce ONLY after cryptographic verification succeeds to prevent unauthenticated cache flooding
  options.seenNonces?.add(normalizedNonce);
  return true;
}

/**
 * Exception-throwing variant of `verifyWebhookPayload` for HTTP route handlers.
 */
export function verifyWebhookPayloadOrThrow(
  rawBody: Uint8Array | string,
  signatureOrHeaders: WebhookSignatureInput,
  publicKey: Uint8Array | string,
  options: VerifyWebhookOptions = {}
): void {
  if (!verifyWebhookPayload(rawBody, signatureOrHeaders, publicKey, options)) {
    throw new PqcWebhookError();
  }
}

export const pqcWebhook = {
  signPayload: signWebhookPayload,
  verifyPayload: verifyWebhookPayload,
  verifyPayloadOrThrow: verifyWebhookPayloadOrThrow,
} as const;
