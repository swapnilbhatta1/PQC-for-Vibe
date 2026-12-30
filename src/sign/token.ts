import {
  DOMAIN_TOKEN_V1,
  PQT1_TOKEN_PREFIX,
  type SignatureSuiteId,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcTokenError } from '../errors.js';
import type { KeyProvider } from '../keys/provider.js';
import type { CryptoPolicy } from '../policy/crypto-policy.js';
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
  resolveSigningPublicKeyAndSuite,
  signWithDomainContext,
  validateContextString,
  verifyWithDomainContext,
  type SigningSecretKeyInput,
} from './hybrid-sign.js';

export interface IssueTokenOptions {
  /** Token lifetime in seconds (e.g. `3600`) or shorthand (`"30s"`, `"15m"`, `"1h"`, `"7d"`). Defaults to `3600`. */
  expiresIn?: number | string;
  /** Expected audience (`aud`) claim */
  audience?: string;
  /** Token issuer (`iss`) claim */
  issuer?: string;
  /** Subject (`sub`) claim */
  subject?: string;
  /** Not-before (`nbf`) Unix timestamp in seconds */
  notBeforeUnix?: number;
  /** Unique token ID (`jti`); generated via 16 CSPRNG bytes if omitted */
  tokenId?: string;
  /** Override current Unix time in seconds */
  nowUnixSeconds?: number;
  /** Optional Hybrid Signature suite (`'ed25519-ml-dsa-44'`, `'ed25519-ml-dsa-65'`, `'p256-ml-dsa-65'`, `'ed25519-ml-dsa-87'`) */
  suite?: SignatureSuiteId;
}

export interface VerifyTokenOptions {
  /** Expected audience (`aud`) */
  audience?: string;
  /** Expected issuer (`iss`) */
  issuer?: string;
  /** Allowed clock skew in seconds (default: `0`) */
  clockSkewSeconds?: number;
  /** Override current Unix time in seconds */
  nowUnixSeconds?: number;
  /** Optional downgrade-resistant `CryptoPolicy` */
  policy?: Partial<CryptoPolicy>;
}

export interface StandardTokenClaims {
  /** Fixed token protocol version (`"pqt1"`) */
  v: 'pqt1';
  /** 16-char hex Key ID of the hybrid signing key */
  kid: string;
  /** Issued-at Unix timestamp in seconds */
  iat: number;
  /** Expiration Unix timestamp in seconds */
  exp: number;
  /** Unique token identifier */
  jti: string;
  /** Optional hybrid suite tag when non-default suite is selected */
  suite?: SignatureSuiteId;
  /** Optional issuer */
  iss?: string;
  /** Optional audience */
  aud?: string;
  /** Optional subject */
  sub?: string;
  /** Optional not-before Unix timestamp in seconds */
  nbf?: number;
}

export type VerifiedTokenClaims<T extends Record<string, unknown> = Record<string, unknown>> =
  StandardTokenClaims & T;

function parseDurationSeconds(expiresIn: number | string | undefined): number {
  if (expiresIn === undefined) {
    return 3600;
  }
  if (typeof expiresIn === 'number') {
    if (!Number.isFinite(expiresIn) || expiresIn <= 0) {
      throw new PqcInvalidArgumentError('expiresIn must be a positive number of seconds');
    }
    return Math.floor(expiresIn);
  }
  if (typeof expiresIn === 'string') {
    const match = /^(\d+)\s*(s|m|h|d)$/i.exec(expiresIn.trim());
    if (!match) {
      throw new PqcInvalidArgumentError(
        `Invalid expiresIn format "${expiresIn}" (expected e.g. 3600, "15m", "1h", "7d")`
      );
    }
    const value = Number(match[1]);
    const unit = match[2]!.toLowerCase();
    const multiplier =
      unit === 's' ? 1 : unit === 'm' ? 60 : unit === 'h' ? 3600 : 86400;
    const total = value * multiplier;
    if (total <= 0) {
      throw new PqcInvalidArgumentError('expiresIn duration must be positive');
    }
    return total;
  }
  throw new PqcInvalidArgumentError('Invalid expiresIn option');
}

function buildTokenPayloadObject<T extends Record<string, unknown>>(
  claims: T,
  kidHex: string,
  options: IssueTokenOptions
): Record<string, unknown> {
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) {
    throw new PqcInvalidArgumentError('Token claims must be a plain JSON object');
  }
  if ('alg' in claims && String((claims as Record<string, unknown>).alg).toLowerCase() === 'none') {
    throw new PqcInvalidArgumentError('Forbidden unsecured algorithm claim in PQT1 token');
  }

  const now =
    options.nowUnixSeconds !== undefined
      ? Math.floor(options.nowUnixSeconds)
      : Math.floor(Date.now() / 1000);
  const ttlSeconds = parseDurationSeconds(options.expiresIn);

  const payloadObject: Record<string, unknown> = {
    ...claims,
    v: PQT1_TOKEN_PREFIX,
    kid: kidHex,
    iat: now,
    exp: now + ttlSeconds,
    jti: options.tokenId ?? toHex(randomBytes(16)),
  };

  if (options.suite !== undefined && options.suite !== 'ed25519-ml-dsa-65') {
    payloadObject.suite = options.suite;
  }
  if (options.issuer !== undefined) {
    payloadObject.iss = options.issuer;
  }
  if (options.audience !== undefined) {
    payloadObject.aud = options.audience;
  }
  if (options.subject !== undefined) {
    payloadObject.sub = options.subject;
  }
  if (options.notBeforeUnix !== undefined) {
    payloadObject.nbf = Math.floor(options.notBeforeUnix);
  }
  return payloadObject;
}

/**
 * Issues a compact stateless Post-Quantum Token:
 * `pqt1.<base64url_payload>.<base64url_hybrid_sig>`
 */
export function issueToken<T extends Record<string, unknown>>(
  claims: T,
  secretKey: SigningSecretKeyInput,
  options: IssueTokenOptions = {}
): string {
  const publicKey = deriveSigningPublicKey(secretKey, options.suite);
  const { suiteSpec } = resolveSigningPublicKeyAndSuite(publicKey, options.suite);
  const kidHex = formatKeyId(computeKeyId(publicKey));

  const payloadObject = buildTokenPayloadObject(claims, kidHex, {
    ...options,
    suite: suiteSpec.id,
  });

  const payloadBase64Url = toBase64Url(encodeUtf8(JSON.stringify(payloadObject)));
  const signingInput = `${PQT1_TOKEN_PREFIX}.${payloadBase64Url}`;
  const hybridSignature = signWithDomainContext(
    signingInput,
    secretKey,
    DOMAIN_TOKEN_V1,
    suiteSpec.id
  );

  return `${signingInput}.${toBase64Url(hybridSignature)}`;
}

/**
 * Issues a `PQT1` token asynchronously via a `KeyProvider` (e.g., `InMemoryKeyRingProvider`, `FileKeyRingProvider`, or KMS adapter).
 */
export async function issueTokenWithProvider<T extends Record<string, unknown>>(
  claims: T,
  provider: KeyProvider,
  options: Omit<IssueTokenOptions, 'suite'> = {}
): Promise<string> {
  const keys = await provider.listKeys();
  const activeSignKey = keys.find(
    (k) =>
      k.status === 'active' &&
      (k.suite.includes('ml-dsa') || k.suite.startsWith('ed25519') || k.suite.startsWith('p256'))
  );
  if (!activeSignKey) {
    throw new PqcInvalidArgumentError('KeyProvider has no active signing key');
  }

  const payloadObject = buildTokenPayloadObject(claims, activeSignKey.kid, {
    ...options,
    suite: activeSignKey.suite as SignatureSuiteId,
  });
  const payloadBase64Url = toBase64Url(encodeUtf8(JSON.stringify(payloadObject)));
  const signingInput = `${PQT1_TOKEN_PREFIX}.${payloadBase64Url}`;
  const contextBytes = validateContextString(DOMAIN_TOKEN_V1);

  const { signature, kid } = await provider.signWithActiveKey(
    encodeUtf8(signingInput),
    contextBytes
  );
  if (kid !== activeSignKey.kid) throw new PqcInvalidArgumentError('Signing key changed. Retry issuance.');
  return `${signingInput}.${toBase64Url(signature)}`;
}

function internalVerifyToken<T extends Record<string, unknown>>(
  token: string,
  publicKey: Uint8Array | string,
  options: VerifyTokenOptions = {}
): { ok: true; claims: VerifiedTokenClaims<T> } | { ok: false; reason: string; expired?: boolean } {
  const { pkBytes, suiteSpec } = resolveSigningPublicKeyAndSuite(publicKey);

  if (typeof token !== 'string' || token.length === 0) {
    return { ok: false, reason: 'Token must be a non-empty string' };
  }

  const segments = token.split('.');
  if (segments.length !== 3) {
    return { ok: false, reason: 'Malformed PQT1 token structure' };
  }

  const [prefix, payloadB64, signatureB64] = segments as [string, string, string];
  if (prefix !== PQT1_TOKEN_PREFIX || payloadB64.length === 0 || signatureB64.length === 0) {
    return { ok: false, reason: 'Unsupported token version prefix' };
  }

  // Cryptographic Doom Principle: enforce CryptoPolicy & verify hybrid signature BEFORE parsing JSON
  const signingInput = `${PQT1_TOKEN_PREFIX}.${payloadB64}`;
  const signatureValid = verifyWithDomainContext(
    signatureB64,
    signingInput,
    pkBytes,
    DOMAIN_TOKEN_V1,
    { suite: suiteSpec.id, policy: options.policy }
  );
  if (!signatureValid) {
    return { ok: false, reason: 'Hybrid signature verification failed' };
  }

  let parsed: unknown;
  try {
    const jsonStr = decodeUtf8(fromBase64Url(payloadB64));
    parsed = JSON.parse(jsonStr);
  } catch {
    return { ok: false, reason: 'Invalid token JSON payload' };
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return { ok: false, reason: 'Token payload must be a JSON object' };
  }

  const obj = parsed as Record<string, unknown>;
  if (obj.v !== PQT1_TOKEN_PREFIX) {
    return { ok: false, reason: 'Mismatched payload protocol version' };
  }
  if ('alg' in obj && String(obj.alg).toLowerCase() === 'none') {
    return { ok: false, reason: 'Rejected forbidden unsecured algorithm field' };
  }
  if (obj.suite !== undefined && obj.suite !== suiteSpec.id) {
    return { ok: false, reason: 'Token payload suite does not match verification key suite' };
  }

  const expectedKidHex = formatKeyId(computeKeyId(pkBytes));
  if (typeof obj.kid !== 'string' || !constantTimeStringEqual(obj.kid, expectedKidHex)) {
    return { ok: false, reason: 'Token kid does not match verification public key' };
  }

  const now =
    options.nowUnixSeconds !== undefined
      ? Math.floor(options.nowUnixSeconds)
      : Math.floor(Date.now() / 1000);
  const skew = Math.max(0, Math.floor(options.clockSkewSeconds ?? 0));

  if (typeof obj.exp !== 'number' || !Number.isFinite(obj.exp)) {
    return { ok: false, reason: 'Missing or invalid exp claim' };
  }
  if (now > obj.exp + skew) {
    return { ok: false, reason: 'Token has expired', expired: true };
  }

  if (obj.nbf !== undefined) {
    if (typeof obj.nbf !== 'number' || !Number.isFinite(obj.nbf) || now + skew < obj.nbf) {
      return { ok: false, reason: 'Token is not active yet (nbf)' };
    }
  }

  if (options.issuer !== undefined) {
    if (typeof obj.iss !== 'string' || !constantTimeStringEqual(obj.iss, options.issuer)) {
      return { ok: false, reason: 'Token issuer (iss) mismatch' };
    }
  }

  if (options.audience !== undefined) {
    if (typeof obj.aud !== 'string' || !constantTimeStringEqual(obj.aud, options.audience)) {
      return { ok: false, reason: 'Token audience (aud) mismatch' };
    }
  }

  return { ok: true, claims: obj as VerifiedTokenClaims<T> };
}

export function verifyToken<T extends Record<string, unknown> = Record<string, unknown>>(
  token: string,
  publicKey: Uint8Array | string,
  options: VerifyTokenOptions = {}
): VerifiedTokenClaims<T> | false {
  const res = internalVerifyToken<T>(token, publicKey, options);
  return res.ok ? res.claims : false;
}

export function verifyTokenOrThrow<T extends Record<string, unknown> = Record<string, unknown>>(
  token: string,
  publicKey: Uint8Array | string,
  options: VerifyTokenOptions = {}
): VerifiedTokenClaims<T> {
  const res = internalVerifyToken<T>(token, publicKey, options);
  if (!res.ok) {
    throw new PqcTokenError(
      res.reason,
      res.expired ? 'PQC_TOKEN_EXPIRED' : 'PQC_TOKEN_INVALID'
    );
  }
  return res.claims;
}

/**
 * Verifies a `PQT1` token against a multi-key `KeyProvider` (supporting active + `verify_only` rotated keys
 * and rejecting `revoked` keys via `PqcPolicyViolationError`).
 */
export async function verifyTokenWithProvider<
  T extends Record<string, unknown> = Record<string, unknown>,
>(
  token: string,
  provider: KeyProvider,
  options: VerifyTokenOptions = {}
): Promise<VerifiedTokenClaims<T> | false> {
  if (typeof token !== 'string') {
    return false;
  }
  const segments = token.split('.');
  if (segments.length !== 3 || segments[0] !== PQT1_TOKEN_PREFIX) {
    return false;
  }
  // Peek only the 16-hex-char `kid` routing identifier to fetch the trusted verification key from KeyProvider;
  // full signature verification still runs over raw segments BEFORE claims are trusted!
  let candidateKid: string | null = null;
  try {
    const rawJson = decodeUtf8(fromBase64Url(segments[1]!));
    const parsed = JSON.parse(rawJson) as Record<string, unknown>;
    if (typeof parsed?.kid === 'string' && /^[0-9a-f]{16}$/i.test(parsed.kid)) {
      candidateKid = parsed.kid.toLowerCase();
    }
  } catch {
    return false;
  }
  if (!candidateKid) {
    return false;
  }
  const keyEntry = await provider.getVerificationPublicKey(candidateKid);
  if (!keyEntry) {
    return false;
  }
  return verifyToken<T>(token, keyEntry.publicKey, options);
}

export const pqcToken = {
  issue: issueToken,
  issueWithProvider: issueTokenWithProvider,
  verify: verifyToken,
  verifyOrThrow: verifyTokenOrThrow,
  verifyWithProvider: verifyTokenWithProvider,
} as const;
