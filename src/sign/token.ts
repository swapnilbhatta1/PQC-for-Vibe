import { DOMAIN_TOKEN_V1, PQT1_TOKEN_PREFIX } from '../constants.js';
import { PqcInvalidArgumentError, PqcTokenError } from '../errors.js';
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

export interface IssueTokenOptions {
  /**
   * Token lifetime in seconds (e.g. `3600`) or shorthand (`"30s"`, `"15m"`, `"1h"`, `"7d"`).
   * Defaults to `3600` (1 hour).
   */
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
  /** Override current Unix time in seconds (useful for deterministic testing) */
  nowUnixSeconds?: number;
}

export interface VerifyTokenOptions {
  /** Expected audience (`aud`) — fails verification if mismatched */
  audience?: string;
  /** Expected issuer (`iss`) — fails verification if mismatched */
  issuer?: string;
  /** Allowed clock skew in seconds (default: `0`) */
  clockSkewSeconds?: number;
  /** Override current Unix time in seconds */
  nowUnixSeconds?: number;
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

/**
 * Issues a compact stateless Post-Quantum Token:
 * `pqt1.<base64url_payload>.<base64url_hybrid_sig>`
 *
 * Eliminates JWT `"alg": "none"` and RSA/HMAC algorithm-confusion vulnerabilities by removing
 * user-controlled algorithm headers entirely and binding the `Ed25519 + ML-DSA-65` dual signature
 * to FIPS 204 context `"pqc-vibe:token:v1"`.
 */
export function issueToken<T extends Record<string, unknown>>(
  claims: T,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>,
  options: IssueTokenOptions = {}
): string {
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

  const publicKey = deriveSigningPublicKey(secretKey);
  const kidHex = formatKeyId(computeKeyId(publicKey));

  const payloadObject: Record<string, unknown> = {
    ...claims,
    v: PQT1_TOKEN_PREFIX,
    kid: kidHex,
    iat: now,
    exp: now + ttlSeconds,
    jti: options.tokenId ?? toHex(randomBytes(16)),
  };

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

  const payloadBase64Url = toBase64Url(encodeUtf8(JSON.stringify(payloadObject)));
  const signingInput = `${PQT1_TOKEN_PREFIX}.${payloadBase64Url}`;
  const hybridSignature = signWithDomainContext(signingInput, secretKey, DOMAIN_TOKEN_V1);

  return `${signingInput}.${toBase64Url(hybridSignature)}`;
}

function internalVerifyToken<T extends Record<string, unknown>>(
  token: string,
  publicKey: Uint8Array | string,
  options: VerifyTokenOptions = {}
): { ok: true; claims: VerifiedTokenClaims<T> } | { ok: false; reason: string; expired?: boolean } {
  // Validate publicKey upfront so programmer key-length errors surface immediately
  const pkBytes = normalizeSigningPublicKey(publicKey);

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

  // Cryptographic Doom Principle: verify hybrid Ed25519 + ML-DSA-65 signature BEFORE parsing JSON
  const signingInput = `${PQT1_TOKEN_PREFIX}.${payloadB64}`;
  const signatureValid = verifyWithDomainContext(
    signatureB64,
    signingInput,
    pkBytes,
    DOMAIN_TOKEN_V1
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
    return { ok: false, reason: 'Rejected forbidden alg:none field' };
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

/**
 * Verifies a `PQT1` hybrid-signed token and validates `exp`, `nbf`, `kid`, `iss`, and `aud`.
 *
 * Returns the strongly typed `VerifiedTokenClaims<T>` on success, or `false` if tampered,
 * expired, replayed from another domain context, or claim-mismatched.
 *
 * Returning literal `false` on failure prevents the JavaScript `{ valid: false }` truthiness footgun.
 */
export function verifyToken<T extends Record<string, unknown> = Record<string, unknown>>(
  token: string,
  publicKey: Uint8Array | string,
  options: VerifyTokenOptions = {}
): VerifiedTokenClaims<T> | false {
  const res = internalVerifyToken<T>(token, publicKey, options);
  return res.ok ? res.claims : false;
}

/**
 * Exception-throwing variant of `verifyToken` for Express / Fastify / Next.js auth middleware.
 * Throws `PqcTokenError` if verification or expiration checks fail.
 */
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

export const pqcToken = {
  issue: issueToken,
  verify: verifyToken,
  verifyOrThrow: verifyTokenOrThrow,
} as const;
