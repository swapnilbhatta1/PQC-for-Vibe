import { sha512 } from '@noble/hashes/sha2.js';
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  DOMAIN_WEBHOOK_V1,
  WEBHOOK_NONCE_BYTE_LENGTH,
  type SignatureSuiteId,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcWebhookError } from '../errors.js';
import type { CryptoPolicy } from '../policy/crypto-policy.js';
import { encodeUtf8, randomBytes, toBase64Url, toBytes, toHex } from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import {
  deriveSigningPublicKey,
  resolveSigningPublicKeyAndSuite,
  signWithDomainContext,
  verifyWithDomainContext,
  type SigningSecretKeyInput,
} from './hybrid-sign.js';

const NONCE_HEX_REGEX = /^[0-9a-fA-F]{16,128}$/;

export interface SignWebhookOptions {
  timestampUnixSeconds?: number;
  nonceHex?: string;
  suite?: SignatureSuiteId;
}

export interface SignedWebhookHeaders {
  headerValue: string;
  signature: string;
  timestamp: number;
  nonce: string;
  kidHex: string;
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
  toleranceSeconds?: number;
  nowUnixSeconds?: number;
  /** Optional additional per-application cache. The process cache always applies. */
  seenNonces?: Set<string>;
  policy?: Partial<CryptoPolicy>;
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

export function signWebhookPayload(
  rawBody: Uint8Array | string,
  secretKey: SigningSecretKeyInput,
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

  const publicKey = deriveSigningPublicKey(secretKey, options.suite);
  const { suiteSpec } = resolveSigningPublicKeyAndSuite(publicKey, options.suite);
  const kidHex = formatKeyId(computeKeyId(publicKey));

  const transcript = buildWebhookTranscript(timestamp, nonce, rawBody);
  const sigBytes = signWithDomainContext(
    transcript,
    secretKey,
    DOMAIN_WEBHOOK_V1,
    suiteSpec.id
  );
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

// Track only verified deliveries. Never evict an unexpired entry to make space.
const accepted = new Map<string, number>();
const MAX_LOCAL_NONCES = 50_000;
let sweepAt = 0;

function claimLocal(key: string, now: number, until: number): boolean {
  if (now >= sweepAt || accepted.size >= MAX_LOCAL_NONCES) {
    for (const [id, expiry] of accepted) if (expiry < now) accepted.delete(id);
    sweepAt = now + 30;
  }
  if ((accepted.get(key) ?? -1) >= now || accepted.size >= MAX_LOCAL_NONCES) return false;
  accepted.set(key, until);
  return true;
}

type VerifiedDelivery = { key: string; nonce: string; now: number; until: number };

function authenticateDelivery(
  rawBody: Uint8Array | string,
  signatureOrHeaders: WebhookSignatureInput,
  publicKey: Uint8Array | string,
  options: VerifyWebhookOptions = {}
): VerifiedDelivery | false {
  const { pkBytes, suiteSpec } = resolveSigningPublicKeyAndSuite(publicKey);
  const tolerance = options.toleranceSeconds ?? DEFAULT_WEBHOOK_TOLERANCE_SECONDS;

  if (!Number.isFinite(tolerance) || tolerance < 0) {
    throw new PqcInvalidArgumentError('toleranceSeconds must be a non-negative number');
  }

  // Always enforce policy upfront even if header is malformed so revoked keys/downgraded suites throw PqcPolicyViolationError deterministically
  const dummyCheck = verifyWithDomainContext(
    new Uint8Array(0),
    new Uint8Array(0),
    pkBytes,
    DOMAIN_WEBHOOK_V1,
    { suite: suiteSpec.id, policy: options.policy }
  );
  void dummyCheck;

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

  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(timestamp) || now < 0 || timestamp < 0 || Math.abs(now - timestamp) > tolerance) {
    return false;
  }

  const normalizedNonce = nonce.toLowerCase();
  if (options.seenNonces?.has(normalizedNonce)) {
    return false;
  }

  const transcript = buildWebhookTranscript(timestamp, normalizedNonce, rawBody);
  const isValid = verifyWithDomainContext(signature, transcript, pkBytes, DOMAIN_WEBHOOK_V1, {
    suite: suiteSpec.id,
    policy: options.policy,
  });

  if (!isValid) {
    return false;
  }

  return {
    key: formatKeyId(computeKeyId(pkBytes)) + ':' + normalizedNonce,
    nonce: normalizedNonce, now, until: Math.ceil(timestamp + tolerance),
  };
}

export function verifyWebhookPayload(
  rawBody: Uint8Array | string,
  signatureOrHeaders: WebhookSignatureInput,
  publicKey: Uint8Array | string,
  options: VerifyWebhookOptions = {}
): boolean {
  const delivery = authenticateDelivery(rawBody, signatureOrHeaders, publicKey, options);
  if (!delivery || !claimLocal(delivery.key, delivery.now, delivery.until)) return false;
  options.seenNonces?.add(delivery.nonce);
  return true;
}

/** Atomically insert the key only if absent and keep it for ttlSeconds. Store errors propagate. */
export type ClaimWebhookNonce = (key: string, ttlSeconds: number) => Promise<boolean>;

export async function verifyWebhookWithStore(
  body: Uint8Array | string,
  headers: WebhookSignatureInput,
  publicKey: Uint8Array | string,
  claim: ClaimWebhookNonce,
  options: Omit<VerifyWebhookOptions, 'seenNonces'> = {}
): Promise<boolean> {
  const delivery = authenticateDelivery(body, headers, publicKey, options);
  if (!delivery) return false;
  return (await claim(delivery.key, delivery.until - delivery.now + 1)) === true;
}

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
  verifyWithStore: verifyWebhookWithStore,
  verifyPayloadOrThrow: verifyWebhookPayloadOrThrow,
} as const;
