import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import {
  DOMAIN_SIGN_PREFIX_V1,
  ED25519_PUBLIC_KEY_BYTE_LENGTH,
  ED25519_SECRET_KEY_BYTE_LENGTH,
  ED25519_SIGNATURE_BYTE_LENGTH,
  HYBRID_SIGNATURE_BYTE_LENGTH,
  HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH,
  HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH,
  HYBRID_SIGN_SEED_BYTE_LENGTH,
  MAX_SIGNATURE_CONTEXT_BYTE_LENGTH,
  ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA65_SECRET_KEY_BYTE_LENGTH,
  ML_DSA65_SEED_BYTE_LENGTH,
} from '../constants.js';
import {
  PqcContextError,
  PqcInvalidArgumentError,
  PqcKeyLengthError,
} from '../errors.js';
import {
  concatBytes,
  encodeUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toBytes,
  zeroize,
} from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';

const ED25519_DOMAIN_PREAMBLE = encodeUtf8('PQC-VIBE-HYBRID-ED25519-CTX-V1:');

export interface SigningKeyPair {
  /** 1,984-byte combined public key: Ed25519 (32B) || ML-DSA-65 (1,952B) */
  publicKey: Uint8Array;
  /** 4,064-byte combined secret key: Ed25519 (32B) || ML-DSA-65 (4,032B) */
  secretKey: Uint8Array;
  /** Compact 64-byte dual seed (32B Ed25519 seed || 32B ML-DSA-65 seed) for secret managers */
  seed: Uint8Array;
  /** 8-byte Key Identifier: SHA-256(publicKey)[0..8] */
  kid: Uint8Array;
  /** 16-char hex representation of `kid` */
  kidHex: string;
  /** Base64URL-encoded 1,984-byte public key */
  publicKeyBase64Url: string;
  /** Base64URL-encoded 4,064-byte secret key */
  secretKeyBase64Url: string;
  /** Base64URL-encoded compact 64-byte seed */
  seedBase64Url: string;
}

export interface HybridSignOptions {
  /**
   * Custom purpose suffix appended to `"pqc-vibe:sign:v1:<purpose>"` for FIPS 204 domain separation.
   * Defaults to `"general"`.
   */
  purpose?: string;
}

export interface HybridVerifyOptions {
  /**
   * Must match the `purpose` supplied when signing. Defaults to `"general"`.
   */
  purpose?: string;
}

/**
 * Validates a FIPS 204 domain-separation context string (`1..255` UTF-8 bytes).
 */
export function validateContextString(context: string): Uint8Array {
  if (typeof context !== 'string' || context.trim().length === 0) {
    throw new PqcContextError('Domain separation context string must be non-empty');
  }
  const bytes = encodeUtf8(context);
  if (bytes.length > MAX_SIGNATURE_CONTEXT_BYTE_LENGTH) {
    throw new PqcContextError(
      `Domain separation context exceeds FIPS 204 maximum of ${MAX_SIGNATURE_CONTEXT_BYTE_LENGTH} bytes (got ${bytes.length})`
    );
  }
  return bytes;
}

/**
 * Builds the canonical length-prefixed Ed25519 signing transcript so the classical half
 * enforces the exact same domain separation as FIPS 204 ML-DSA-65 `context`:
 * `"PQC-VIBE-HYBRID-ED25519-CTX-V1:" || uint8(ctx.length) || ctx || msg`
 */
export function buildEd25519ContextualTranscript(
  messageBytes: Uint8Array,
  contextBytes: Uint8Array
): Uint8Array {
  const lenByte = new Uint8Array([contextBytes.length]);
  return concatBytes(ED25519_DOMAIN_PREAMBLE, lenByte, contextBytes, messageBytes);
}

/**
 * Normalizes a hybrid signing public key (`Uint8Array` or Base64URL string) and validates exact 1,984-byte length.
 */
export function normalizeSigningPublicKey(publicKey: Uint8Array | string): Uint8Array {
  const bytes = typeof publicKey === 'string' ? fromBase64Url(publicKey) : publicKey;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Signing publicKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'Hybrid Ed25519+ML-DSA-65 publicKey',
      HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
}

/**
 * Normalizes a hybrid signing secret key (`Uint8Array`, Base64URL string, or `SigningKeyPair`).
 * Accepts either the full 4,064-byte expanded secret key OR the compact 64-byte dual seed.
 */
export function normalizeSigningSecretKey(
  secretKeyInput: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>
): { edSecretKey: Uint8Array; mlDsaSecretKey: Uint8Array; ephemeralMlDsa: boolean } {
  const raw =
    typeof secretKeyInput === 'object' && !(secretKeyInput instanceof Uint8Array)
      ? secretKeyInput.secretKey
      : secretKeyInput;

  const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Signing secretKey must be a Uint8Array or Base64URL string');
  }

  if (bytes.length === HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH) {
    return {
      edSecretKey: bytes.subarray(0, ED25519_SECRET_KEY_BYTE_LENGTH),
      mlDsaSecretKey: bytes.subarray(
        ED25519_SECRET_KEY_BYTE_LENGTH,
        HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH
      ),
      ephemeralMlDsa: false,
    };
  }

  if (bytes.length === HYBRID_SIGN_SEED_BYTE_LENGTH) {
    const edSeed = bytes.subarray(0, ED25519_SECRET_KEY_BYTE_LENGTH);
    const pqSeed = bytes.subarray(ED25519_SECRET_KEY_BYTE_LENGTH, HYBRID_SIGN_SEED_BYTE_LENGTH);
    const { secretKey: mlDsaSecretKey } = ml_dsa65.keygen(pqSeed);
    return {
      edSecretKey: edSeed,
      mlDsaSecretKey,
      ephemeralMlDsa: true,
    };
  }

  throw new PqcKeyLengthError(
    'Hybrid Ed25519+ML-DSA-65 secretKey (or 64-byte dual seed)',
    HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH,
    bytes.length
  );
}

/**
 * Derives the 1,984-byte hybrid public key from a 4,064-byte secret key or 64-byte dual seed.
 */
export function deriveSigningPublicKey(
  secretKeyInput: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>
): Uint8Array {
  const { edSecretKey, mlDsaSecretKey, ephemeralMlDsa } =
    normalizeSigningSecretKey(secretKeyInput);
  try {
    const edPk = ed25519.getPublicKey(edSecretKey);
    const pqPk = ml_dsa65.getPublicKey(mlDsaSecretKey);
    return concatBytes(edPk, pqPk);
  } finally {
    if (ephemeralMlDsa) {
      zeroize(mlDsaSecretKey);
    }
  }
}

/**
 * Generates an `Ed25519 + ML-DSA-65` (FIPS 204 Category 3) hybrid signing keypair.
 *
 * - `publicKey`: 1,984 bytes (`32B Ed25519 || 1,952B ML-DSA-65`)
 * - `secretKey`: 4,064 bytes (`32B Ed25519 || 4,032B ML-DSA-65`)
 * - `seed`: 64 bytes (`32B Ed25519 seed || 32B ML-DSA-65 seed`)
 */
export function generateSigningKeyPair(seed?: Uint8Array): SigningKeyPair {
  let effectiveSeed: Uint8Array;
  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError('seed must be a Uint8Array');
    }
    if (seed.length !== HYBRID_SIGN_SEED_BYTE_LENGTH) {
      throw new PqcKeyLengthError('Hybrid signing seed', HYBRID_SIGN_SEED_BYTE_LENGTH, seed.length);
    }
    effectiveSeed = seed.slice();
  } else {
    effectiveSeed = randomBytes(HYBRID_SIGN_SEED_BYTE_LENGTH);
  }

  const edSeed = effectiveSeed.slice(0, ED25519_SECRET_KEY_BYTE_LENGTH);
  const pqSeed = effectiveSeed.slice(
    ED25519_SECRET_KEY_BYTE_LENGTH,
    ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SEED_BYTE_LENGTH
  );

  try {
    const edKeys = ed25519.keygen(edSeed);
    const pqKeys = ml_dsa65.keygen(pqSeed);

    const publicKey = concatBytes(edKeys.publicKey, pqKeys.publicKey);
    const secretKey = concatBytes(edKeys.secretKey, pqKeys.secretKey);
    const kid = computeKeyId(publicKey);

    return {
      publicKey,
      secretKey,
      seed: effectiveSeed,
      kid,
      kidHex: formatKeyId(kid),
      publicKeyBase64Url: toBase64Url(publicKey),
      secretKeyBase64Url: toBase64Url(secretKey),
      seedBase64Url: toBase64Url(effectiveSeed),
    };
  } finally {
    zeroize(pqSeed);
  }
}

/**
 * Low-level domain-separated dual signer used by `pqcSign`, `pqcToken`, `pqcWebhook`, and `pqcLicense`.
 * Always uses hedged CSPRNG randomness for ML-DSA-65 to mitigate fault-injection and side-channel attacks.
 */
export function signWithDomainContext(
  message: Uint8Array | string,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>,
  domainContext: string
): Uint8Array {
  const contextBytes = validateContextString(domainContext);
  const msgBytes = toBytes(message);
  const { edSecretKey, mlDsaSecretKey, ephemeralMlDsa } = normalizeSigningSecretKey(secretKey);
  const extraEntropy = randomBytes(ml_dsa65.lengths.signRand ?? 32);

  try {
    const edTranscript = buildEd25519ContextualTranscript(msgBytes, contextBytes);
    const edSig = ed25519.sign(edTranscript, edSecretKey);
    const pqSig = ml_dsa65.sign(msgBytes, mlDsaSecretKey, {
      context: contextBytes,
      extraEntropy,
    });
    return concatBytes(edSig, pqSig);
  } finally {
    zeroize(extraEntropy);
    if (ephemeralMlDsa) {
      zeroize(mlDsaSecretKey);
    }
  }
}

/**
 * Low-level Strict AND-Verifier for `Ed25519 + ML-DSA-65` dual signatures.
 *
 * Returns `true` IF AND ONLY IF:
 * 1. The signature is exactly 3,373 bytes (`64B Ed25519 || 3,309B ML-DSA-65`).
 * 2. Strict RFC 8032 / FIPS 186-5 `Ed25519.verify` succeeds over the contextual transcript.
 * 3. NIST FIPS 204 `ML-DSA-65.verify` succeeds with the exact `context` bytes.
 *
 * Never downgrades to single-algorithm verification.
 */
export function verifyWithDomainContext(
  signature: Uint8Array | string,
  message: Uint8Array | string,
  publicKey: Uint8Array | string,
  domainContext: string
): boolean {
  const contextBytes = validateContextString(domainContext);
  const pkBytes = normalizeSigningPublicKey(publicKey);
  const msgBytes = toBytes(message);

  let sigBytes: Uint8Array;
  try {
    sigBytes = typeof signature === 'string' ? fromBase64Url(signature) : signature;
  } catch {
    return false;
  }

  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== HYBRID_SIGNATURE_BYTE_LENGTH) {
    return false;
  }

  const edPk = pkBytes.subarray(0, ED25519_PUBLIC_KEY_BYTE_LENGTH);
  const pqPk = pkBytes.subarray(
    ED25519_PUBLIC_KEY_BYTE_LENGTH,
    ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA65_PUBLIC_KEY_BYTE_LENGTH
  );

  const edSig = sigBytes.subarray(0, ED25519_SIGNATURE_BYTE_LENGTH);
  const pqSig = sigBytes.subarray(ED25519_SIGNATURE_BYTE_LENGTH, HYBRID_SIGNATURE_BYTE_LENGTH);

  const edTranscript = buildEd25519ContextualTranscript(msgBytes, contextBytes);

  let edValid = false;
  let pqValid = false;

  try {
    edValid = ed25519.verify(edSig, edTranscript, edPk, { zip215: false });
  } catch {
    edValid = false;
  }

  try {
    pqValid = ml_dsa65.verify(pqSig, msgBytes, pqPk, { context: contextBytes });
  } catch {
    pqValid = false;
  }

  // Evaluate both halves without short-circuiting and require strict logical AND
  return Boolean(edValid && pqValid);
}

function buildPurposeContext(purpose: string = 'general'): string {
  if (typeof purpose !== 'string' || purpose.trim().length === 0) {
    throw new PqcContextError('Signature purpose must be a non-empty string');
  }
  return `${DOMAIN_SIGN_PREFIX_V1}${purpose.trim()}`;
}

/**
 * Flow 2 General Purpose Hybrid Signature (`pqc-vibe:sign:v1:<purpose>`).
 * Returns the 3,373-byte `Ed25519 + ML-DSA-65` dual signature.
 */
export function hybridSign(
  message: Uint8Array | string,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>,
  options: HybridSignOptions = {}
): Uint8Array {
  const domainContext = buildPurposeContext(options.purpose);
  return signWithDomainContext(message, secretKey, domainContext);
}

/**
 * Base64URL-encoded convenience wrapper around `hybridSign`.
 */
export function hybridSignBase64Url(
  message: Uint8Array | string,
  secretKey: Uint8Array | string | Pick<SigningKeyPair, 'secretKey'>,
  options: HybridSignOptions = {}
): string {
  return toBase64Url(hybridSign(message, secretKey, options));
}

/**
 * Flow 2 General Purpose Hybrid Signature Verification (`pqc-vibe:sign:v1:<purpose>`).
 * Enforces Strict AND-Verification across both Ed25519 and ML-DSA-65.
 */
export function hybridVerify(
  signature: Uint8Array | string,
  message: Uint8Array | string,
  publicKey: Uint8Array | string,
  options: HybridVerifyOptions = {}
): boolean {
  const domainContext = buildPurposeContext(options.purpose);
  return verifyWithDomainContext(signature, message, publicKey, domainContext);
}

export const pqcSign = {
  generateKeyPair: generateSigningKeyPair,
  derivePublicKey: deriveSigningPublicKey,
  sign: hybridSign,
  signBase64Url: hybridSignBase64Url,
  verify: hybridVerify,
} as const;
