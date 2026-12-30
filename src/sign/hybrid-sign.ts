import { protectKeyPair } from '../keys/handle.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { p256 } from '@noble/curves/nist.js';
import { shake256 } from '@noble/hashes/sha3.js';
import { ml_dsa44, ml_dsa65, ml_dsa87, type DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  DOMAIN_SIGN_PREFIX_V1,
  ED25519_PUBLIC_KEY_BYTE_LENGTH,
  ED25519_SECRET_KEY_BYTE_LENGTH,
  ED25519_SIGNATURE_BYTE_LENGTH,
  HYBRID_SIGN_SEED_BYTE_LENGTH,
  MAX_SIGNATURE_CONTEXT_BYTE_LENGTH,
  ML_DSA44_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA44_SECRET_KEY_BYTE_LENGTH,
  ML_DSA44_SIGNATURE_BYTE_LENGTH,
  ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA65_SECRET_KEY_BYTE_LENGTH,
  ML_DSA65_SEED_BYTE_LENGTH,
  ML_DSA65_SIGNATURE_BYTE_LENGTH,
  ML_DSA87_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA87_SECRET_KEY_BYTE_LENGTH,
  ML_DSA87_SIGNATURE_BYTE_LENGTH,
  P256_COMPRESSED_PUBLIC_KEY_BYTE_LENGTH,
  P256_SECRET_KEY_BYTE_LENGTH,
  P256_SIGNATURE_BYTE_LENGTH,
  PQPK1_PUBLIC_KEY_PREFIX,
  SIG_ALG_ID_ED25519_MLDSA44,
  SIG_ALG_ID_ED25519_MLDSA65,
  SIG_ALG_ID_ED25519_MLDSA87,
  SIG_ALG_ID_P256_MLDSA65,
  type NistSecurityLevel,
  type SignatureSuiteId,
} from '../constants.js';
import { assertSupportedDsaVariant } from '../core/dsa.js';
import {
  PqcContextError,
  PqcInvalidArgumentError,
  PqcKeyLengthError,
} from '../errors.js';
import { isSecretKeyHandle, SecretKeyHandle } from '../keys/handle.js';
import {
  enforceSignatureSuitePolicy,
  type CryptoPolicy,
} from '../policy/crypto-policy.js';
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
const P256_DOMAIN_PREAMBLE = encodeUtf8('PQC-VIBE-HYBRID-ECDSA-P256-CTX-V1:');

export interface HybridSignatureSuiteSpec {
  readonly id: SignatureSuiteId;
  readonly sigAlgId: number;
  readonly nistLevel: NistSecurityLevel;
  readonly isHybrid: true;
  readonly classicalAlg: 'ed25519' | 'ecdsa-p256-sha256';
  readonly classicalPublicKeyBytes: number;
  readonly classicalSecretKeyBytes: number;
  readonly classicalSignatureBytes: number;
  readonly mlDsaPublicKeyBytes: number;
  readonly mlDsaSecretKeyBytes: number;
  readonly mlDsaSignatureBytes: number;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly seedBytes: 64;
  readonly signatureBytes: number;
  readonly mlDsaImpl: DSA;
}

export const HYBRID_SIGNATURE_SUITES: Readonly<
  Record<SignatureSuiteId, HybridSignatureSuiteSpec>
> = {
  'ed25519-ml-dsa-44': {
    id: 'ed25519-ml-dsa-44',
    sigAlgId: SIG_ALG_ID_ED25519_MLDSA44,
    nistLevel: 2,
    isHybrid: true,
    classicalAlg: 'ed25519',
    classicalPublicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH,
    classicalSecretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH,
    classicalSignatureBytes: ED25519_SIGNATURE_BYTE_LENGTH,
    mlDsaPublicKeyBytes: ML_DSA44_PUBLIC_KEY_BYTE_LENGTH,
    mlDsaSecretKeyBytes: ML_DSA44_SECRET_KEY_BYTE_LENGTH,
    mlDsaSignatureBytes: ML_DSA44_SIGNATURE_BYTE_LENGTH,
    publicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA44_PUBLIC_KEY_BYTE_LENGTH, // 1344
    secretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA44_SECRET_KEY_BYTE_LENGTH, // 2592
    seedBytes: 64,
    signatureBytes: ED25519_SIGNATURE_BYTE_LENGTH + ML_DSA44_SIGNATURE_BYTE_LENGTH, // 2484
    mlDsaImpl: ml_dsa44,
  },
  'ed25519-ml-dsa-65': {
    id: 'ed25519-ml-dsa-65',
    sigAlgId: SIG_ALG_ID_ED25519_MLDSA65,
    nistLevel: 3,
    isHybrid: true,
    classicalAlg: 'ed25519',
    classicalPublicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH,
    classicalSecretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH,
    classicalSignatureBytes: ED25519_SIGNATURE_BYTE_LENGTH,
    mlDsaPublicKeyBytes: ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
    mlDsaSecretKeyBytes: ML_DSA65_SECRET_KEY_BYTE_LENGTH,
    mlDsaSignatureBytes: ML_DSA65_SIGNATURE_BYTE_LENGTH,
    publicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA65_PUBLIC_KEY_BYTE_LENGTH, // 1984
    secretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SECRET_KEY_BYTE_LENGTH, // 4064
    seedBytes: 64,
    signatureBytes: ED25519_SIGNATURE_BYTE_LENGTH + ML_DSA65_SIGNATURE_BYTE_LENGTH, // 3373
    mlDsaImpl: ml_dsa65,
  },
  'p256-ml-dsa-65': {
    id: 'p256-ml-dsa-65',
    sigAlgId: SIG_ALG_ID_P256_MLDSA65,
    nistLevel: 3,
    isHybrid: true,
    classicalAlg: 'ecdsa-p256-sha256',
    classicalPublicKeyBytes: P256_COMPRESSED_PUBLIC_KEY_BYTE_LENGTH,
    classicalSecretKeyBytes: P256_SECRET_KEY_BYTE_LENGTH,
    classicalSignatureBytes: P256_SIGNATURE_BYTE_LENGTH,
    mlDsaPublicKeyBytes: ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
    mlDsaSecretKeyBytes: ML_DSA65_SECRET_KEY_BYTE_LENGTH,
    mlDsaSignatureBytes: ML_DSA65_SIGNATURE_BYTE_LENGTH,
    publicKeyBytes: P256_COMPRESSED_PUBLIC_KEY_BYTE_LENGTH + ML_DSA65_PUBLIC_KEY_BYTE_LENGTH, // 1985
    secretKeyBytes: P256_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SECRET_KEY_BYTE_LENGTH, // 4064
    seedBytes: 64,
    signatureBytes: P256_SIGNATURE_BYTE_LENGTH + ML_DSA65_SIGNATURE_BYTE_LENGTH, // 3373
    mlDsaImpl: ml_dsa65,
  },
  'ed25519-ml-dsa-87': {
    id: 'ed25519-ml-dsa-87',
    sigAlgId: SIG_ALG_ID_ED25519_MLDSA87,
    nistLevel: 5,
    isHybrid: true,
    classicalAlg: 'ed25519',
    classicalPublicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH,
    classicalSecretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH,
    classicalSignatureBytes: ED25519_SIGNATURE_BYTE_LENGTH,
    mlDsaPublicKeyBytes: ML_DSA87_PUBLIC_KEY_BYTE_LENGTH,
    mlDsaSecretKeyBytes: ML_DSA87_SECRET_KEY_BYTE_LENGTH,
    mlDsaSignatureBytes: ML_DSA87_SIGNATURE_BYTE_LENGTH,
    publicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA87_PUBLIC_KEY_BYTE_LENGTH, // 2624
    secretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA87_SECRET_KEY_BYTE_LENGTH, // 4928
    seedBytes: 64,
    signatureBytes: ED25519_SIGNATURE_BYTE_LENGTH + ML_DSA87_SIGNATURE_BYTE_LENGTH, // 4691
    mlDsaImpl: ml_dsa87,
  },
} as const;

const SUITE_BY_PUBLIC_KEY_LEN = new Map<number, HybridSignatureSuiteSpec>(
  Object.values(HYBRID_SIGNATURE_SUITES).map((s) => [s.publicKeyBytes, s])
);

export function getHybridSignatureSuite(suiteId: SignatureSuiteId | string): HybridSignatureSuiteSpec {
  const normalized = String(suiteId).toLowerCase();
  if (normalized.includes('falcon') || normalized.includes('fn-dsa')) {
    assertSupportedDsaVariant(normalized);
  }
  const spec = HYBRID_SIGNATURE_SUITES[normalized as SignatureSuiteId];
  if (!spec) {
    throw new PqcInvalidArgumentError(`Unknown Hybrid Signature suite: "${suiteId}"`);
  }
  return spec;
}

export interface SigningKeyPair {
  /** Suite identifier (defaults to `'ed25519-ml-dsa-65'`) */
  suite: SignatureSuiteId;
  /** NIST Post-Quantum Security Level (`2 | 3 | 5`) */
  nistLevel: NistSecurityLevel;
  /** Combined public key (`1,344` / `1,984` / `1,985` / `2,624` bytes) */
  publicKey: Uint8Array;
  /** Combined expanded secret key (`2,592` / `4,064` / `4,928` bytes) */
  secretKey: Uint8Array;
  /** Compact 64-byte dual seed (`32B classical seed || 32B ML-DSA seed`) */
  seed: Uint8Array;
  /** Redacted handle wrapping the secret key to prevent accidental logging leaks */
  secretKeyHandle: SecretKeyHandle;
  /** 8-byte Key Identifier: SHA-256(publicKey)[0..8] */
  kid: Uint8Array;
  /** 16-char hex representation of `kid` */
  kidHex: string;
  /** Base64URL-encoded combined public key */
  publicKeyBase64Url: string;
  /** Prefixed `pqpk1$<base64url>` public key representation */
  prefixedPublicKey: string;
  /** Base64URL-encoded expanded secret key */
  secretKeyBase64Url: string;
  /** Base64URL-encoded compact 64-byte dual seed */
  seedBase64Url: string;
}

export type SigningSecretKeyInput =
  | Uint8Array
  | string
  | SecretKeyHandle
  | Pick<SigningKeyPair, 'secretKey'> & { suite?: SignatureSuiteId };

export interface HybridSignOptions {
  /** Custom purpose suffix appended to `"pqc-vibe:sign:v1:<purpose>"` (default: `"general"`) */
  purpose?: string;
  /** Hybrid signature suite (default: `'ed25519-ml-dsa-65'`) */
  suite?: SignatureSuiteId;
}

export interface HybridVerifyOptions {
  /** Must match `purpose` supplied when signing (default: `"general"`) */
  purpose?: string;
  /** Explicit signature suite check (auto-inferred from trusted `publicKey` length if omitted) */
  suite?: SignatureSuiteId;
  /** Optional `CryptoPolicy` enforcing minimum security level, allowed suites, & revoked `kid`s */
  policy?: Partial<CryptoPolicy>;
}

function decodePublicKeyInput(publicKey: Uint8Array | string): Uint8Array {
  if (typeof publicKey === 'string') {
    const raw = publicKey.startsWith(PQPK1_PUBLIC_KEY_PREFIX)
      ? publicKey.slice(PQPK1_PUBLIC_KEY_PREFIX.length)
      : publicKey;
    return fromBase64Url(raw);
  }
  if (publicKey instanceof Uint8Array) {
    return publicKey;
  }
  throw new PqcInvalidArgumentError('Signing publicKey must be a Uint8Array or Base64URL string');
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
 * Builds the canonical length-prefixed Ed25519 signing transcript:
 * `"PQC-VIBE-HYBRID-ED25519-CTX-V1:" || uint8(ctx.length) || ctx || msg`
 */
export function buildEd25519ContextualTranscript(
  messageBytes: Uint8Array,
  contextBytes: Uint8Array
): Uint8Array {
  return concatBytes(
    ED25519_DOMAIN_PREAMBLE,
    new Uint8Array([contextBytes.length]),
    contextBytes,
    messageBytes
  );
}

export function buildClassicalContextualTranscript(
  classicalAlg: 'ed25519' | 'ecdsa-p256-sha256',
  messageBytes: Uint8Array,
  contextBytes: Uint8Array
): Uint8Array {
  const preamble =
    classicalAlg === 'ed25519' ? ED25519_DOMAIN_PREAMBLE : P256_DOMAIN_PREAMBLE;
  return concatBytes(preamble, new Uint8Array([contextBytes.length]), contextBytes, messageBytes);
}

function deriveP256KeyFromSeed32(seed32: Uint8Array): {
  secretKey: Uint8Array;
  publicKey: Uint8Array;
} {
  const expanded48 = shake256(seed32, { dkLen: p256.lengths.seed ?? 48 });
  try {
    const { secretKey } = p256.keygen(expanded48);
    const publicKey = p256.getPublicKey(secretKey, true);
    return { secretKey, publicKey };
  } finally {
    zeroize(expanded48);
  }
}

/**
 * Normalizes a hybrid signing public key and resolves its exact `HybridSignatureSuiteSpec`
 * via mutually unique public key byte lengths (`1344`, `1984`, `1985`, `2624`).
 */
export function resolveSigningPublicKeyAndSuite(
  publicKey: Uint8Array | string,
  explicitSuite?: SignatureSuiteId
): { pkBytes: Uint8Array; suiteSpec: HybridSignatureSuiteSpec } {
  const pkBytes = decodePublicKeyInput(publicKey);
  if (explicitSuite !== undefined) {
    const spec = getHybridSignatureSuite(explicitSuite);
    if (pkBytes.length !== spec.publicKeyBytes) {
      throw new PqcKeyLengthError(`${spec.id} publicKey`, spec.publicKeyBytes, pkBytes.length);
    }
    return { pkBytes, suiteSpec: spec };
  }

  const inferred = SUITE_BY_PUBLIC_KEY_LEN.get(pkBytes.length);
  if (!inferred) {
    throw new PqcKeyLengthError(
      'Hybrid Ed25519+ML-DSA-65 publicKey',
      HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-65'].publicKeyBytes,
      pkBytes.length
    );
  }
  return { pkBytes, suiteSpec: inferred };
}

/**
 * Backward-compatible v1.0.0 public key normalizer for default Level 3 `ed25519-ml-dsa-65`.
 */
export function normalizeSigningPublicKey(publicKey: Uint8Array | string): Uint8Array {
  return resolveSigningPublicKeyAndSuite(publicKey).pkBytes;
}

function resolveSuiteForSecretBytes(
  secretBytes: Uint8Array,
  explicitSuite?: SignatureSuiteId
): HybridSignatureSuiteSpec {
  if (explicitSuite !== undefined) {
    return getHybridSignatureSuite(explicitSuite);
  }
  if (secretBytes.length === HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-44'].secretKeyBytes) {
    return HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-44'];
  }
  if (secretBytes.length === HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-87'].secretKeyBytes) {
    return HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-87'];
  }
  if (secretBytes.length === HYBRID_SIGN_SEED_BYTE_LENGTH ||
      secretBytes.length === HYBRID_SIGNATURE_SUITES['ed25519-ml-dsa-65'].secretKeyBytes) {
    throw new PqcInvalidArgumentError('Ambiguous signing key. Pass the suite explicitly or use a SecretKeyHandle.');
  }
  throw new PqcInvalidArgumentError('Invalid signing key length');
}

export function normalizeSigningSecretKeyForSuite(
  secretKeyInput: SigningSecretKeyInput,
  explicitSuite?: SignatureSuiteId
): {
  classicalSecretKey: Uint8Array;
  mlDsaSecretKey: Uint8Array;
  ephemeralClassical: boolean;
  ephemeralMlDsa: boolean;
  suiteSpec: HybridSignatureSuiteSpec;
} {
  if (isSecretKeyHandle(secretKeyInput)) {
    if (secretKeyInput.purpose !== 'signature' ||
        (explicitSuite !== undefined && explicitSuite !== secretKeyInput.suite)) {
      throw new PqcInvalidArgumentError('Signing handle and suite mismatch');
    }
    const handleSuite =
      explicitSuite ??
      (secretKeyInput.suite in HYBRID_SIGNATURE_SUITES
        ? (secretKeyInput.suite as SignatureSuiteId)
        : undefined);
    return secretKeyInput.useSecretBytes((rawBytes) =>
      // Clone extracted slices so caller finally blocks own independent ephemeral copies
      normalizeSigningSecretKeyOwnedCopy(rawBytes, handleSuite)
    );
  }

  const objSuite =
    typeof secretKeyInput === 'object' &&
    !(secretKeyInput instanceof Uint8Array) &&
    secretKeyInput.suite
      ? secretKeyInput.suite
      : undefined;

  const raw =
    typeof secretKeyInput === 'object' && !(secretKeyInput instanceof Uint8Array)
      ? secretKeyInput.secretKey
      : secretKeyInput;

  if (objSuite && explicitSuite && objSuite !== explicitSuite) {
    throw new PqcInvalidArgumentError('Signing key and suite mismatch');
  }
  const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Signing secretKey must be a Uint8Array, Base64URL string, or SecretKeyHandle');
  }

  if (typeof raw === 'string') {
    try {
      return normalizeSigningSecretKeyOwnedCopy(bytes, explicitSuite ?? objSuite);
    } finally {
      zeroize(bytes);
    }
  }
  return normalizeSigningSecretKeyFromBytes(bytes, explicitSuite ?? objSuite);
}

function normalizeSigningSecretKeyOwnedCopy(
  bytes: Uint8Array,
  explicitSuite?: SignatureSuiteId
): {
  classicalSecretKey: Uint8Array;
  mlDsaSecretKey: Uint8Array;
  ephemeralClassical: boolean;
  ephemeralMlDsa: boolean;
  suiteSpec: HybridSignatureSuiteSpec;
} {
  const res = normalizeSigningSecretKeyFromBytes(bytes, explicitSuite);
  return {
    classicalSecretKey: res.ephemeralClassical
      ? res.classicalSecretKey
      : res.classicalSecretKey.slice(),
    mlDsaSecretKey: res.ephemeralMlDsa ? res.mlDsaSecretKey : res.mlDsaSecretKey.slice(),
    ephemeralClassical: true,
    ephemeralMlDsa: true,
    suiteSpec: res.suiteSpec,
  };
}

function normalizeSigningSecretKeyFromBytes(
  bytes: Uint8Array,
  explicitSuite?: SignatureSuiteId
): {
  classicalSecretKey: Uint8Array;
  mlDsaSecretKey: Uint8Array;
  ephemeralClassical: boolean;
  ephemeralMlDsa: boolean;
  suiteSpec: HybridSignatureSuiteSpec;
} {
  const suiteSpec = resolveSuiteForSecretBytes(bytes, explicitSuite);

  if (bytes.length === suiteSpec.secretKeyBytes) {
    return {
      classicalSecretKey: bytes.subarray(0, suiteSpec.classicalSecretKeyBytes),
      mlDsaSecretKey: bytes.subarray(
        suiteSpec.classicalSecretKeyBytes,
        suiteSpec.secretKeyBytes
      ),
      ephemeralClassical: false,
      ephemeralMlDsa: false,
      suiteSpec,
    };
  }

  if (bytes.length === HYBRID_SIGN_SEED_BYTE_LENGTH) {
    const classicalSeed = bytes.subarray(0, 32);
    const pqSeed = bytes.subarray(32, 64);
    const { secretKey: mlDsaSecretKey } = suiteSpec.mlDsaImpl.keygen(pqSeed);

    if (suiteSpec.classicalAlg === 'ecdsa-p256-sha256') {
      const { secretKey: p256Sk } = deriveP256KeyFromSeed32(classicalSeed);
      return {
        classicalSecretKey: p256Sk,
        mlDsaSecretKey,
        ephemeralClassical: true,
        ephemeralMlDsa: true,
        suiteSpec,
      };
    }

    return {
      classicalSecretKey: classicalSeed,
      mlDsaSecretKey,
      ephemeralClassical: false,
      ephemeralMlDsa: true,
      suiteSpec,
    };
  }

  throw new PqcKeyLengthError(
    `Hybrid ${suiteSpec.id} secretKey (or 64-byte dual seed)`,
    suiteSpec.secretKeyBytes,
    bytes.length
  );
}

/**
 * Backward-compatible v1.0.0 secret key normalizer.
 */
export function normalizeSigningSecretKey(secretKeyInput: SigningSecretKeyInput): {
  edSecretKey: Uint8Array;
  mlDsaSecretKey: Uint8Array;
  ephemeralMlDsa: boolean;
} {
  const res = normalizeSigningSecretKeyForSuite(secretKeyInput);
  return {
    edSecretKey: res.classicalSecretKey,
    mlDsaSecretKey: res.mlDsaSecretKey,
    ephemeralMlDsa: res.ephemeralMlDsa,
  };
}

/**
 * Derives the hybrid public key from an expanded secret key, 64-byte dual seed, or `SecretKeyHandle`.
 */
export function deriveSigningPublicKey(
  secretKeyInput: SigningSecretKeyInput,
  suite?: SignatureSuiteId
): Uint8Array {
  const {
    classicalSecretKey,
    mlDsaSecretKey,
    ephemeralClassical,
    ephemeralMlDsa,
    suiteSpec,
  } = normalizeSigningSecretKeyForSuite(secretKeyInput, suite);
  try {
    const classicalPk =
      suiteSpec.classicalAlg === 'ed25519'
        ? ed25519.getPublicKey(classicalSecretKey)
        : p256.getPublicKey(classicalSecretKey, true);
    const pqPk = suiteSpec.mlDsaImpl.getPublicKey(mlDsaSecretKey);
    return concatBytes(classicalPk, pqPk);
  } finally {
    if (ephemeralClassical) {
      zeroize(classicalSecretKey);
    }
    if (ephemeralMlDsa) {
      zeroize(mlDsaSecretKey);
    }
  }
}

/**
 * Generates a hybrid signing keypair across NIST Levels 2, 3, or 5.
 * Defaults to `'ed25519-ml-dsa-65'` (Level 3, 1,984B public key, 100% v1.0.0 compatible).
 */
export function generateSigningKeyPair(
  seedOrOptions?: Uint8Array | { seed?: Uint8Array; suite?: SignatureSuiteId },
  suiteArg?: SignatureSuiteId
): SigningKeyPair {
  let seed: Uint8Array | undefined;
  let suiteId: SignatureSuiteId = suiteArg ?? 'ed25519-ml-dsa-65';

  if (seedOrOptions instanceof Uint8Array) {
    seed = seedOrOptions;
  } else if (seedOrOptions && typeof seedOrOptions === 'object') {
    seed = seedOrOptions.seed;
    if (seedOrOptions.suite !== undefined) {
      suiteId = seedOrOptions.suite;
    }
  }

  const suiteSpec = getHybridSignatureSuite(suiteId);

  let effectiveSeed: Uint8Array;
  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError('seed must be a Uint8Array');
    }
    if (seed.length !== HYBRID_SIGN_SEED_BYTE_LENGTH) {
      throw new PqcKeyLengthError(
        'Hybrid signing seed',
        HYBRID_SIGN_SEED_BYTE_LENGTH,
        seed.length
      );
    }
    effectiveSeed = new Uint8Array(seed);
  } else {
    effectiveSeed = randomBytes(HYBRID_SIGN_SEED_BYTE_LENGTH);
  }

  const classicalSeed = effectiveSeed.slice(0, 32);
  const pqSeed = effectiveSeed.slice(32, 32 + ML_DSA65_SEED_BYTE_LENGTH);

  try {
    const classicalKeys =
      suiteSpec.classicalAlg === 'ed25519'
        ? ed25519.keygen(classicalSeed)
        : deriveP256KeyFromSeed32(classicalSeed);

    const pqKeys = suiteSpec.mlDsaImpl.keygen(pqSeed);

    const publicKey = concatBytes(classicalKeys.publicKey, pqKeys.publicKey);
    const secretKey = concatBytes(classicalKeys.secretKey, pqKeys.secretKey);
    const kid = computeKeyId(publicKey);
    const kidHex = formatKeyId(kid);
    const publicKeyBase64Url = toBase64Url(publicKey);

    const secretKeyHandle = new SecretKeyHandle(secretKey, {
      kid: kidHex,
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      purpose: 'signature',
    });

    return protectKeyPair({
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      publicKey,
      secretKey,
      seed: effectiveSeed,
      secretKeyHandle,
      kid,
      kidHex,
      publicKeyBase64Url,
      prefixedPublicKey: `${PQPK1_PUBLIC_KEY_PREFIX}${publicKeyBase64Url}`,
      secretKeyBase64Url: toBase64Url(secretKey),
      seedBase64Url: toBase64Url(effectiveSeed),
    });
  } finally {
    zeroize(classicalSeed, pqSeed);
  }
}

/**
 * Low-level domain-separated dual signer across all 4 Hybrid Signature Suites.
 */
export function signWithDomainContext(
  message: Uint8Array | string,
  secretKey: SigningSecretKeyInput,
  domainContext: string,
  suite?: SignatureSuiteId
): Uint8Array {
  const contextBytes = validateContextString(domainContext);
  return signWithContextBytes(toBytes(message), secretKey, contextBytes, suite);
}

export function signWithContextBytes(
  msgBytes: Uint8Array,
  secretKey: SigningSecretKeyInput,
  contextBytes: Uint8Array,
  suite?: SignatureSuiteId
): Uint8Array {
  if (contextBytes.length === 0 || contextBytes.length > MAX_SIGNATURE_CONTEXT_BYTE_LENGTH) {
    throw new PqcContextError('Context bytes must be between 1 and 255 bytes');
  }

  const {
    classicalSecretKey,
    mlDsaSecretKey,
    ephemeralClassical,
    ephemeralMlDsa,
    suiteSpec,
  } = normalizeSigningSecretKeyForSuite(secretKey, suite);
  const extraEntropy = randomBytes(suiteSpec.mlDsaImpl.lengths.signRand ?? 32);

  try {
    const classicalTranscript = buildClassicalContextualTranscript(
      suiteSpec.classicalAlg,
      msgBytes,
      contextBytes
    );
    const classicalSig =
      suiteSpec.classicalAlg === 'ed25519'
        ? ed25519.sign(classicalTranscript, classicalSecretKey)
        : p256.sign(classicalTranscript, classicalSecretKey, { lowS: true, prehash: true });

    const pqSig = suiteSpec.mlDsaImpl.sign(msgBytes, mlDsaSecretKey, {
      context: contextBytes,
      extraEntropy,
    });
    return concatBytes(classicalSig, pqSig);
  } finally {
    zeroize(extraEntropy);
    if (ephemeralClassical) {
      zeroize(classicalSecretKey);
    }
    if (ephemeralMlDsa) {
      zeroize(mlDsaSecretKey);
    }
  }
}

/**
 * Low-level Strict AND-Verifier for all 4 Hybrid Signature Suites with `CryptoPolicy` enforcement.
 */
export function verifyWithDomainContext(
  signature: Uint8Array | string,
  message: Uint8Array | string,
  publicKey: Uint8Array | string,
  domainContext: string,
  options: { suite?: SignatureSuiteId; policy?: Partial<CryptoPolicy> } = {}
): boolean {
  const contextBytes = validateContextString(domainContext);
  const { pkBytes, suiteSpec } = resolveSigningPublicKeyAndSuite(publicKey, options.suite);
  const kidHex = formatKeyId(computeKeyId(pkBytes));

  enforceSignatureSuitePolicy(
    {
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      isHybrid: suiteSpec.isHybrid,
      kidHex,
    },
    options.policy
  );

  const msgBytes = toBytes(message);

  let sigBytes: Uint8Array;
  try {
    sigBytes = typeof signature === 'string' ? fromBase64Url(signature) : signature;
  } catch {
    return false;
  }

  if (!(sigBytes instanceof Uint8Array) || sigBytes.length !== suiteSpec.signatureBytes) {
    return false;
  }

  const classicalPk = pkBytes.subarray(0, suiteSpec.classicalPublicKeyBytes);
  const pqPk = pkBytes.subarray(
    suiteSpec.classicalPublicKeyBytes,
    suiteSpec.publicKeyBytes
  );

  const classicalSig = sigBytes.subarray(0, suiteSpec.classicalSignatureBytes);
  const pqSig = sigBytes.subarray(
    suiteSpec.classicalSignatureBytes,
    suiteSpec.signatureBytes
  );

  const classicalTranscript = buildClassicalContextualTranscript(
    suiteSpec.classicalAlg,
    msgBytes,
    contextBytes
  );

  let classicalValid = false;
  let pqValid = false;

  try {
    classicalValid =
      suiteSpec.classicalAlg === 'ed25519'
        ? ed25519.verify(classicalSig, classicalTranscript, classicalPk, { zip215: false })
        : p256.verify(classicalSig, classicalTranscript, classicalPk, {
            lowS: true,
            prehash: true,
          });
  } catch {
    classicalValid = false;
  }

  try {
    pqValid = suiteSpec.mlDsaImpl.verify(pqSig, msgBytes, pqPk, { context: contextBytes });
  } catch {
    pqValid = false;
  }

  return Boolean(classicalValid && pqValid);
}

function buildPurposeContext(purpose: string = 'general'): string {
  if (typeof purpose !== 'string' || purpose.trim().length === 0) {
    throw new PqcContextError('Signature purpose must be a non-empty string');
  }
  return `${DOMAIN_SIGN_PREFIX_V1}${purpose.trim()}`;
}

export function hybridSign(
  message: Uint8Array | string,
  secretKey: SigningSecretKeyInput,
  options: HybridSignOptions = {}
): Uint8Array {
  const domainContext = buildPurposeContext(options.purpose);
  return signWithDomainContext(message, secretKey, domainContext, options.suite);
}

export function hybridSignBase64Url(
  message: Uint8Array | string,
  secretKey: SigningSecretKeyInput,
  options: HybridSignOptions = {}
): string {
  return toBase64Url(hybridSign(message, secretKey, options));
}

export function hybridVerify(
  signature: Uint8Array | string,
  message: Uint8Array | string,
  publicKey: Uint8Array | string,
  options: HybridVerifyOptions = {}
): boolean {
  const domainContext = buildPurposeContext(options.purpose);
  return verifyWithDomainContext(signature, message, publicKey, domainContext, {
    suite: options.suite,
    policy: options.policy,
  });
}

export const pqcSign = {
  suites: HYBRID_SIGNATURE_SUITES,
  getSuite: getHybridSignatureSuite,
  generateKeyPair: generateSigningKeyPair,
  derivePublicKey: deriveSigningPublicKey,
  sign: hybridSign,
  signBase64Url: hybridSignBase64Url,
  verify: hybridVerify,
} as const;
