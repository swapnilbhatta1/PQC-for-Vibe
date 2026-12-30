import { protectKeyPair } from '../keys/handle.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  AES_GCM_IV_BYTE_LENGTH,
  AES_GCM_TAG_BYTE_LENGTH,
  DEK_BYTE_LENGTH,
  DOMAIN_ENVELOPE_KEK_V1,
  HKDF_SALT_BYTE_LENGTH,
  HYBRID_KEM_SEED_BYTE_LENGTH,
  KEK_BYTE_LENGTH,
  PQPK1_PUBLIC_KEY_PREFIX,
  PQV1_HEADER_BYTE_LENGTH,
  PQV1_MAGIC,
  PQV1_STRING_PREFIX,
  WRAPPED_DEK_BYTE_LENGTH,
  type KemSuiteId,
  type NistSecurityLevel,
} from '../constants.js';
import {
  PqcAuthenticationError,
  PqcInvalidArgumentError,
  PqcKeyDisposedError,
  PqcKeyLengthError,
  PqcPolicyViolationError,
  PqcWireFormatError,
} from '../errors.js';
import { isSecretKeyHandle, SecretKeyHandle } from '../keys/handle.js';
import { isKeyProvider, type KeyProvider } from '../keys/provider.js';
import { enforceKemSuitePolicy, type CryptoPolicy } from '../policy/crypto-policy.js';
import {
  concatBytes,
  constantTimeEqual,
  decodeUtf8,
  encodeUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toBufferSource,
  toBytes,
  zeroize,
} from '../utils/encoding.js';
import {
  computeEffectiveAad,
  computeKeyId,
  formatKeyId,
  parsePqv1Header,
  serializePqv1Header,
  type ParsedPqv1Header,
} from '../utils/header.js';
import {
  getHybridKemSuite,
  getHybridKemSuiteByAlgId,
  HYBRID_KEM_SUITES,
  inferHybridKemSuiteFromPublicKey,
  validateHybridKemPublicKey,
  type HybridKemSuiteSpec,
} from './kem-suites.js';

const KEK_INFO_BYTES = encodeUtf8(DOMAIN_ENVELOPE_KEK_V1);

export interface EncryptionKeyPair {
  /** Hybrid KEM suite identifier (default: `'x-wing'`) */
  suite: KemSuiteId;
  /** NIST Post-Quantum Security Level (`1 | 3 | 5`) */
  nistLevel: NistSecurityLevel;
  /** Wire `algId` byte (`0x01..0x05`) */
  algId: number;
  /** Hybrid encapsulation public key (`832` / `1,216` / `1,249` / `1,600` / `1,665` bytes) */
  publicKey: Uint8Array;
  /** 32-byte expandable hybrid secret seed */
  secretKey: Uint8Array;
  /** Auto-redacted secret key handle preventing accidental console/JSON leaks */
  secretKeyHandle: SecretKeyHandle;
  /** 8-byte Key ID: SHA-256(publicKey)[0..8] */
  kid: Uint8Array;
  /** 16-char lowercase hex representation of `kid` */
  kidHex: string;
  /** Base64URL-encoded public key for env vars & config files */
  publicKeyBase64Url: string;
  /** Prefixed `pqpk1$<base64url>` public key */
  prefixedPublicKey: string;
  /** Base64URL-encoded secret key for server-side secret managers */
  secretKeyBase64Url: string;
}

export interface EncryptVaultOptions {
  /**
   * Contextual Additional Authenticated Data (AAD), e.g.:
   * `"table:users|col:phone|user_id:42"`
   */
  aadContext?: string | Uint8Array;
  /**
   * Optional Hybrid KEM suite selection (`'x-wing'`, `'ml-kem-512-x25519'`, `'ml-kem-768-p256'`,
   * `'ml-kem-1024-x25519'`, `'ml-kem-1024-p384'`). Auto-inferred from `recipientPublicKey` length if omitted.
   */
  suite?: KemSuiteId;
  /** Optional policy enforced before encryption */
  policy?: Partial<CryptoPolicy>;
}

export interface EncryptedVaultEnvelope {
  /** Compact binary PQV1 wire envelope */
  bytes: Uint8Array;
  /** Drop-in database TEXT / JSON representation: `pqv1$<base64url>` */
  serialized: string;
  /** 8-byte recipient Key ID embedded in the envelope header */
  kid: Uint8Array;
  /** 16-char hex Key ID */
  kidHex: string;
  /** Hybrid KEM suite used */
  suite: KemSuiteId;
  /** Wire `algId` byte */
  algId: number;
}

export type DecryptionKeyCandidate =
  | Uint8Array
  | string
  | SecretKeyHandle
  | (Pick<EncryptionKeyPair, 'secretKey'> & { suite?: KemSuiteId });

export interface DecryptVaultOptions {
  /** Must match the exact `aadContext` supplied during `encryptVault`. */
  aadContext?: string | Uint8Array;
  /** Optional downgrade-resistant `CryptoPolicy` (minSecurityLevel, allowedKemSuites, revokedKeyIds) */
  policy?: Partial<CryptoPolicy>;
}

function decodePublicKeyBytes(publicKey: Uint8Array | string): Uint8Array {
  if (typeof publicKey === 'string') {
    const raw = publicKey.startsWith(PQPK1_PUBLIC_KEY_PREFIX)
      ? publicKey.slice(PQPK1_PUBLIC_KEY_PREFIX.length)
      : publicKey;
    return fromBase64Url(raw);
  }
  if (publicKey instanceof Uint8Array) {
    return publicKey;
  }
  throw new PqcInvalidArgumentError('recipientPublicKey must be a Uint8Array, Base64URL string, or KeyProvider');
}

function extractSecretSeedBytes(candidate: DecryptionKeyCandidate): Uint8Array {
  if (isSecretKeyHandle(candidate)) {
    return candidate.useSecretBytes((b) => b.slice());
  }
  const raw =
    typeof candidate === 'object' && !(candidate instanceof Uint8Array)
      ? candidate.secretKey
      : candidate;
  const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(
      'recipientSecretKey must be a Uint8Array, Base64URL string, SecretKeyHandle, or KeyProvider'
    );
  }
  if (bytes.length !== HYBRID_KEM_SEED_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'Hybrid KEM recipientSecretKey',
      HYBRID_KEM_SEED_BYTE_LENGTH,
      bytes.length
    );
  }
  return new Uint8Array(bytes);
}

function resolveMatchingSecretKeyForSuite(
  keyOrKeyRing: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  targetKid: Uint8Array,
  suiteSpec: HybridKemSuiteSpec
): Uint8Array {
  const candidates = Array.isArray(keyOrKeyRing)
    ? (keyOrKeyRing as readonly DecryptionKeyCandidate[])
    : [keyOrKeyRing as DecryptionKeyCandidate];

  if (candidates.length === 0) {
    throw new PqcInvalidArgumentError('At least one decryption secret key must be provided');
  }

  const detachedSeeds = candidates.map((c) => extractSecretSeedBytes(c));

  for (let i = 0; i < detachedSeeds.length; i++) {
    const sk = detachedSeeds[i]!;
    const pk = suiteSpec.impl.getPublicKey(sk);
    const candidateKid = computeKeyId(pk);
    if (constantTimeEqual(candidateKid, targetKid)) {
      // Zeroize non-selected candidate copies
      for (let j = 0; j < detachedSeeds.length; j++) {
        if (j !== i) {
          zeroize(detachedSeeds[j]);
        }
      }
      return sk;
    }
  }

  for (const sk of detachedSeeds) {
    zeroize(sk);
  }
  throw new PqcAuthenticationError();
}

async function aes256GcmEncrypt(
  keyBytes: Uint8Array,
  ivBytes: Uint8Array,
  plaintextBytes: Uint8Array,
  aadBytes: Uint8Array
): Promise<Uint8Array> {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const cipherBuffer = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128,
    },
    cryptoKey,
    toBufferSource(plaintextBytes)
  );
  return new Uint8Array(cipherBuffer);
}

async function aes256GcmDecrypt(
  keyBytes: Uint8Array,
  ivBytes: Uint8Array,
  ciphertextBytes: Uint8Array,
  aadBytes: Uint8Array
): Promise<Uint8Array> {
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    'raw',
    toBufferSource(keyBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plainBuffer = await globalThis.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toBufferSource(ivBytes),
      additionalData: toBufferSource(aadBytes),
      tagLength: 128,
    },
    cryptoKey,
    toBufferSource(ciphertextBytes)
  );
  return new Uint8Array(plainBuffer);
}

/**
 * Generates a Hybrid KEM encryption keypair across NIST Levels 1, 3, or 5.
 * Defaults to `'x-wing'` (`ML-KEM-768 + X25519`, Level 3, `algId = 0x01`, 100% v1.0.0 compatible).
 */
export function generateEncryptionKeyPair(
  seedOrOptions?: Uint8Array | { seed?: Uint8Array; suite?: KemSuiteId },
  suiteArg?: KemSuiteId
): EncryptionKeyPair {
  let seed: Uint8Array | undefined;
  let suiteId: KemSuiteId = suiteArg ?? 'x-wing';

  if (seedOrOptions instanceof Uint8Array) {
    seed = seedOrOptions;
  } else if (seedOrOptions && typeof seedOrOptions === 'object') {
    seed = seedOrOptions.seed;
    if (seedOrOptions.suite !== undefined) {
      suiteId = seedOrOptions.suite;
    }
  }

  const suiteSpec = getHybridKemSuite(suiteId);

  let internalSeed: Uint8Array | null = null;
  try {
    let effectiveSeed: Uint8Array;
    if (seed !== undefined) {
      if (!(seed instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError('seed must be a Uint8Array');
      }
      if (seed.length !== suiteSpec.secretKeyBytes) {
        throw new PqcKeyLengthError(`${suiteSpec.id} seed`, suiteSpec.secretKeyBytes, seed.length);
      }
      effectiveSeed = seed;
    } else {
      internalSeed = randomBytes(suiteSpec.secretKeyBytes);
      effectiveSeed = internalSeed;
    }

    const { publicKey, secretKey } = suiteSpec.impl.keygen(effectiveSeed);
    const kid = computeKeyId(publicKey);
    const kidHex = formatKeyId(kid);
    const publicKeyBase64Url = toBase64Url(publicKey);

    const secretKeyHandle = new SecretKeyHandle(secretKey, {
      kid: kidHex,
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      purpose: 'kem',
    });

    return protectKeyPair({
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      algId: suiteSpec.algId,
      publicKey,
      secretKey,
      secretKeyHandle,
      kid,
      kidHex,
      publicKeyBase64Url,
      prefixedPublicKey: `${PQPK1_PUBLIC_KEY_PREFIX}${publicKeyBase64Url}`,
      secretKeyBase64Url: toBase64Url(secretKey),
    });
  } finally {
    zeroize(internalSeed);
  }
}

/**
 * Reconstructs a full `EncryptionKeyPair` from a 32-byte secret key seed or `SecretKeyHandle`.
 */
export function encryptionKeyPairFromSecretKey(
  secretKey: Uint8Array | string | SecretKeyHandle,
  suite: KemSuiteId = 'x-wing'
): EncryptionKeyPair {
  const sk = extractSecretSeedBytes(secretKey);
  try {
    return generateEncryptionKeyPair({ seed: sk, suite });
  } finally {
    zeroize(sk);
  }
}

/**
 * Flow 1: Multi-Level Hybrid Key Encapsulation & 2-Tier DEK/KEK Envelope Encryption (`PQV1`).
 *
 * Accepts a raw `Uint8Array` public key, Base64URL / `pqpk1$` string, or an async `KeyProvider`.
 * Strictly enforces FIPS 203 §7.2 encapsulation-key modulus bounds (`coeff < 3329`) before running lattice math.
 */
export async function encryptVault(
  plaintext: Uint8Array | string,
  recipientPublicKeyOrProvider: Uint8Array | string | KeyProvider,
  options: EncryptVaultOptions = {}
): Promise<EncryptedVaultEnvelope> {
  let pk: Uint8Array;
  let suiteSpec: HybridKemSuiteSpec;

  if (isKeyProvider(recipientPublicKeyOrProvider)) {
    const active = await recipientPublicKeyOrProvider.getActiveEncryptionPublicKey(options.suite);
    pk = active.publicKey;
    suiteSpec = inferHybridKemSuiteFromPublicKey(
      pk,
      options.suite ?? (active.metadata.suite as KemSuiteId)
    );
  } else {
    pk = decodePublicKeyBytes(recipientPublicKeyOrProvider);
    suiteSpec = inferHybridKemSuiteFromPublicKey(pk, options.suite);
  }

  validateHybridKemPublicKey(pk, suiteSpec);
  const kid = computeKeyId(pk);
  const kidHex = formatKeyId(kid);

  enforceKemSuitePolicy(
    {
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      isHybrid: suiteSpec.isHybrid,
      kidHex,
    },
    options.policy
  );

  const dataBytes = toBytes(plaintext);

  const dek = randomBytes(DEK_BYTE_LENGTH);
  const payloadIv = randomBytes(AES_GCM_IV_BYTE_LENGTH);
  const hkdfSalt = randomBytes(HKDF_SALT_BYTE_LENGTH);
  const wrapIv = randomBytes(AES_GCM_IV_BYTE_LENGTH);

  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;

  try {
    const encapsulated = suiteSpec.impl.encapsulate(pk);
    const kemCipherText = encapsulated.cipherText;
    sharedSecret = encapsulated.sharedSecret;

    kek = hkdf(sha256, sharedSecret, hkdfSalt, KEK_INFO_BYTES, KEK_BYTE_LENGTH);

    const header = serializePqv1Header({
      magic: PQV1_MAGIC,
      algId: suiteSpec.algId,
      kid,
      hkdfSalt,
      wrapIv,
      payloadIv,
    });

    const effectiveAad = computeEffectiveAad(header, options.aadContext);

    const wrappedDek = await aes256GcmEncrypt(kek, wrapIv, dek, header);
    const encryptedPayload = await aes256GcmEncrypt(dek, payloadIv, dataBytes, effectiveAad);

    const bytes = concatBytes(header, kemCipherText, wrappedDek, encryptedPayload);
    const serialized = `${PQV1_STRING_PREFIX}${toBase64Url(bytes)}`;

    return {
      bytes,
      serialized,
      kid,
      kidHex,
      suite: suiteSpec.id,
      algId: suiteSpec.algId,
    };
  } finally {
    zeroize(dek, kek, sharedSecret);
  }
}

export function decodeVaultEnvelopeBytes(envelope: Uint8Array | string): Uint8Array {
  if (typeof envelope === 'string') {
    if (!envelope.startsWith(PQV1_STRING_PREFIX)) {
      throw new PqcWireFormatError(`Missing "${PQV1_STRING_PREFIX}" envelope prefix`);
    }
    return fromBase64Url(envelope.slice(PQV1_STRING_PREFIX.length));
  }
  if (envelope instanceof Uint8Array) {
    return envelope;
  }
  throw new PqcWireFormatError('Envelope must be a Uint8Array or pqv1$-prefixed string');
}

export interface InspectedVaultEnvelope extends ParsedPqv1Header {
  suite: KemSuiteId;
  nistLevel: NistSecurityLevel;
}

/**
 * Inspects the unencrypted 53-byte PQV1 metadata header (`algId`, `suite`, `nistLevel`, `kidHex`)
 * without performing decapsulation.
 */
export function inspectVaultEnvelope(envelope: Uint8Array | string): InspectedVaultEnvelope {
  const bytes = decodeVaultEnvelopeBytes(envelope);
  const header = parsePqv1Header(bytes, PQV1_MAGIC, null);
  const suiteSpec = getHybridKemSuiteByAlgId(header.algId, false);
  const minBytes =
    PQV1_HEADER_BYTE_LENGTH +
    suiteSpec.cipherTextBytes +
    WRAPPED_DEK_BYTE_LENGTH +
    AES_GCM_TAG_BYTE_LENGTH;

  if (bytes.length < minBytes) {
    throw new PqcWireFormatError(
      `PQV1 (${suiteSpec.id}) envelope truncated: expected at least ${minBytes} bytes, got ${bytes.length}`
    );
  }

  return {
    ...header,
    suite: suiteSpec.id,
    nistLevel: suiteSpec.nistLevel,
  };
}

/**
 * Flow 1: Implicit-Rejection-Safe Multi-Level Hybrid Envelope Decryption (`PQV1`).
 *
 * Accepts a single secret key, `SecretKeyHandle`, KeyRing array, or async `KeyProvider`.
 * Enforces `CryptoPolicy` (`minSecurityLevel`, `allowedKemSuites`, `revokedKeyIds`) BEFORE lattice math!
 */
export async function decryptVault(
  envelope: Uint8Array | string,
  recipientSecretKeyOrProvider:
    | DecryptionKeyCandidate
    | readonly DecryptionKeyCandidate[]
    | KeyProvider,
  options: DecryptVaultOptions = {}
): Promise<Uint8Array> {
  let bytes: Uint8Array;
  let parsedHeader: ParsedPqv1Header;
  let suiteSpec: HybridKemSuiteSpec;

  try {
    bytes = decodeVaultEnvelopeBytes(envelope);
    parsedHeader = parsePqv1Header(bytes, PQV1_MAGIC, null);
    suiteSpec = getHybridKemSuiteByAlgId(parsedHeader.algId, false);
    const minLen =
      PQV1_HEADER_BYTE_LENGTH +
      suiteSpec.cipherTextBytes +
      WRAPPED_DEK_BYTE_LENGTH +
      AES_GCM_TAG_BYTE_LENGTH;
    if (bytes.length < minLen) {
      throw new PqcAuthenticationError();
    }
  } catch {
    throw new PqcAuthenticationError();
  }

  // Enforce downgrade-resistant CryptoPolicy & kid revocation BEFORE lattice decapsulation
  enforceKemSuitePolicy(
    {
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      isHybrid: suiteSpec.isHybrid,
      kidHex: parsedHeader.kidHex,
    },
    options.policy
  );

  let offset = PQV1_HEADER_BYTE_LENGTH;
  const kemCipherText = bytes.subarray(offset, offset + suiteSpec.cipherTextBytes);
  offset += suiteSpec.cipherTextBytes;

  const wrappedDek = bytes.subarray(offset, offset + WRAPPED_DEK_BYTE_LENGTH);
  offset += WRAPPED_DEK_BYTE_LENGTH;

  const encryptedPayload = bytes.subarray(offset);

  let matchingSecretKey: Uint8Array | null = null;
  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;
  let dek: Uint8Array | null = null;

  try {
    if (isKeyProvider(recipientSecretKeyOrProvider)) {
      sharedSecret = await recipientSecretKeyOrProvider.decapsulateWithKid(
        parsedHeader.kidHex,
        kemCipherText
      );
    } else {
      matchingSecretKey = resolveMatchingSecretKeyForSuite(
        recipientSecretKeyOrProvider,
        parsedHeader.kid,
        suiteSpec
      );
      sharedSecret = suiteSpec.impl.decapsulate(kemCipherText, matchingSecretKey);
    }

    kek = hkdf(sha256, sharedSecret, parsedHeader.hkdfSalt, KEK_INFO_BYTES, KEK_BYTE_LENGTH);
    dek = await aes256GcmDecrypt(kek, parsedHeader.wrapIv, wrappedDek, parsedHeader.rawHeader);

    const effectiveAad = computeEffectiveAad(parsedHeader.rawHeader, options.aadContext);
    const plaintext = await aes256GcmDecrypt(
      dek,
      parsedHeader.payloadIv,
      encryptedPayload,
      effectiveAad
    );

    return plaintext;
  } catch (err) {
    if (
      err instanceof PqcPolicyViolationError ||
      err instanceof PqcKeyLengthError ||
      err instanceof PqcInvalidArgumentError ||
      err instanceof PqcKeyDisposedError
    ) {
      throw err;
    }
    throw new PqcAuthenticationError();
  } finally {
    zeroize(matchingSecretKey, dek, kek, sharedSecret);
  }
}

export async function decryptVaultToString(
  envelope: Uint8Array | string,
  recipientSecretKeyOrProvider:
    | DecryptionKeyCandidate
    | readonly DecryptionKeyCandidate[]
    | KeyProvider,
  options: DecryptVaultOptions = {}
): Promise<string> {
  const plaintextBytes = await decryptVault(envelope, recipientSecretKeyOrProvider, options);
  try {
    return decodeUtf8(plaintextBytes);
  } catch {
    throw new PqcAuthenticationError();
  }
}

export const pqcVault = {
  suites: HYBRID_KEM_SUITES,
  getSuite: getHybridKemSuite,
  generateKeyPair: generateEncryptionKeyPair,
  keyPairFromSecretKey: encryptionKeyPairFromSecretKey,
  encrypt: encryptVault,
  decrypt: decryptVault,
  decryptString: decryptVaultToString,
  inspect: inspectVaultEnvelope,
} as const;
