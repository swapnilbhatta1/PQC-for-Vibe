import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  AES_GCM_IV_BYTE_LENGTH,
  ALG_ID_XWING_HKDF_AES256GCM,
  DEK_BYTE_LENGTH,
  DOMAIN_ENVELOPE_KEK_V1,
  HKDF_SALT_BYTE_LENGTH,
  KEK_BYTE_LENGTH,
  PQV1_HEADER_BYTE_LENGTH,
  PQV1_MAGIC,
  PQV1_MIN_ENVELOPE_BYTE_LENGTH,
  PQV1_STRING_PREFIX,
  WRAPPED_DEK_BYTE_LENGTH,
  XWING_CIPHERTEXT_BYTE_LENGTH,
  XWING_PUBLIC_KEY_BYTE_LENGTH,
  XWING_SECRET_KEY_BYTE_LENGTH,
} from '../constants.js';
import {
  PqcAuthenticationError,
  PqcInvalidArgumentError,
  PqcKeyLengthError,
  PqcWireFormatError,
} from '../errors.js';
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

const KEK_INFO_BYTES = encodeUtf8(DOMAIN_ENVELOPE_KEK_V1);

export interface EncryptionKeyPair {
  /** 1,216-byte X-Wing (ML-KEM-768 + X25519) encapsulation public key */
  publicKey: Uint8Array;
  /** 32-byte X-Wing expandable secret seed */
  secretKey: Uint8Array;
  /** 8-byte Key ID: SHA-256(publicKey)[0..8] */
  kid: Uint8Array;
  /** 16-char lowercase hex representation of `kid` */
  kidHex: string;
  /** Base64URL-encoded public key for env vars & config files */
  publicKeyBase64Url: string;
  /** Base64URL-encoded secret key for server-side secret managers */
  secretKeyBase64Url: string;
}

export interface EncryptVaultOptions {
  /**
   * Contextual Additional Authenticated Data (AAD), e.g.:
   * `"table:users|col:phone|user_id:42"`
   * Prevents attacker ciphertext copy-paste attacks across database rows or columns.
   */
  aadContext?: string | Uint8Array;
}

export interface EncryptedVaultEnvelope {
  /** Compact binary PQV1 wire envelope (`53 + 1120 + 48 + N + 16` bytes) */
  bytes: Uint8Array;
  /** Drop-in database TEXT / JSON representation: `pqv1$<base64url>` */
  serialized: string;
  /** 8-byte recipient Key ID embedded in the envelope header */
  kid: Uint8Array;
  /** 16-char hex Key ID */
  kidHex: string;
}

export type DecryptionKeyCandidate =
  | Uint8Array
  | string
  | Pick<EncryptionKeyPair, 'secretKey'>;

export interface DecryptVaultOptions {
  /**
   * Must match the exact `aadContext` supplied during `encryptVault`.
   */
  aadContext?: string | Uint8Array;
}

function normalizePublicKey(publicKey: Uint8Array | string): Uint8Array {
  const bytes = typeof publicKey === 'string' ? fromBase64Url(publicKey) : publicKey;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('recipientPublicKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== XWING_PUBLIC_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'X-Wing recipientPublicKey',
      XWING_PUBLIC_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
}

function normalizeSecretKey(secretKey: DecryptionKeyCandidate): Uint8Array {
  const raw =
    typeof secretKey === 'object' && !(secretKey instanceof Uint8Array)
      ? secretKey.secretKey
      : secretKey;
  const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('recipientSecretKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== XWING_SECRET_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'X-Wing recipientSecretKey',
      XWING_SECRET_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
}

function resolveMatchingSecretKey(
  keyOrKeyRing: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  targetKid: Uint8Array
): Uint8Array {
  const candidates = Array.isArray(keyOrKeyRing)
    ? (keyOrKeyRing as readonly DecryptionKeyCandidate[])
    : [keyOrKeyRing as DecryptionKeyCandidate];

  if (candidates.length === 0) {
    throw new PqcInvalidArgumentError('At least one decryption secret key must be provided');
  }

  // Validate all candidate lengths upfront so malformed key arguments fail deterministically
  const normalizedKeys = candidates.map((c) => normalizeSecretKey(c));

  for (const sk of normalizedKeys) {
    const pk = ml_kem768_x25519.getPublicKey(sk);
    const candidateKid = computeKeyId(pk);
    if (constantTimeEqual(candidateKid, targetKid)) {
      return sk;
    }
  }

  // Uniform error to prevent leaking which keys are loaded in the server keyring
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
 * Generates an X-Wing (`ML-KEM-768 + X25519`) hybrid encryption keypair.
 *
 * - `publicKey`: 1,216 bytes (1,184B ML-KEM-768 + 32B X25519)
 * - `secretKey`: 32-byte expandable X-Wing seed
 * - `kid`: 8-byte Key Identifier (`SHA256(publicKey)[0..8]`)
 */
export function generateEncryptionKeyPair(seed?: Uint8Array): EncryptionKeyPair {
  let internalSeed: Uint8Array | null = null;
  try {
    let effectiveSeed: Uint8Array;
    if (seed !== undefined) {
      if (!(seed instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError('seed must be a Uint8Array');
      }
      if (seed.length !== XWING_SECRET_KEY_BYTE_LENGTH) {
        throw new PqcKeyLengthError('X-Wing seed', XWING_SECRET_KEY_BYTE_LENGTH, seed.length);
      }
      effectiveSeed = seed;
    } else {
      internalSeed = randomBytes(XWING_SECRET_KEY_BYTE_LENGTH);
      effectiveSeed = internalSeed;
    }

    const { publicKey, secretKey } = ml_kem768_x25519.keygen(effectiveSeed);
    const kid = computeKeyId(publicKey);

    return {
      publicKey,
      secretKey,
      kid,
      kidHex: formatKeyId(kid),
      publicKeyBase64Url: toBase64Url(publicKey),
      secretKeyBase64Url: toBase64Url(secretKey),
    };
  } finally {
    zeroize(internalSeed);
  }
}

/**
 * Reconstructs a full `EncryptionKeyPair` (including `publicKey` and `kid`) from a 32-byte secret key.
 */
export function encryptionKeyPairFromSecretKey(
  secretKey: Uint8Array | string
): EncryptionKeyPair {
  const sk = normalizeSecretKey(secretKey);
  return generateEncryptionKeyPair(sk);
}

/**
 * Flow 1: Hybrid Key Encapsulation & 2-Tier DEK/KEK Envelope Encryption (`PQV1`).
 *
 * Wire layout:
 * `header (53B) || kemCipherText (1120B) || wrappedDek (48B) || encryptedPayload (N + 16B)`
 */
export async function encryptVault(
  plaintext: Uint8Array | string,
  recipientPublicKey: Uint8Array | string,
  options: EncryptVaultOptions = {}
): Promise<EncryptedVaultEnvelope> {
  const pk = normalizePublicKey(recipientPublicKey);
  const dataBytes = toBytes(plaintext);

  const dek = randomBytes(DEK_BYTE_LENGTH);
  const payloadIv = randomBytes(AES_GCM_IV_BYTE_LENGTH);
  const hkdfSalt = randomBytes(HKDF_SALT_BYTE_LENGTH);
  const wrapIv = randomBytes(AES_GCM_IV_BYTE_LENGTH);

  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;

  try {
    const encapsulated = ml_kem768_x25519.encapsulate(pk);
    const kemCipherText = encapsulated.cipherText;
    sharedSecret = encapsulated.sharedSecret;

    kek = hkdf(sha256, sharedSecret, hkdfSalt, KEK_INFO_BYTES, KEK_BYTE_LENGTH);

    const kid = computeKeyId(pk);
    const header = serializePqv1Header({
      magic: PQV1_MAGIC,
      algId: ALG_ID_XWING_HKDF_AES256GCM,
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
      kidHex: formatKeyId(kid),
    };
  } finally {
    zeroize(dek, kek, sharedSecret);
  }
}

/**
 * Decodes a binary `Uint8Array` or `pqv1$<base64url>` string into raw envelope bytes.
 */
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

/**
 * Inspects the unencrypted 53-byte PQV1 metadata header (e.g. to read `kidHex` for key routing)
 * without performing decapsulation.
 */
export function inspectVaultEnvelope(envelope: Uint8Array | string): ParsedPqv1Header {
  const bytes = decodeVaultEnvelopeBytes(envelope);
  if (bytes.length < PQV1_MIN_ENVELOPE_BYTE_LENGTH) {
    throw new PqcWireFormatError(
      `PQV1 envelope truncated: expected at least ${PQV1_MIN_ENVELOPE_BYTE_LENGTH} bytes, got ${bytes.length}`
    );
  }
  return parsePqv1Header(bytes, PQV1_MAGIC, ALG_ID_XWING_HKDF_AES256GCM);
}

/**
 * Flow 1: Implicit-Rejection-Safe Hybrid Envelope Decryption (`PQV1`).
 *
 * Accepts either a single secret key (`Uint8Array`, Base64URL string, or `EncryptionKeyPair`)
 * or an array of keys (KeyRing) for zero-downtime key rotation via `kid`.
 *
 * Security Invariant:
 * Any tampering in `header`, `kid`, `hkdfSalt`, `wrapIv`, `payloadIv`, `kemCipherText`,
 * `wrappedDek`, `encryptedPayload`, or `aadContext` throws a uniform
 * `PqcAuthenticationError("Envelope authentication failed")`.
 */
export async function decryptVault(
  envelope: Uint8Array | string,
  recipientSecretKey: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  options: DecryptVaultOptions = {}
): Promise<Uint8Array> {
  let bytes: Uint8Array;
  let parsedHeader: ParsedPqv1Header;

  try {
    bytes = decodeVaultEnvelopeBytes(envelope);
    if (bytes.length < PQV1_MIN_ENVELOPE_BYTE_LENGTH) {
      throw new PqcAuthenticationError();
    }
    parsedHeader = parsePqv1Header(bytes, PQV1_MAGIC, ALG_ID_XWING_HKDF_AES256GCM);
  } catch {
    throw new PqcAuthenticationError();
  }

  // Validate secret key structure upfront (throws PqcKeyLengthError / PqcInvalidArgumentError on misuse,
  // or PqcAuthenticationError if kid does not match any key in the ring).
  const matchingSecretKey = resolveMatchingSecretKey(recipientSecretKey, parsedHeader.kid);

  let offset = PQV1_HEADER_BYTE_LENGTH;
  const kemCipherText = bytes.subarray(offset, offset + XWING_CIPHERTEXT_BYTE_LENGTH);
  offset += XWING_CIPHERTEXT_BYTE_LENGTH;

  const wrappedDek = bytes.subarray(offset, offset + WRAPPED_DEK_BYTE_LENGTH);
  offset += WRAPPED_DEK_BYTE_LENGTH;

  const encryptedPayload = bytes.subarray(offset);

  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;
  let dek: Uint8Array | null = null;

  try {
    // Fujisaki-Okamoto implicit rejection: corrupted kemCipherText yields a deterministic
    // pseudorandom sharedSecret rather than throwing, causing AES-GCM unwrap below to fail cleanly.
    sharedSecret = ml_kem768_x25519.decapsulate(kemCipherText, matchingSecretKey);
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
  } catch {
    throw new PqcAuthenticationError();
  } finally {
    zeroize(dek, kek, sharedSecret);
  }
}

/**
 * Convenience wrapper around `decryptVault` that returns a verified UTF-8 string.
 */
export async function decryptVaultToString(
  envelope: Uint8Array | string,
  recipientSecretKey: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  options: DecryptVaultOptions = {}
): Promise<string> {
  const plaintextBytes = await decryptVault(envelope, recipientSecretKey, options);
  try {
    return decodeUtf8(plaintextBytes);
  } catch {
    throw new PqcAuthenticationError();
  }
}

export const pqcVault = {
  generateKeyPair: generateEncryptionKeyPair,
  keyPairFromSecretKey: encryptionKeyPairFromSecretKey,
  encrypt: encryptVault,
  decrypt: decryptVault,
  decryptString: decryptVaultToString,
  inspect: inspectVaultEnvelope,
} as const;
