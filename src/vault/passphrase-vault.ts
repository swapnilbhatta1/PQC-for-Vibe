import { argon2idAsync } from '@noble/hashes/argon2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import {
  AES_GCM_IV_BYTE_LENGTH,
  AES_GCM_TAG_BYTE_LENGTH,
  ALG_ID_ARGON2ID_AES256GCM,
  ARGON2_DEFAULT_MEMORY_KIB,
  ARGON2_DEFAULT_PARALLELISM,
  ARGON2_DEFAULT_PASSES,
  ARGON2_OUTPUT_BYTE_LENGTH,
  ARGON2_SALT_BYTE_LENGTH,
  DOMAIN_PASSPHRASE_KEM_SEED_V1,
  DOMAIN_PASSPHRASE_MASTER_KEY_V1,
  PQP1_MAGIC,
  PQP1_STRING_PREFIX,
  XWING_SECRET_KEY_BYTE_LENGTH,
} from '../constants.js';
import {
  PqcAuthenticationError,
  PqcInvalidArgumentError,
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
import { generateEncryptionKeyPair, type EncryptionKeyPair } from './hybrid-vault.js';

const KEM_SEED_INFO = encodeUtf8(DOMAIN_PASSPHRASE_KEM_SEED_V1);
const MASTER_KEY_INFO = encodeUtf8(DOMAIN_PASSPHRASE_MASTER_KEY_V1);

/**
 * 40-byte canonical PQP1 header:
 * magic ("PQP1", 4B) || algId (0x03, 1B) || memoryKiB (uint32BE, 4B) ||
 * passes (uint16BE, 2B) || parallelism (uint8, 1B) || argonSalt (16B) || iv (12B)
 */
export const PQP1_HEADER_BYTE_LENGTH = 4 + 1 + 4 + 2 + 1 + ARGON2_SALT_BYTE_LENGTH + AES_GCM_IV_BYTE_LENGTH; // 40
export const PQP1_MIN_ENVELOPE_BYTE_LENGTH = PQP1_HEADER_BYTE_LENGTH + AES_GCM_TAG_BYTE_LENGTH; // 56

const MIN_ALLOWED_MEMORY_KIB = 8192; // 8 MiB safety floor
const MAX_ALLOWED_MEMORY_KIB = 1048576; // 1 GiB DoS ceiling
const MIN_ALLOWED_PASSES = 1;
const MAX_ALLOWED_PASSES = 16;
const MIN_ALLOWED_PARALLELISM = 1;
const MAX_ALLOWED_PARALLELISM = 16;

export interface Argon2KdfParams {
  /** Memory cost in KiB (default: 65,536 KiB = 64 MiB) */
  memoryKiB?: number;
  /** Time cost / passes (default: 3) */
  passes?: number;
  /** Parallelism / lanes (default: 1) */
  parallelism?: number;
}

export interface DerivedPassphraseVaultKeys {
  /** 16-byte Argon2id salt (persist alongside user profile or local vault header) */
  argonSalt: Uint8Array;
  /** Deterministically derived X-Wing (ML-KEM-768 + X25519) keypair for zero-knowledge E2EE sync */
  encryptionKeyPair: EncryptionKeyPair;
  /** 32-byte symmetric local master key for wrapping local vault indexes with AES-256-GCM */
  localMasterKey: Uint8Array;
  /** Argon2id parameters used during derivation */
  kdfParams: Required<Argon2KdfParams>;
  /** Wipes `localMasterKey` and `encryptionKeyPair.secretKey` in memory when session locks */
  zeroize: () => void;
}

export interface PassphraseSealOptions extends Argon2KdfParams {
  /** Optional contextual AAD bound into AES-256-GCM authentication */
  aadContext?: string | Uint8Array;
  /** Optional caller-provided 16-byte Argon2id salt */
  salt?: Uint8Array;
}

export interface SealedPassphraseEnvelope {
  /** Compact binary PQP1 envelope */
  bytes: Uint8Array;
  /** Storage-ready `pqpw1$<base64url>` string for localStorage / IndexedDB / AsyncStorage */
  serialized: string;
  /** 16-byte Argon2id salt embedded in header */
  argonSalt: Uint8Array;
}

export interface PassphraseUnsealOptions {
  aadContext?: string | Uint8Array;
}

function validateArgonParams(params: Argon2KdfParams = {}): Required<Argon2KdfParams> {
  const memoryKiB = params.memoryKiB ?? ARGON2_DEFAULT_MEMORY_KIB;
  const passes = params.passes ?? ARGON2_DEFAULT_PASSES;
  const parallelism = params.parallelism ?? ARGON2_DEFAULT_PARALLELISM;

  if (
    !Number.isInteger(memoryKiB) ||
    memoryKiB < MIN_ALLOWED_MEMORY_KIB ||
    memoryKiB > MAX_ALLOWED_MEMORY_KIB
  ) {
    throw new PqcInvalidArgumentError(
      `Argon2id memoryKiB must be between ${MIN_ALLOWED_MEMORY_KIB} and ${MAX_ALLOWED_MEMORY_KIB}`
    );
  }
  if (!Number.isInteger(passes) || passes < MIN_ALLOWED_PASSES || passes > MAX_ALLOWED_PASSES) {
    throw new PqcInvalidArgumentError(
      `Argon2id passes must be between ${MIN_ALLOWED_PASSES} and ${MAX_ALLOWED_PASSES}`
    );
  }
  if (
    !Number.isInteger(parallelism) ||
    parallelism < MIN_ALLOWED_PARALLELISM ||
    parallelism > MAX_ALLOWED_PARALLELISM
  ) {
    throw new PqcInvalidArgumentError(
      `Argon2id parallelism must be between ${MIN_ALLOWED_PARALLELISM} and ${MAX_ALLOWED_PARALLELISM}`
    );
  }

  return { memoryKiB, passes, parallelism };
}

function normalizePassphrase(passphrase: string | Uint8Array): Uint8Array {
  const bytes = typeof passphrase === 'string' ? encodeUtf8(passphrase.normalize('NFKC')) : passphrase;
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new PqcInvalidArgumentError('Passphrase must be a non-empty string or Uint8Array');
  }
  return bytes;
}

function computePqp1Aad(header: Uint8Array, aadContext?: string | Uint8Array): Uint8Array {
  const ctx =
    aadContext === undefined
      ? new Uint8Array(0)
      : typeof aadContext === 'string'
        ? encodeUtf8(aadContext)
        : aadContext;
  return sha256(concatBytes(header, ctx));
}

/**
 * Flow 4: Zero-Knowledge Passphrase Key Hierarchy (`Argon2id` -> `HKDF-SHA512`).
 *
 * 1. Runs memory-hard Argon2id (`64 MiB`, `t=3`, `p=1`, `64B` output by default).
 * 2. Expands via `HKDF-SHA512` into two cryptographically independent keys:
 *    - `hybridKemSeed` (32B) -> derives deterministic X-Wing (`ML-KEM-768 + X25519`) keypair.
 *    - `localMasterKey` (32B) -> wraps local device vault storage with `AES-256-GCM`.
 */
export async function derivePassphraseKeys(
  passphrase: string | Uint8Array,
  salt?: Uint8Array,
  params: Argon2KdfParams = {}
): Promise<DerivedPassphraseVaultKeys> {
  const passphraseBytes = normalizePassphrase(passphrase);
  const kdfParams = validateArgonParams(params);

  let argonSalt: Uint8Array;
  if (salt !== undefined) {
    if (!(salt instanceof Uint8Array) || salt.length !== ARGON2_SALT_BYTE_LENGTH) {
      throw new PqcInvalidArgumentError(
        `Argon2id salt must be exactly ${ARGON2_SALT_BYTE_LENGTH} bytes`
      );
    }
    argonSalt = salt.slice();
  } else {
    argonSalt = randomBytes(ARGON2_SALT_BYTE_LENGTH);
  }

  let argonRoot: Uint8Array | null = null;
  let hybridKemSeed: Uint8Array | null = null;

  try {
    argonRoot = await argon2idAsync(passphraseBytes, argonSalt, {
      m: kdfParams.memoryKiB,
      t: kdfParams.passes,
      p: kdfParams.parallelism,
      dkLen: ARGON2_OUTPUT_BYTE_LENGTH,
    });

    hybridKemSeed = hkdf(
      sha512,
      argonRoot,
      argonSalt,
      KEM_SEED_INFO,
      XWING_SECRET_KEY_BYTE_LENGTH
    );
    const localMasterKey = hkdf(sha512, argonRoot, argonSalt, MASTER_KEY_INFO, 32);
    const encryptionKeyPair = generateEncryptionKeyPair(hybridKemSeed);

    return {
      argonSalt,
      encryptionKeyPair,
      localMasterKey,
      kdfParams,
      zeroize: () => {
        zeroize(localMasterKey, encryptionKeyPair.secretKey);
      },
    };
  } finally {
    if (typeof passphrase === 'string') {
      zeroize(passphraseBytes);
    }
    zeroize(argonRoot, hybridKemSeed);
  }
}

/**
 * Encrypts a local vault payload (browser extension secrets, mobile AsyncStorage, seed backup)
 * directly under a human passphrase using Argon2id + HKDF-SHA512 + AES-256-GCM (`PQP1`).
 */
export async function sealWithPassphrase(
  plaintext: Uint8Array | string,
  passphrase: string | Uint8Array,
  options: PassphraseSealOptions = {}
): Promise<SealedPassphraseEnvelope> {
  const dataBytes = toBytes(plaintext);
  const derived = await derivePassphraseKeys(passphrase, options.salt, options);
  const iv = randomBytes(AES_GCM_IV_BYTE_LENGTH);

  try {
    const header = new Uint8Array(PQP1_HEADER_BYTE_LENGTH);
    const view = new DataView(header.buffer, header.byteOffset, header.byteLength);

    header.set(PQP1_MAGIC, 0);
    header[4] = ALG_ID_ARGON2ID_AES256GCM;
    view.setUint32(5, derived.kdfParams.memoryKiB, false);
    view.setUint16(9, derived.kdfParams.passes, false);
    header[11] = derived.kdfParams.parallelism;
    header.set(derived.argonSalt, 12);
    header.set(iv, 28);

    const effectiveAad = computePqp1Aad(header, options.aadContext);

    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toBufferSource(derived.localMasterKey),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const cipherBuf = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(iv),
        additionalData: toBufferSource(effectiveAad),
        tagLength: 128,
      },
      cryptoKey,
      toBufferSource(dataBytes)
    );

    const bytes = concatBytes(header, new Uint8Array(cipherBuf));
    return {
      bytes,
      serialized: `${PQP1_STRING_PREFIX}${toBase64Url(bytes)}`,
      argonSalt: derived.argonSalt,
    };
  } finally {
    derived.zeroize();
  }
}

/**
 * Decrypts a `PQP1` / `pqpw1$<base64url>` local passphrase vault envelope.
 * Throws uniform `PqcAuthenticationError` on wrong passphrase, tampered header, or AAD mismatch.
 */
export async function unsealWithPassphrase(
  envelope: Uint8Array | string,
  passphrase: string | Uint8Array,
  options: PassphraseUnsealOptions = {}
): Promise<Uint8Array> {
  // Validate passphrase argument first so empty passphrases throw PqcInvalidArgumentError
  const passphraseCheck = normalizePassphrase(passphrase);
  if (typeof passphrase === 'string') {
    zeroize(passphraseCheck);
  }

  let bytes: Uint8Array;
  try {
    if (typeof envelope === 'string') {
      if (!envelope.startsWith(PQP1_STRING_PREFIX)) {
        throw new PqcWireFormatError('Invalid passphrase vault prefix');
      }
      bytes = fromBase64Url(envelope.slice(PQP1_STRING_PREFIX.length));
    } else if (envelope instanceof Uint8Array) {
      bytes = envelope;
    } else {
      throw new PqcWireFormatError('Invalid passphrase vault input');
    }
  } catch {
    throw new PqcAuthenticationError();
  }

  if (
    bytes.length < PQP1_MIN_ENVELOPE_BYTE_LENGTH ||
    !constantTimeEqual(bytes.subarray(0, 4), PQP1_MAGIC) ||
    bytes[4] !== ALG_ID_ARGON2ID_AES256GCM
  ) {
    throw new PqcAuthenticationError();
  }

  const header = bytes.slice(0, PQP1_HEADER_BYTE_LENGTH);
  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const memoryKiB = view.getUint32(5, false);
  const passes = view.getUint16(9, false);
  const parallelism = header[11]!;
  const argonSalt = header.slice(12, 28);
  const iv = header.slice(28, 40);
  const ciphertext = bytes.subarray(PQP1_HEADER_BYTE_LENGTH);

  let derived: DerivedPassphraseVaultKeys | null = null;
  try {
    // Reject out-of-bounds DoS KDF parameters inside untrusted headers cleanly
    validateArgonParams({ memoryKiB, passes, parallelism });
    derived = await derivePassphraseKeys(passphrase, argonSalt, {
      memoryKiB,
      passes,
      parallelism,
    });

    const effectiveAad = computePqp1Aad(header, options.aadContext);
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toBufferSource(derived.localMasterKey),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plainBuf = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(iv),
        additionalData: toBufferSource(effectiveAad),
        tagLength: 128,
      },
      cryptoKey,
      toBufferSource(ciphertext)
    );
    return new Uint8Array(plainBuf);
  } catch {
    throw new PqcAuthenticationError();
  } finally {
    derived?.zeroize();
  }
}

export async function unsealWithPassphraseToString(
  envelope: Uint8Array | string,
  passphrase: string | Uint8Array,
  options: PassphraseUnsealOptions = {}
): Promise<string> {
  const plain = await unsealWithPassphrase(envelope, passphrase, options);
  try {
    return decodeUtf8(plain);
  } catch {
    throw new PqcAuthenticationError();
  }
}

export const pqcPassphraseVault = {
  deriveKeys: derivePassphraseKeys,
  seal: sealWithPassphrase,
  unseal: unsealWithPassphrase,
  unsealString: unsealWithPassphraseToString,
} as const;
