/**
 * Canonical Wire Constants, Multi-Level Suite Identifiers, Byte Lengths,
 * and NIST FIPS Domain Separation Labels (v1.0 -> v1.3 Backward Compatible).
 *
 * Standards:
 * - FIPS 203: ML-KEM-512 (Level 1), ML-KEM-768 (Level 3), ML-KEM-1024 (Level 5)
 * - FIPS 204: ML-DSA-44 (Level 2), ML-DSA-65 (Level 3), ML-DSA-87 (Level 5)
 * - FIPS 205: All 12 SLH-DSA SHA2 & SHAKE parameter sets (Levels 1, 3, 5)
 * - Classical Hybrids: RFC 7748 X25519, RFC 8032 Ed25519, FIPS 186-5 P-256 & P-384
 * - RFC 9106: Argon2id Memory-Hard Key Derivation
 */

export type NistSecurityLevel = 1 | 2 | 3 | 5;

export type KemSuiteId =
  | 'x-wing'
  | 'ml-kem-512-x25519'
  | 'ml-kem-768-p256'
  | 'ml-kem-1024-x25519'
  | 'ml-kem-1024-p384';

export type SignatureSuiteId =
  | 'ed25519-ml-dsa-44'
  | 'ed25519-ml-dsa-65'
  | 'p256-ml-dsa-65'
  | 'ed25519-ml-dsa-87';

export type SlhDsaParamSetId =
  | 'slh-dsa-sha2-128s'
  | 'slh-dsa-sha2-128f'
  | 'slh-dsa-sha2-192s'
  | 'slh-dsa-sha2-192f'
  | 'slh-dsa-sha2-256s'
  | 'slh-dsa-sha2-256f'
  | 'slh-dsa-shake-128s'
  | 'slh-dsa-shake-128f'
  | 'slh-dsa-shake-192s'
  | 'slh-dsa-shake-192f'
  | 'slh-dsa-shake-256s'
  | 'slh-dsa-shake-256f';

export type ArchivalSuiteId = `ed25519-${SlhDsaParamSetId}`;

// ---------------------------------------------------------------------------
// Wire Magic Headers & String Prefixes
// ---------------------------------------------------------------------------

/** 4-byte ASCII magic header for Flow 1 Hybrid Envelope ("PQV1") */
export const PQV1_MAGIC = new Uint8Array([0x50, 0x51, 0x56, 0x31]);
export const PQV1_MAGIC_ASCII = 'PQV1';
export const PQV1_STRING_PREFIX = 'pqv1$';

/** 4-byte ASCII magic header for Chunked Stream Envelope ("PQS1") */
export const PQS1_MAGIC = new Uint8Array([0x50, 0x51, 0x53, 0x31]);
export const PQS1_MAGIC_ASCII = 'PQS1';

/** 4-byte ASCII magic header for Passphrase Vault ("PQP1") */
export const PQP1_MAGIC = new Uint8Array([0x50, 0x51, 0x50, 0x31]);
export const PQP1_STRING_PREFIX = 'pqpw1$';

/** Public key string prefix for safe metadata/CLI display */
export const PQPK1_PUBLIC_KEY_PREFIX = 'pqpk1$';

/** Token version prefixes */
export const PQT1_TOKEN_PREFIX = 'pqt1';

/** Default license key prefix */
export const DEFAULT_LICENSE_PREFIX = 'PQLIC';

// ---------------------------------------------------------------------------
// Wire Algorithm Identifiers (PQV1, PQS1, PQP1 & Hybrid Signatures)
// ---------------------------------------------------------------------------

/** PQV1 0x01 = X-Wing (ML-KEM-768 + X25519) + HKDF-SHA256 + AES-256-GCM (v1.0.0 Default) */
export const ALG_ID_XWING_HKDF_AES256GCM = 0x01;
/** PQV1 0x02 = ML-KEM-512 + X25519 + HKDF-SHA256 + AES-256-GCM (Level 1 IoT/Mobile) */
export const ALG_ID_MLKEM512_X25519_AES256GCM = 0x02;
/** PQV1 0x03 = ML-KEM-768 + P-256 + HKDF-SHA256 + AES-256-GCM (Level 3 Enterprise NIST) */
export const ALG_ID_MLKEM768_P256_AES256GCM = 0x03;
/** PQV1 0x04 = ML-KEM-1024 + X25519 + HKDF-SHA256 + AES-256-GCM (Level 5 Long-Horizon) */
export const ALG_ID_MLKEM1024_X25519_AES256GCM = 0x04;
/** PQV1 0x05 = ML-KEM-1024 + P-384 + HKDF-SHA256 + AES-256-GCM (Level 5 CNSA 2.0 Alignment) */
export const ALG_ID_MLKEM1024_P384_AES256GCM = 0x05;

/** PQS1 0x02 = v1.0.0 Default X-Wing Chunked Stream AEAD */
export const ALG_ID_XWING_STREAM_AES256GCM = 0x02;

/** PQP1 0x03 = Argon2id + HKDF-SHA512 + AES-256-GCM Local Passphrase Vault */
export const ALG_ID_ARGON2ID_AES256GCM = 0x03;

/** Hybrid Signature Wire Suite IDs */
export const SIG_ALG_ID_ED25519_MLDSA44 = 0x01;
export const SIG_ALG_ID_ED25519_MLDSA65 = 0x02;
export const SIG_ALG_ID_P256_MLDSA65 = 0x03;
export const SIG_ALG_ID_ED25519_MLDSA87 = 0x04;

// ---------------------------------------------------------------------------
// Symmetric & Envelope Header Byte Lengths
// ---------------------------------------------------------------------------

export const KID_BYTE_LENGTH = 8;
export const HKDF_SALT_BYTE_LENGTH = 16;
export const AES_GCM_IV_BYTE_LENGTH = 12;
export const AES_GCM_TAG_BYTE_LENGTH = 16;
export const DEK_BYTE_LENGTH = 32;
export const KEK_BYTE_LENGTH = 32;

/** 32-byte DEK + 16-byte AES-GCM authentication tag */
export const WRAPPED_DEK_BYTE_LENGTH = DEK_BYTE_LENGTH + AES_GCM_TAG_BYTE_LENGTH; // 48

/**
 * Canonical 53-byte PQV1 binary header:
 * magic (4B) || algId (1B) || kid (8B) || hkdfSalt (16B) || wrapIv (12B) || payloadIv (12B)
 */
export const PQV1_HEADER_BYTE_LENGTH =
  4 + 1 + KID_BYTE_LENGTH + HKDF_SALT_BYTE_LENGTH + AES_GCM_IV_BYTE_LENGTH + AES_GCM_IV_BYTE_LENGTH; // 53

// ---------------------------------------------------------------------------
// FIPS 203 ML-KEM & Hybrid KEM Byte Lengths
// ---------------------------------------------------------------------------

/** FIPS 203 Prime Modulus q = 3329 */
export const ML_KEM_PRIME_Q = 3329;

export const ML_KEM512_PUBLIC_KEY_BYTE_LENGTH = 800;
export const ML_KEM512_SECRET_KEY_BYTE_LENGTH = 1632;
export const ML_KEM512_CIPHERTEXT_BYTE_LENGTH = 768;

export const ML_KEM768_PUBLIC_KEY_BYTE_LENGTH = 1184;
export const ML_KEM768_SECRET_KEY_BYTE_LENGTH = 2400;
export const ML_KEM768_CIPHERTEXT_BYTE_LENGTH = 1088;

export const ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH = 1568;
export const ML_KEM1024_SECRET_KEY_BYTE_LENGTH = 3168;
export const ML_KEM1024_CIPHERTEXT_BYTE_LENGTH = 1568;

export const X25519_PUBLIC_KEY_BYTE_LENGTH = 32;
export const X25519_SECRET_KEY_BYTE_LENGTH = 32;

export const P256_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH = 65;
export const P256_COMPRESSED_PUBLIC_KEY_BYTE_LENGTH = 33;
export const P256_SECRET_KEY_BYTE_LENGTH = 32;
export const P256_SIGNATURE_BYTE_LENGTH = 64;

export const P384_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH = 97;
export const P384_SECRET_KEY_BYTE_LENGTH = 48;

/** 1,184B ML-KEM-768 encapsulation key + 32B X25519 public key = 1,216 bytes */
export const XWING_PUBLIC_KEY_BYTE_LENGTH =
  ML_KEM768_PUBLIC_KEY_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH; // 1216

/** 32-byte expandable hybrid KEM root seed */
export const XWING_SECRET_KEY_BYTE_LENGTH = 32;
export const HYBRID_KEM_SEED_BYTE_LENGTH = 32;

/** 1,088B ML-KEM-768 ciphertext + 32B X25519 ephemeral public key = 1,120 bytes */
export const XWING_CIPHERTEXT_BYTE_LENGTH =
  ML_KEM768_CIPHERTEXT_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH; // 1120

export const XWING_SHARED_SECRET_BYTE_LENGTH = 32;

/** Minimum valid X-Wing PQV1 binary envelope length (empty 0-byte payload -> 16B GCM tag) */
export const PQV1_MIN_ENVELOPE_BYTE_LENGTH =
  PQV1_HEADER_BYTE_LENGTH +
  XWING_CIPHERTEXT_BYTE_LENGTH +
  WRAPPED_DEK_BYTE_LENGTH +
  AES_GCM_TAG_BYTE_LENGTH; // 1237

// ---------------------------------------------------------------------------
// FIPS 204 ML-DSA & Hybrid Digital Signature Byte Lengths
// ---------------------------------------------------------------------------

export const ED25519_PUBLIC_KEY_BYTE_LENGTH = 32;
export const ED25519_SECRET_KEY_BYTE_LENGTH = 32;
export const ED25519_SIGNATURE_BYTE_LENGTH = 64;

export const ML_DSA44_PUBLIC_KEY_BYTE_LENGTH = 1312;
export const ML_DSA44_SECRET_KEY_BYTE_LENGTH = 2560;
export const ML_DSA44_SIGNATURE_BYTE_LENGTH = 2420;

export const ML_DSA65_SEED_BYTE_LENGTH = 32;
export const ML_DSA65_PUBLIC_KEY_BYTE_LENGTH = 1952;
export const ML_DSA65_SECRET_KEY_BYTE_LENGTH = 4032;
export const ML_DSA65_SIGNATURE_BYTE_LENGTH = 3309;

export const ML_DSA87_PUBLIC_KEY_BYTE_LENGTH = 2592;
export const ML_DSA87_SECRET_KEY_BYTE_LENGTH = 4896;
export const ML_DSA87_SIGNATURE_BYTE_LENGTH = 4627;

/** Default Level 3 Combined Hybrid Public Key: Ed25519 (32B) || ML-DSA-65 (1,952B) = 1,984 bytes */
export const HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH =
  ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA65_PUBLIC_KEY_BYTE_LENGTH; // 1984

/** Default Level 3 Combined Hybrid Secret Key: Ed25519 (32B) || ML-DSA-65 (4,032B) = 4,064 bytes */
export const HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SECRET_KEY_BYTE_LENGTH; // 4064

/** Compact Dual Seed: Classical seed (32B) || ML-DSA seed (32B) = 64 bytes */
export const HYBRID_SIGN_SEED_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SEED_BYTE_LENGTH; // 64

/** Default Level 3 Combined Dual Signature: Ed25519 (64B) || ML-DSA-65 (3,309B) = 3,373 bytes */
export const HYBRID_SIGNATURE_BYTE_LENGTH =
  ED25519_SIGNATURE_BYTE_LENGTH + ML_DSA65_SIGNATURE_BYTE_LENGTH; // 3373

// ---------------------------------------------------------------------------
// FIPS 205 Archival Dual Signatures Default (Ed25519 + SLH-DSA-SHA2-128s)
// ---------------------------------------------------------------------------

export const SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH = 32;
export const SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH = 64;
export const SLH_DSA_128S_SEED_BYTE_LENGTH = 48;
export const SLH_DSA_128S_SIGNATURE_BYTE_LENGTH = 7856;

export const ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH =
  ED25519_PUBLIC_KEY_BYTE_LENGTH + SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH; // 64

export const ARCHIVAL_SECRET_KEY_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH; // 96

export const ARCHIVAL_SIGNATURE_BYTE_LENGTH =
  ED25519_SIGNATURE_BYTE_LENGTH + SLH_DSA_128S_SIGNATURE_BYTE_LENGTH; // 7920

// ---------------------------------------------------------------------------
// Passphrase Vault (Flow 4) & Streaming
// ---------------------------------------------------------------------------

export const ARGON2_SALT_BYTE_LENGTH = 16;
export const ARGON2_DEFAULT_MEMORY_KIB = 65536; // 64 MiB
export const ARGON2_DEFAULT_PASSES = 3;
export const ARGON2_DEFAULT_PARALLELISM = 1;
export const ARGON2_OUTPUT_BYTE_LENGTH = 64;

export const STREAM_DEFAULT_CHUNK_BYTE_LENGTH = 65536; // 64 KiB
export const STREAM_MIN_CHUNK_BYTE_LENGTH = 1024; // 1 KiB
export const STREAM_MAX_CHUNK_BYTE_LENGTH = 16 * 1024 * 1024; // 16 MiB

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const WEBHOOK_NONCE_BYTE_LENGTH = 16;

/** FIPS 204 / FIPS 205 maximum domain-separation context length */
export const MAX_SIGNATURE_CONTEXT_BYTE_LENGTH = 255;

// ---------------------------------------------------------------------------
// Strict Domain Separation Labels
// ---------------------------------------------------------------------------

export const DOMAIN_ENVELOPE_KEK_V1 = 'pqc-vibe:envelope:kek:v1';
export const DOMAIN_STREAM_KEK_V1 = 'pqc-vibe:stream:kek:v1';

export const DOMAIN_TOKEN_V1 = 'pqc-vibe:token:v1';
export const DOMAIN_WEBHOOK_V1 = 'pqc-vibe:webhook:v1';
export const DOMAIN_LICENSE_V1 = 'pqc-vibe:license:v1';
export const DOMAIN_SIGN_PREFIX_V1 = 'pqc-vibe:sign:v1:';
export const DOMAIN_ARCHIVAL_V1 = 'pqc-vibe:archival:v1';

export const DOMAIN_PASSPHRASE_KEM_SEED_V1 = 'pqc-vibe:passphrase:kem-seed:v1';
export const DOMAIN_PASSPHRASE_MASTER_KEY_V1 = 'pqc-vibe:passphrase:master-key:v1';
