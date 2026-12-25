/**
 * Canonical Wire Constants, Byte Lengths, and NIST FIPS Domain Separation Labels.
 *
 * Every constant in this module corresponds strictly to standardized parameters:
 * - FIPS 203: ML-KEM-768 + RFC 7748 X25519 (X-Wing Hybrid KEM)
 * - FIPS 204: ML-DSA-65 + RFC 8032 Ed25519 (Hybrid Digital Signatures)
 * - FIPS 205: SLH-DSA-SHA2-128s + RFC 8032 Ed25519 (Archival Stateless Hash Signatures)
 * - RFC 9106: Argon2id Memory-Hard Key Derivation
 */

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

/** Token version prefix for Flow 2 quantum-safe session/auth tokens */
export const PQT1_TOKEN_PREFIX = 'pqt1';

/** Default license key prefix */
export const DEFAULT_LICENSE_PREFIX = 'PQLIC';

// ---------------------------------------------------------------------------
// Wire Algorithm Identifiers
// ---------------------------------------------------------------------------

/** 0x01 = X-Wing (ML-KEM-768 + X25519) + HKDF-SHA256 + AES-256-GCM */
export const ALG_ID_XWING_HKDF_AES256GCM = 0x01;

/** 0x02 = X-Wing (ML-KEM-768 + X25519) + HKDF-SHA256 + Chunked AES-256-GCM Stream */
export const ALG_ID_XWING_STREAM_AES256GCM = 0x02;

/** 0x03 = Argon2id + HKDF-SHA512 + AES-256-GCM Local Passphrase Vault */
export const ALG_ID_ARGON2ID_AES256GCM = 0x03;

// ---------------------------------------------------------------------------
// Symmetric & Envelope Header Byte Lengths (Flow 1)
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
// X-Wing Hybrid KEM (ML-KEM-768 + X25519) Byte Lengths (FIPS 203 + RFC 7748)
// ---------------------------------------------------------------------------

export const ML_KEM768_PUBLIC_KEY_BYTE_LENGTH = 1184;
export const ML_KEM768_CIPHERTEXT_BYTE_LENGTH = 1088;
export const X25519_PUBLIC_KEY_BYTE_LENGTH = 32;
export const X25519_SECRET_KEY_BYTE_LENGTH = 32;

/** 1,184B ML-KEM-768 encapsulation key + 32B X25519 public key = 1,216 bytes */
export const XWING_PUBLIC_KEY_BYTE_LENGTH =
  ML_KEM768_PUBLIC_KEY_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH; // 1216

/** 32-byte expandable X-Wing secret seed */
export const XWING_SECRET_KEY_BYTE_LENGTH = 32;

/** 1,088B ML-KEM-768 ciphertext + 32B X25519 ephemeral public key = 1,120 bytes */
export const XWING_CIPHERTEXT_BYTE_LENGTH =
  ML_KEM768_CIPHERTEXT_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH; // 1120

export const XWING_SHARED_SECRET_BYTE_LENGTH = 32;

/** Minimum valid PQV1 binary envelope length (empty 0-byte payload -> 16B GCM tag) */
export const PQV1_MIN_ENVELOPE_BYTE_LENGTH =
  PQV1_HEADER_BYTE_LENGTH +
  XWING_CIPHERTEXT_BYTE_LENGTH +
  WRAPPED_DEK_BYTE_LENGTH +
  AES_GCM_TAG_BYTE_LENGTH; // 53 + 1120 + 48 + 16 = 1237

// ---------------------------------------------------------------------------
// Hybrid Digital Signatures: Ed25519 + ML-DSA-65 (FIPS 204 + RFC 8032)
// ---------------------------------------------------------------------------

export const ED25519_PUBLIC_KEY_BYTE_LENGTH = 32;
export const ED25519_SECRET_KEY_BYTE_LENGTH = 32;
export const ED25519_SIGNATURE_BYTE_LENGTH = 64;

export const ML_DSA65_SEED_BYTE_LENGTH = 32;
export const ML_DSA65_PUBLIC_KEY_BYTE_LENGTH = 1952;
export const ML_DSA65_SECRET_KEY_BYTE_LENGTH = 4032;
export const ML_DSA65_SIGNATURE_BYTE_LENGTH = 3309;

/** Combined Hybrid Public Key: Ed25519 (32B) || ML-DSA-65 (1,952B) = 1,984 bytes */
export const HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH =
  ED25519_PUBLIC_KEY_BYTE_LENGTH + ML_DSA65_PUBLIC_KEY_BYTE_LENGTH; // 1984

/** Combined Hybrid Secret Key: Ed25519 (32B) || ML-DSA-65 (4,032B) = 4,064 bytes */
export const HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SECRET_KEY_BYTE_LENGTH; // 4064

/** Compact Dual Seed: Ed25519 seed (32B) || ML-DSA-65 seed (32B) = 64 bytes */
export const HYBRID_SIGN_SEED_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + ML_DSA65_SEED_BYTE_LENGTH; // 64

/** Combined Dual Signature: Ed25519 (64B) || ML-DSA-65 (3,309B) = 3,373 bytes */
export const HYBRID_SIGNATURE_BYTE_LENGTH =
  ED25519_SIGNATURE_BYTE_LENGTH + ML_DSA65_SIGNATURE_BYTE_LENGTH; // 3373

// ---------------------------------------------------------------------------
// Archival Dual Signatures: Ed25519 + SLH-DSA-SHA2-128s (FIPS 205 + RFC 8032)
// ---------------------------------------------------------------------------

export const SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH = 32;
export const SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH = 64;
export const SLH_DSA_128S_SEED_BYTE_LENGTH = 48; // 3 * n (n = 16 for 128s)
export const SLH_DSA_128S_SIGNATURE_BYTE_LENGTH = 7856;

/** Combined Archival Public Key: Ed25519 (32B) || SLH-DSA-SHA2-128s (32B) = 64 bytes */
export const ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH =
  ED25519_PUBLIC_KEY_BYTE_LENGTH + SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH; // 64

/** Combined Archival Secret Key: Ed25519 (32B) || SLH-DSA-SHA2-128s (64B) = 96 bytes */
export const ARCHIVAL_SECRET_KEY_BYTE_LENGTH =
  ED25519_SECRET_KEY_BYTE_LENGTH + SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH; // 96

/** Combined Archival Signature: Ed25519 (64B) || SLH-DSA-SHA2-128s (7,856B) = 7,920 bytes */
export const ARCHIVAL_SIGNATURE_BYTE_LENGTH =
  ED25519_SIGNATURE_BYTE_LENGTH + SLH_DSA_128S_SIGNATURE_BYTE_LENGTH; // 7920

// ---------------------------------------------------------------------------
// Passphrase Vault (Flow 4 — Argon2id + HKDF-SHA512) & Streaming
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
