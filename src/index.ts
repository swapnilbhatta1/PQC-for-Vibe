/**
 * PQC-for-Vibe — Universal Post-Quantum Cryptography SDK & Vibe-Coding Auditor
 *
 * Standards Implemented:
 * - NIST FIPS 203 (ML-KEM-768) + RFC 7748 (X25519) via X-Wing Hybrid KEM
 * - NIST FIPS 204 (ML-DSA-65) + RFC 8032 (Ed25519) Strict AND-Verified Hybrid Signatures
 * - NIST FIPS 205 (SLH-DSA-SHA2-128s) + RFC 8032 (Ed25519) 30-Year Archival Dual Signatures
 * - RFC 9106 (Argon2id) + RFC 5869 (HKDF) + WebCrypto AES-256-GCM
 * - OWASP CycloneDX v1.6 Cryptographic Bill of Materials (CBOM)
 */

export * from './constants.js';
export * from './errors.js';

export {
  concatBytes,
  constantTimeEqual,
  constantTimeStringEqual,
  decodeUtf8,
  encodeUtf8,
  fromBase64Url,
  fromHex,
  randomBytes,
  toBase64Url,
  toBytes,
  toHex,
  zeroize,
} from './utils/encoding.js';

export {
  computeEffectiveAad,
  computeKeyId,
  formatKeyId,
  parsePqv1Header,
  serializePqv1Header,
  type ParsedPqv1Header,
  type Pqv1HeaderParams,
} from './utils/header.js';

export {
  decodeVaultEnvelopeBytes,
  decryptVault,
  decryptVaultToString,
  encryptionKeyPairFromSecretKey,
  encryptVault,
  generateEncryptionKeyPair,
  inspectVaultEnvelope,
  pqcVault,
  type DecryptionKeyCandidate,
  type DecryptVaultOptions,
  type EncryptedVaultEnvelope,
  type EncryptionKeyPair,
  type EncryptVaultOptions,
} from './vault/hybrid-vault.js';

export {
  derivePassphraseKeys,
  PQP1_HEADER_BYTE_LENGTH,
  PQP1_MIN_ENVELOPE_BYTE_LENGTH,
  pqcPassphraseVault,
  sealWithPassphrase,
  unsealWithPassphrase,
  unsealWithPassphraseToString,
  type Argon2KdfParams,
  type DerivedPassphraseVaultKeys,
  type PassphraseSealOptions,
  type PassphraseUnsealOptions,
  type SealedPassphraseEnvelope,
} from './vault/passphrase-vault.js';

export {
  decryptLargePayload,
  decryptStream,
  encryptLargePayload,
  encryptStream,
  PQS1_PREAMBLE_BYTE_LENGTH,
  pqcStream,
  type DecryptStreamOptions,
  type EncryptStreamOptions,
} from './vault/stream-vault.js';

export {
  buildEd25519ContextualTranscript,
  deriveSigningPublicKey,
  generateSigningKeyPair,
  hybridSign,
  hybridSignBase64Url,
  hybridVerify,
  normalizeSigningPublicKey,
  normalizeSigningSecretKey,
  pqcSign,
  signWithDomainContext,
  validateContextString,
  verifyWithDomainContext,
  type HybridSignOptions,
  type HybridVerifyOptions,
  type SigningKeyPair,
} from './sign/hybrid-sign.js';

export {
  issueToken,
  pqcToken,
  verifyToken,
  verifyTokenOrThrow,
  type IssueTokenOptions,
  type StandardTokenClaims,
  type VerifiedTokenClaims,
  type VerifyTokenOptions,
} from './sign/token.js';

export {
  pqcWebhook,
  signWebhookPayload,
  verifyWebhookPayload,
  verifyWebhookPayloadOrThrow,
  type SignedWebhookHeaders,
  type SignWebhookOptions,
  type VerifyWebhookOptions,
  type WebhookSignatureInput,
} from './sign/webhook.js';

export {
  generateLicense,
  pqcLicense,
  verifyLicense,
  verifyLicenseOrThrow,
  type GeneratedLicenseBundle,
  type GenerateLicenseParams,
  type LicenseClaims,
  type VerifyLicenseOptions,
} from './sign/license.js';

export {
  generateArchivalKeyPair,
  pqcArchivalSign,
  signArchivalDocument,
  verifyArchivalDocument,
  type ArchivalDocumentMetadataInput,
  type ArchivalKeyPair,
  type ArchivalManifest,
  type ArchivalSignatureBundle,
} from './sign/archival.js';

export {
  AUDIT_RULES,
  type AuditRule,
  type AuditSeverity,
  type CryptoPrimitiveType,
  type MigrationStatus,
} from './audit/rules.js';

export {
  computeQuantumReadinessScore,
  formatTerminalScorecard,
  scanCodebase,
  scanSourceText,
  type AuditFinding,
  type AuditSummaryReport,
  type ReadinessGrade,
  type ScanCodebaseOptions,
} from './audit/scanner.js';

export {
  generateCycloneDxCbom,
  type CycloneDxCbomComponent,
  type CycloneDxCbomDocument,
  type CycloneDxCbomVulnerability,
} from './audit/cbom.js';
