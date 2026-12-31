/**
 * PQC-for-Vibe v2.0.1 — Universal Post-Quantum Cryptography SDK & Vibe-Coding Auditor
 *
 * Runtime Portability Guarantee:
 * This root entry point (`pqc-for-vibe`) imports ZERO `node:fs`, `node:path`, or `node:child_process`
 * modules and executes identically across Node.js 20+, Bun, Deno, Cloudflare Workers, Vercel Edge, and Browsers.
 *
 * Node.js filesystem keyrings (`FileKeyRingProvider`) are isolated under `pqc-for-vibe/node`,
 * and pure-PQC direct primitives (`ML-KEM`, `ML-DSA`, `SLH-DSA`) are exposed under `pqc-for-vibe/core`.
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
  CNSA_2_0_CRYPTO_POLICY,
  createCryptoPolicy,
  DEFAULT_CRYPTO_POLICY,
  enforceArchivalSuitePolicy,
  enforceKemSuitePolicy,
  enforceKeyIdPolicy,
  enforceSignatureSuitePolicy,
  getGlobalCryptoPolicy,
  resolveEffectivePolicy,
  setGlobalCryptoPolicy,
  type CryptoPolicy,
} from './policy/crypto-policy.js';

export {
  isSecretKeyHandle,
  SecretKeyHandle,
  type ManagedSuiteId,
  type SecretKeyHandleMetadata,
} from './keys/handle.js';

export {
  InMemoryKeyRingProvider,
  isKeyProvider,
  type InMemoryKeyRingOptions,
  type KeyAuditEvent,
  type KeyLifecycleStatus,
  type KeyMetadata,
  type KeyProvider,
} from './keys/provider.js';

export {
  formatStandardsTable,
  getClassicalDeprecationTimeline,
  getPqcStandard,
  listPqcStandards,
  pqcStandards,
  type ClassicalDeprecationTimeline,
  type ListStandardsFilter,
  type PqcRegistryDocument,
  type PqcStandardRecord,
} from './standards/registry.js';

export {
  getHybridKemSuite,
  getHybridKemSuiteByAlgId,
  HYBRID_KEM_SUITES,
  inferHybridKemSuiteFromPublicKey,
  ml_kem1024_x25519,
  ml_kem512_x25519,
  validateHybridKemPublicKey,
  type HybridKemSuiteSpec,
} from './vault/kem-suites.js';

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
  type InspectedVaultEnvelope,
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
  buildClassicalContextualTranscript,
  buildEd25519ContextualTranscript,
  deriveSigningPublicKey,
  generateSigningKeyPair,
  getHybridSignatureSuite,
  HYBRID_SIGNATURE_SUITES,
  hybridSign,
  hybridSignBase64Url,
  hybridVerify,
  normalizeSigningPublicKey,
  normalizeSigningSecretKey,
  normalizeSigningSecretKeyForSuite,
  pqcSign,
  resolveSigningPublicKeyAndSuite,
  signWithContextBytes,
  signWithDomainContext,
  validateContextString,
  verifyWithDomainContext,
  type HybridSignatureSuiteSpec,
  type HybridSignOptions,
  type HybridVerifyOptions,
  type SigningKeyPair,
  type SigningSecretKeyInput,
} from './sign/hybrid-sign.js';

export {
  issueToken,
  issueTokenWithProvider,
  pqcToken,
  verifyToken,
  verifyTokenOrThrow,
  verifyTokenWithProvider,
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
  verifyWebhookWithStore,
  type ClaimWebhookNonce,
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
  ARCHIVAL_SIGNATURE_SUITES,
  generateArchivalKeyPair,
  getArchivalSuite,
  pqcArchivalSign,
  signArchivalDocument,
  verifyArchivalDocument,
  type ArchivalDocumentMetadataInput,
  type ArchivalKeyPair,
  type ArchivalManifest,
  type ArchivalSignatureBundle,
  type ArchivalSuiteSpec,
  type VerifyArchivalOptions,
} from './sign/archival.js';

export {
  AUDIT_RULES,
  type AuditRule,
  type AuditSeverity,
  type CryptoPrimitiveType,
  type MigrationStatus,
} from './audit/rules.js';

export {
  buildHndlMigrationReport,
  classifyFindingHndlRole,
  evaluateMoscaTheorem,
  type CryptographicRole,
  type HndlClassification,
  type HndlExposureLevel,
  type HndlMigrationReport,
  type MigrationPriority,
  type MoscaParameters,
  type MoscaTheoremEvaluation,
  type PrioritizedMigrationItem,
} from './audit/hndl.js';

export {
  detectProtocolConfigKind,
  validateProtocolConfigText,
  type ProtocolConfigIssue,
  type ProtocolConfigKind,
  type ProtocolConfigValidationReport,
} from './audit/protocol-config.js';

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
