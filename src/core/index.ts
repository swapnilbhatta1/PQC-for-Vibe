/**
 * Pure Standardized NIST Post-Quantum Primitives Subpath (`pqc-for-vibe/core`).
 *
 * Exposes direct, validated access to finalized NIST FIPS 203 (ML-KEM-512/768/1024),
 * FIPS 204 (ML-DSA-44/65/87), and FIPS 205 (all 12 SLH-DSA SHA2/SHAKE parameter sets)
 * for pure-PQC CNSA 2.0 workflows, protocol research, and ACVP KAT testing.
 *
 * NOTE: For general application encryption, tokens, webhooks, and licenses, prefer the
 * default Hybrid Mode APIs exported from the root `pqc-for-vibe` entry point.
 */

export {
  coreKem,
  getMlKemSpec,
  ML_KEM_SPECS,
  mlKemDecapsulate,
  mlKemEncapsulate,
  mlKemKeygen,
  validateMlKemDecapsulationKey,
  validateMlKemEncapsulationKey,
  type MlKemSpec,
  type PureMlKemVariant,
} from './kem.js';

export {
  assertSupportedDsaVariant,
  coreDsa,
  getMlDsaSpec,
  ML_DSA_SPECS,
  mlDsaKeygen,
  mlDsaSign,
  mlDsaVerify,
  type MlDsaSpec,
  type PureMlDsaSignOptions,
  type PureMlDsaVariant,
  type PureMlDsaVerifyOptions,
} from './dsa.js';

export {
  coreSlhDsa,
  getSlhDsaSpec,
  SLH_DSA_SPECS,
  slhDsaKeygen,
  slhDsaSign,
  slhDsaVerify,
  type PureSlhDsaSignOptions,
  type PureSlhDsaVerifyOptions,
  type SlhDsaSpec,
} from './slh-dsa.js';
