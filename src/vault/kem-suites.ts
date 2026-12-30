import { x25519 } from '@noble/curves/ed25519.js';
import { p256, p384 } from '@noble/curves/nist.js';
import { sha3_256, shake256 } from '@noble/hashes/sha3.js';
import {
  _ecdhKem,
  combineKEMS,
  expandSeedXof,
  ml_kem1024_p384,
  ml_kem768_p256,
  ml_kem768_x25519,
} from '@noble/post-quantum/hybrid.js';
import { ml_kem512, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import type { KEM } from '@noble/post-quantum/utils.js';
import {
  ALG_ID_MLKEM1024_P384_AES256GCM,
  ALG_ID_MLKEM1024_X25519_AES256GCM,
  ALG_ID_MLKEM512_X25519_AES256GCM,
  ALG_ID_MLKEM768_P256_AES256GCM,
  ALG_ID_XWING_HKDF_AES256GCM,
  HYBRID_KEM_SEED_BYTE_LENGTH,
  ML_KEM1024_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH,
  ML_KEM512_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM512_PUBLIC_KEY_BYTE_LENGTH,
  ML_KEM768_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM768_PUBLIC_KEY_BYTE_LENGTH,
  P256_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH,
  P384_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH,
  X25519_PUBLIC_KEY_BYTE_LENGTH,
  type KemSuiteId,
  type NistSecurityLevel,
} from '../constants.js';
import { validateMlKemEncapsulationKey, type PureMlKemVariant } from '../core/kem.js';
import {
  PqcInvalidArgumentError,
  PqcKeyLengthError,
  PqcWireFormatError,
} from '../errors.js';
import { concatBytes, encodeUtf8 } from '../utils/encoding.js';

const x25519Kem = _ecdhKem(x25519);
const LABEL_MLKEM512_X25519 = encodeUtf8('MLKEM512-X25519');
const LABEL_MLKEM1024_X25519 = encodeUtf8('MLKEM1024-X25519');

/**
 * Project-specific hybrid KEM combiner for ML-KEM-512 + X25519 (NIST Level 1):
 * `SHA3-256(ss_pq || ss_cl || epk_cl || pk_cl || "MLKEM512-X25519")`
 */
export const ml_kem512_x25519: KEM = combineKEMS(
  32,
  32,
  expandSeedXof(shake256),
  (pk, ct, ss) =>
    sha3_256(concatBytes(ss[0]!, ss[1]!, ct[1]!, pk[1]!, LABEL_MLKEM512_X25519)),
  ml_kem512,
  x25519Kem
);

/**
 * Project-specific hybrid KEM combiner for ML-KEM-1024 + X25519 (NIST Level 5):
 * `SHA3-256(ss_pq || ss_cl || epk_cl || pk_cl || "MLKEM1024-X25519")`
 */
export const ml_kem1024_x25519: KEM = combineKEMS(
  32,
  32,
  expandSeedXof(shake256),
  (pk, ct, ss) =>
    sha3_256(concatBytes(ss[0]!, ss[1]!, ct[1]!, pk[1]!, LABEL_MLKEM1024_X25519)),
  ml_kem1024,
  x25519Kem
);

export interface HybridKemSuiteSpec {
  readonly id: KemSuiteId;
  readonly algId: number;
  readonly streamAlgId: number;
  readonly nistLevel: NistSecurityLevel;
  readonly isHybrid: true;
  readonly mlKemVariant: PureMlKemVariant;
  readonly mlKemPublicKeyBytes: number;
  readonly classicalCurve: 'x25519' | 'p256' | 'p384';
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly cipherTextBytes: number;
  readonly sharedSecretBytes: 32;
  readonly impl: KEM;
}

export const HYBRID_KEM_SUITES: Readonly<Record<KemSuiteId, HybridKemSuiteSpec>> = {
  'x-wing': {
    id: 'x-wing',
    algId: ALG_ID_XWING_HKDF_AES256GCM, // 0x01
    streamAlgId: 0x02, // Preserves v1.0.0 PQS1 algId 0x02!
    nistLevel: 3,
    isHybrid: true,
    mlKemVariant: 'ml-kem-768',
    mlKemPublicKeyBytes: ML_KEM768_PUBLIC_KEY_BYTE_LENGTH,
    classicalCurve: 'x25519',
    publicKeyBytes: ML_KEM768_PUBLIC_KEY_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 1216
    secretKeyBytes: HYBRID_KEM_SEED_BYTE_LENGTH, // 32
    cipherTextBytes: ML_KEM768_CIPHERTEXT_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 1120
    sharedSecretBytes: 32,
    impl: ml_kem768_x25519,
  },
  'ml-kem-512-x25519': {
    id: 'ml-kem-512-x25519',
    algId: ALG_ID_MLKEM512_X25519_AES256GCM, // 0x02
    streamAlgId: 0x12,
    nistLevel: 1,
    isHybrid: true,
    mlKemVariant: 'ml-kem-512',
    mlKemPublicKeyBytes: ML_KEM512_PUBLIC_KEY_BYTE_LENGTH,
    classicalCurve: 'x25519',
    publicKeyBytes: ML_KEM512_PUBLIC_KEY_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 832
    secretKeyBytes: HYBRID_KEM_SEED_BYTE_LENGTH, // 32
    cipherTextBytes: ML_KEM512_CIPHERTEXT_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 800
    sharedSecretBytes: 32,
    impl: ml_kem512_x25519,
  },
  'ml-kem-768-p256': {
    id: 'ml-kem-768-p256',
    algId: ALG_ID_MLKEM768_P256_AES256GCM, // 0x03
    streamAlgId: 0x13,
    nistLevel: 3,
    isHybrid: true,
    mlKemVariant: 'ml-kem-768',
    mlKemPublicKeyBytes: ML_KEM768_PUBLIC_KEY_BYTE_LENGTH,
    classicalCurve: 'p256',
    publicKeyBytes:
      ML_KEM768_PUBLIC_KEY_BYTE_LENGTH + P256_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH, // 1249
    secretKeyBytes: HYBRID_KEM_SEED_BYTE_LENGTH, // 32
    cipherTextBytes:
      ML_KEM768_CIPHERTEXT_BYTE_LENGTH + P256_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH, // 1153
    sharedSecretBytes: 32,
    impl: ml_kem768_p256,
  },
  'ml-kem-1024-x25519': {
    id: 'ml-kem-1024-x25519',
    algId: ALG_ID_MLKEM1024_X25519_AES256GCM, // 0x04
    streamAlgId: 0x14,
    nistLevel: 5,
    isHybrid: true,
    mlKemVariant: 'ml-kem-1024',
    mlKemPublicKeyBytes: ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH,
    classicalCurve: 'x25519',
    publicKeyBytes: ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 1600
    secretKeyBytes: HYBRID_KEM_SEED_BYTE_LENGTH, // 32
    cipherTextBytes: ML_KEM1024_CIPHERTEXT_BYTE_LENGTH + X25519_PUBLIC_KEY_BYTE_LENGTH, // 1600
    sharedSecretBytes: 32,
    impl: ml_kem1024_x25519,
  },
  'ml-kem-1024-p384': {
    id: 'ml-kem-1024-p384',
    algId: ALG_ID_MLKEM1024_P384_AES256GCM, // 0x05
    streamAlgId: 0x15,
    nistLevel: 5,
    isHybrid: true,
    mlKemVariant: 'ml-kem-1024',
    mlKemPublicKeyBytes: ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH,
    classicalCurve: 'p384',
    publicKeyBytes:
      ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH + P384_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH, // 1665
    secretKeyBytes: HYBRID_KEM_SEED_BYTE_LENGTH, // 32
    cipherTextBytes:
      ML_KEM1024_CIPHERTEXT_BYTE_LENGTH + P384_UNCOMPRESSED_PUBLIC_KEY_BYTE_LENGTH, // 1665
    sharedSecretBytes: 32,
    impl: ml_kem1024_p384,
  },
} as const;

const BY_PQV1_ALG_ID = new Map<number, HybridKemSuiteSpec>(
  Object.values(HYBRID_KEM_SUITES).map((s) => [s.algId, s])
);

const BY_PQS1_ALG_ID = new Map<number, HybridKemSuiteSpec>([
  ...Object.values(HYBRID_KEM_SUITES).map((s): [number, HybridKemSuiteSpec] => [s.streamAlgId, s]),
  [0x01, HYBRID_KEM_SUITES['x-wing']],
]);

const BY_PUBLIC_KEY_LENGTH = new Map<number, HybridKemSuiteSpec>(
  Object.values(HYBRID_KEM_SUITES).map((s) => [s.publicKeyBytes, s])
);

export function getHybridKemSuite(suiteId: KemSuiteId): HybridKemSuiteSpec {
  const spec = HYBRID_KEM_SUITES[suiteId];
  if (!spec) {
    throw new PqcInvalidArgumentError(`Unknown Hybrid KEM suite: "${String(suiteId)}"`);
  }
  return spec;
}

export function getHybridKemSuiteByAlgId(
  algId: number,
  isStream: boolean = false
): HybridKemSuiteSpec {
  const spec = isStream ? BY_PQS1_ALG_ID.get(algId) : BY_PQV1_ALG_ID.get(algId);
  if (!spec) {
    throw new PqcWireFormatError(
      `Unsupported wire algorithm ID: 0x${algId.toString(16).padStart(2, '0')}`
    );
  }
  return spec;
}

export function inferHybridKemSuiteFromPublicKey(
  publicKey: Uint8Array,
  explicitSuite?: KemSuiteId
): HybridKemSuiteSpec {
  if (explicitSuite !== undefined) {
    const spec = getHybridKemSuite(explicitSuite);
    if (publicKey.length !== spec.publicKeyBytes) {
      throw new PqcKeyLengthError(
        `${spec.id} recipientPublicKey`,
        spec.publicKeyBytes,
        publicKey.length
      );
    }
    return spec;
  }

  // All 5 Hybrid KEM suites have mutually distinct publicKey byte lengths (832, 1216, 1249, 1600, 1665)
  const inferred = BY_PUBLIC_KEY_LENGTH.get(publicKey.length);
  if (!inferred) {
    throw new PqcKeyLengthError(
      'X-Wing / Hybrid KEM recipientPublicKey',
      HYBRID_KEM_SUITES['x-wing'].publicKeyBytes,
      publicKey.length
    );
  }
  return inferred;
}

/**
 * Validates a Hybrid KEM public key:
 * 1. Exact composite byte length for `suiteSpec`.
 * 2. NIST FIPS 203 §7.2 modulus bounds check on the ML-KEM encapsulation key prefix (`coeff < 3329`).
 * 3. SEC1 uncompressed point validity check on NIST Weierstrass curve suffixes (`P-256` / `P-384`).
 */
export function validateHybridKemPublicKey(
  publicKey: Uint8Array,
  suiteSpec: HybridKemSuiteSpec
): void {
  if (!(publicKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('recipientPublicKey must be a Uint8Array');
  }
  if (publicKey.length !== suiteSpec.publicKeyBytes) {
    throw new PqcKeyLengthError(
      `${suiteSpec.id} recipientPublicKey`,
      suiteSpec.publicKeyBytes,
      publicKey.length
    );
  }

  const mlKemPart = publicKey.subarray(0, suiteSpec.mlKemPublicKeyBytes);
  validateMlKemEncapsulationKey(mlKemPart, suiteSpec.mlKemVariant);

  const classicalPart = publicKey.subarray(suiteSpec.mlKemPublicKeyBytes);
  if (suiteSpec.classicalCurve === 'p256') {
    if (!p256.utils.isValidPublicKey(classicalPart, false)) {
      throw new PqcWireFormatError('Invalid SEC1 uncompressed P-256 public key in hybrid key');
    }
  } else if (suiteSpec.classicalCurve === 'p384') {
    if (!p384.utils.isValidPublicKey(classicalPart, false)) {
      throw new PqcWireFormatError('Invalid SEC1 uncompressed P-384 public key in hybrid key');
    }
  }
}
