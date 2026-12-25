import { ml_dsa44, ml_dsa65, ml_dsa87, type DSA } from '@noble/post-quantum/ml-dsa.js';
import {
  MAX_SIGNATURE_CONTEXT_BYTE_LENGTH,
  ML_DSA44_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA44_SECRET_KEY_BYTE_LENGTH,
  ML_DSA44_SIGNATURE_BYTE_LENGTH,
  ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA65_SECRET_KEY_BYTE_LENGTH,
  ML_DSA65_SIGNATURE_BYTE_LENGTH,
  ML_DSA87_PUBLIC_KEY_BYTE_LENGTH,
  ML_DSA87_SECRET_KEY_BYTE_LENGTH,
  ML_DSA87_SIGNATURE_BYTE_LENGTH,
  type NistSecurityLevel,
} from '../constants.js';
import {
  PqcContextError,
  PqcInvalidArgumentError,
  PqcKeyLengthError,
  PqcUnsupportedAlgorithmError,
} from '../errors.js';
import { encodeUtf8, randomBytes, toBytes, zeroize } from '../utils/encoding.js';

export type PureMlDsaVariant = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';

export interface MlDsaSpec {
  readonly id: PureMlDsaVariant;
  readonly fipsStandard: 'FIPS 204';
  readonly nistLevel: NistSecurityLevel;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;
  readonly seedBytes: 32;
  readonly signRandBytes: 32;
  readonly impl: DSA;
}

export const ML_DSA_SPECS: Readonly<Record<PureMlDsaVariant, MlDsaSpec>> = {
  'ml-dsa-44': {
    id: 'ml-dsa-44',
    fipsStandard: 'FIPS 204',
    nistLevel: 2,
    publicKeyBytes: ML_DSA44_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_DSA44_SECRET_KEY_BYTE_LENGTH,
    signatureBytes: ML_DSA44_SIGNATURE_BYTE_LENGTH,
    seedBytes: 32,
    signRandBytes: 32,
    impl: ml_dsa44,
  },
  'ml-dsa-65': {
    id: 'ml-dsa-65',
    fipsStandard: 'FIPS 204',
    nistLevel: 3,
    publicKeyBytes: ML_DSA65_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_DSA65_SECRET_KEY_BYTE_LENGTH,
    signatureBytes: ML_DSA65_SIGNATURE_BYTE_LENGTH,
    seedBytes: 32,
    signRandBytes: 32,
    impl: ml_dsa65,
  },
  'ml-dsa-87': {
    id: 'ml-dsa-87',
    fipsStandard: 'FIPS 204',
    nistLevel: 5,
    publicKeyBytes: ML_DSA87_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_DSA87_SECRET_KEY_BYTE_LENGTH,
    signatureBytes: ML_DSA87_SIGNATURE_BYTE_LENGTH,
    seedBytes: 32,
    signRandBytes: 32,
    impl: ml_dsa87,
  },
} as const;

const EXCLUDED_DRAFT_ALGORITHMS = new Set([
  'falcon',
  'falcon-512',
  'falcon-1024',
  'fn-dsa',
  'fn-dsa-512',
  'fn-dsa-1024',
]);

/**
 * Guardrail enforcing the intentional exclusion of Draft FIPS 206 (FN-DSA / Falcon) in JavaScript.
 *
 * Rationale:
 * 1. NIST FIPS 206 (FN-DSA) has not yet been published as a finalized FIPS standard.
 * 2. Falcon signing relies on 64-bit IEEE-754 floating-point discrete Gaussian sampling over FFT trees,
 *    which introduces severe timing and rounding side-channel hazards in JIT-compiled JS runtimes.
 */
export function assertSupportedDsaVariant(variant: string): PureMlDsaVariant {
  const normalized = String(variant).toLowerCase();
  if (EXCLUDED_DRAFT_ALGORITHMS.has(normalized)) {
    throw new PqcUnsupportedAlgorithmError(
      `Algorithm "${variant}" (Draft FIPS 206 FN-DSA / Falcon) is intentionally excluded: ` +
        'FIPS 206 is still in draft status and IEEE-754 floating-point Gaussian sampling ' +
        'carries timing side-channel risks in JavaScript runtimes. Use finalized FIPS 204 ML-DSA-{44,65,87} or FIPS 205 SLH-DSA.'
    );
  }
  if (!(normalized in ML_DSA_SPECS)) {
    throw new PqcInvalidArgumentError(`Unsupported ML-DSA variant: "${variant}"`);
  }
  return normalized as PureMlDsaVariant;
}

export function getMlDsaSpec(variant: PureMlDsaVariant | string): MlDsaSpec {
  const valid = assertSupportedDsaVariant(variant);
  return ML_DSA_SPECS[valid];
}

export interface PureMlDsaSignOptions {
  /**
   * FIPS 204 domain-separation context (`<= 255` bytes).
   * Required to be non-empty (`1..255` bytes) unless `allowEmptyContext` is set for raw ACVP KAT tests.
   */
  context?: Uint8Array | string;
  /** Allow empty `0`-byte context strictly for official NIST ACVP pure test vector reproduction */
  allowEmptyContext?: boolean;
  /**
   * Hedged randomness control:
   * - `undefined` (default): draws 32 fresh CSPRNG bytes (`hedged` mode).
   * - `false`: deterministic FIPS 204 signing (`rnd = 0^32`, for ACVP deterministic KAT vectors).
   * - `Uint8Array(32)`: explicit 32-byte entropy seed (`rnd`).
   */
  extraEntropy?: Uint8Array | false;
}

export interface PureMlDsaVerifyOptions {
  context?: Uint8Array | string;
  allowEmptyContext?: boolean;
}

function resolveDsaContext(
  context: Uint8Array | string | undefined,
  allowEmpty: boolean = false
): Uint8Array | undefined {
  if (context === undefined) {
    if (allowEmpty) {
      return undefined;
    }
    throw new PqcContextError(
      'FIPS 204 domain-separation context is required (pass allowEmptyContext: true only for raw ACVP test vectors)'
    );
  }
  const bytes = typeof context === 'string' ? encodeUtf8(context) : context;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcContextError('Context must be a string or Uint8Array');
  }
  if (!allowEmpty && bytes.length === 0) {
    throw new PqcContextError('Domain-separation context must not be empty');
  }
  if (bytes.length > MAX_SIGNATURE_CONTEXT_BYTE_LENGTH) {
    throw new PqcContextError(
      `Domain-separation context exceeds ${MAX_SIGNATURE_CONTEXT_BYTE_LENGTH} bytes (got ${bytes.length})`
    );
  }
  return bytes.length === 0 ? undefined : bytes;
}

/**
 * Generates a pure NIST FIPS 204 ML-DSA keypair (`ml-dsa-44`, `ml-dsa-65`, or `ml-dsa-87`).
 */
export function mlDsaKeygen(
  variant: PureMlDsaVariant | string = 'ml-dsa-65',
  seed32?: Uint8Array
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const spec = getMlDsaSpec(variant);
  let internalSeed: Uint8Array | null = null;
  try {
    let seed: Uint8Array;
    if (seed32 !== undefined) {
      if (!(seed32 instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError(`${spec.id} seed must be a Uint8Array`);
      }
      if (seed32.length !== spec.seedBytes) {
        throw new PqcKeyLengthError(`${spec.id} seed`, spec.seedBytes, seed32.length);
      }
      seed = seed32;
    } else {
      internalSeed = randomBytes(spec.seedBytes);
      seed = internalSeed;
    }
    return spec.impl.keygen(seed);
  } finally {
    zeroize(internalSeed);
  }
}

/**
 * Signs a message with pure NIST FIPS 204 ML-DSA (`ml-dsa-44`, `ml-dsa-65`, or `ml-dsa-87`).
 */
export function mlDsaSign(
  message: Uint8Array | string,
  secretKey: Uint8Array,
  variant: PureMlDsaVariant | string = 'ml-dsa-65',
  options: PureMlDsaSignOptions = {}
): Uint8Array {
  const spec = getMlDsaSpec(variant);
  if (!(secretKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${spec.id} secretKey must be a Uint8Array`);
  }
  if (secretKey.length !== spec.secretKeyBytes) {
    throw new PqcKeyLengthError(`${spec.id} secretKey`, spec.secretKeyBytes, secretKey.length);
  }
  const msgBytes = toBytes(message);
  const ctx = resolveDsaContext(options.context, options.allowEmptyContext);

  let generatedEntropy: Uint8Array | null = null;
  try {
    let extraEntropy: Uint8Array | false;
    if (options.extraEntropy === false) {
      extraEntropy = false;
    } else if (options.extraEntropy instanceof Uint8Array) {
      if (options.extraEntropy.length !== spec.signRandBytes) {
        throw new PqcKeyLengthError(
          `${spec.id} extraEntropy`,
          spec.signRandBytes,
          options.extraEntropy.length
        );
      }
      extraEntropy = options.extraEntropy;
    } else {
      generatedEntropy = randomBytes(spec.signRandBytes);
      extraEntropy = generatedEntropy;
    }

    return spec.impl.sign(msgBytes, secretKey, {
      ...(ctx !== undefined ? { context: ctx } : {}),
      extraEntropy,
    });
  } finally {
    zeroize(generatedEntropy);
  }
}

/**
 * Verifies a pure NIST FIPS 204 ML-DSA signature.
 */
export function mlDsaVerify(
  signature: Uint8Array,
  message: Uint8Array | string,
  publicKey: Uint8Array,
  variant: PureMlDsaVariant | string = 'ml-dsa-65',
  options: PureMlDsaVerifyOptions = {}
): boolean {
  const spec = getMlDsaSpec(variant);
  if (!(publicKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${spec.id} publicKey must be a Uint8Array`);
  }
  if (publicKey.length !== spec.publicKeyBytes) {
    throw new PqcKeyLengthError(`${spec.id} publicKey`, spec.publicKeyBytes, publicKey.length);
  }
  const ctx = resolveDsaContext(options.context, options.allowEmptyContext);
  if (!(signature instanceof Uint8Array) || signature.length !== spec.signatureBytes) {
    return false;
  }
  const msgBytes = toBytes(message);
  try {
    return spec.impl.verify(signature, msgBytes, publicKey, {
      ...(ctx !== undefined ? { context: ctx } : {}),
    });
  } catch {
    return false;
  }
}

export const coreDsa = {
  specs: ML_DSA_SPECS,
  getSpec: getMlDsaSpec,
  assertSupportedVariant: assertSupportedDsaVariant,
  keygen: mlDsaKeygen,
  sign: mlDsaSign,
  verify: mlDsaVerify,
} as const;
