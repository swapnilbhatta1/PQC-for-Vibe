import { ml_kem512, ml_kem768, ml_kem1024, type MLKEM } from '@noble/post-quantum/ml-kem.js';
import {
  ML_KEM1024_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH,
  ML_KEM1024_SECRET_KEY_BYTE_LENGTH,
  ML_KEM512_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM512_PUBLIC_KEY_BYTE_LENGTH,
  ML_KEM512_SECRET_KEY_BYTE_LENGTH,
  ML_KEM768_CIPHERTEXT_BYTE_LENGTH,
  ML_KEM768_PUBLIC_KEY_BYTE_LENGTH,
  ML_KEM768_SECRET_KEY_BYTE_LENGTH,
  ML_KEM_PRIME_Q,
  type NistSecurityLevel,
} from '../constants.js';
import {
  PqcInvalidArgumentError,
  PqcKeyLengthError,
  PqcWireFormatError,
} from '../errors.js';
import { randomBytes, zeroize } from '../utils/encoding.js';

export type PureMlKemVariant = 'ml-kem-512' | 'ml-kem-768' | 'ml-kem-1024';

export interface MlKemSpec {
  readonly id: PureMlKemVariant;
  readonly fipsStandard: 'FIPS 203';
  readonly moduleRankK: 2 | 3 | 4;
  readonly nistLevel: NistSecurityLevel;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly cipherTextBytes: number;
  readonly sharedSecretBytes: 32;
  readonly seedBytes: 64;
  readonly msgRandBytes: 32;
  readonly impl: MLKEM;
}

export const ML_KEM_SPECS: Readonly<Record<PureMlKemVariant, MlKemSpec>> = {
  'ml-kem-512': {
    id: 'ml-kem-512',
    fipsStandard: 'FIPS 203',
    moduleRankK: 2,
    nistLevel: 1,
    publicKeyBytes: ML_KEM512_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_KEM512_SECRET_KEY_BYTE_LENGTH,
    cipherTextBytes: ML_KEM512_CIPHERTEXT_BYTE_LENGTH,
    sharedSecretBytes: 32,
    seedBytes: 64,
    msgRandBytes: 32,
    impl: ml_kem512,
  },
  'ml-kem-768': {
    id: 'ml-kem-768',
    fipsStandard: 'FIPS 203',
    moduleRankK: 3,
    nistLevel: 3,
    publicKeyBytes: ML_KEM768_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_KEM768_SECRET_KEY_BYTE_LENGTH,
    cipherTextBytes: ML_KEM768_CIPHERTEXT_BYTE_LENGTH,
    sharedSecretBytes: 32,
    seedBytes: 64,
    msgRandBytes: 32,
    impl: ml_kem768,
  },
  'ml-kem-1024': {
    id: 'ml-kem-1024',
    fipsStandard: 'FIPS 203',
    moduleRankK: 4,
    nistLevel: 5,
    publicKeyBytes: ML_KEM1024_PUBLIC_KEY_BYTE_LENGTH,
    secretKeyBytes: ML_KEM1024_SECRET_KEY_BYTE_LENGTH,
    cipherTextBytes: ML_KEM1024_CIPHERTEXT_BYTE_LENGTH,
    sharedSecretBytes: 32,
    seedBytes: 64,
    msgRandBytes: 32,
    impl: ml_kem1024,
  },
} as const;

export function getMlKemSpec(variant: PureMlKemVariant): MlKemSpec {
  const spec = ML_KEM_SPECS[variant];
  if (!spec) {
    throw new PqcInvalidArgumentError(`Unsupported ML-KEM variant: "${String(variant)}"`);
  }
  return spec;
}

/**
 * NIST FIPS 203 Section 7.2 Encapsulation Key (`ek`) Type & Modulus Check.
 *
 * Verifies:
 * 1. Exact byte length (`384 * k + 32` bytes: 800, 1184, or 1568).
 * 2. Every 12-bit polynomial coefficient encoded inside `ek[0 .. 384*k - 1]` is strictly
 *    canonical modulo `q = 3329` (`0 <= coeff < 3329`), equivalent to checking
 *    `ByteEncode_12(ByteDecode_12(ek_hat)) == ek_hat`.
 */
export function validateMlKemEncapsulationKey(
  encapsulationKey: Uint8Array,
  variant: PureMlKemVariant
): void {
  const spec = getMlKemSpec(variant);
  if (!(encapsulationKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${variant} encapsulationKey must be a Uint8Array`);
  }
  if (encapsulationKey.length !== spec.publicKeyBytes) {
    throw new PqcKeyLengthError(
      `${variant} encapsulationKey`,
      spec.publicKeyBytes,
      encapsulationKey.length
    );
  }

  const polyByteLen = 384 * spec.moduleRankK;
  for (let offset = 0; offset < polyByteLen; offset += 3) {
    const b0 = encapsulationKey[offset]!;
    const b1 = encapsulationKey[offset + 1]!;
    const b2 = encapsulationKey[offset + 2]!;
    const coeff0 = b0 | ((b1 & 0x0f) << 8);
    const coeff1 = (b1 >>> 4) | (b2 << 4);
    if (coeff0 >= ML_KEM_PRIME_Q || coeff1 >= ML_KEM_PRIME_Q) {
      throw new PqcWireFormatError(
        `FIPS 203 §7.2 modulus check failed for ${variant}: non-canonical polynomial coefficient >= ${ML_KEM_PRIME_Q}`
      );
    }
  }
}

/**
 * NIST FIPS 203 Section 7.3 Decapsulation Key (`dk`) Input Check.
 *
 * Validates exact `dk` byte length, validates the embedded encapsulation key `ek = dk[384k .. 768k+32]`
 * against FIPS 203 §7.2 modulus bounds, and delegates the FIPS 203 §7.3 `H(ek)` hash check to `@noble/post-quantum`.
 */
export function validateMlKemDecapsulationKey(
  decapsulationKey: Uint8Array,
  variant: PureMlKemVariant
): void {
  const spec = getMlKemSpec(variant);
  if (!(decapsulationKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${variant} decapsulationKey must be a Uint8Array`);
  }
  if (decapsulationKey.length !== spec.secretKeyBytes) {
    throw new PqcKeyLengthError(
      `${variant} decapsulationKey`,
      spec.secretKeyBytes,
      decapsulationKey.length
    );
  }
  const ekStart = 384 * spec.moduleRankK;
  const embeddedEk = decapsulationKey.subarray(ekStart, ekStart + spec.publicKeyBytes);
  validateMlKemEncapsulationKey(embeddedEk, variant);
}

/**
 * Generates a pure NIST FIPS 203 ML-KEM keypair.
 * Accepts an optional 64-byte `(d || z)` seed for deterministic ACVP KAT reproduction.
 */
export function mlKemKeygen(
  variant: PureMlKemVariant = 'ml-kem-768',
  seed64?: Uint8Array
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const spec = getMlKemSpec(variant);
  let internalSeed: Uint8Array | null = null;
  try {
    let seed: Uint8Array;
    if (seed64 !== undefined) {
      if (!(seed64 instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError(`${variant} seed must be a Uint8Array`);
      }
      if (seed64.length !== spec.seedBytes) {
        throw new PqcKeyLengthError(`${variant} seed (d||z)`, spec.seedBytes, seed64.length);
      }
      seed = seed64;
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
 * Encapsulates a 32-byte shared secret to a validated FIPS 203 ML-KEM encapsulation key.
 * Accepts optional 32-byte `msgRand` (`m`) strictly for deterministic ACVP KAT verification.
 */
export function mlKemEncapsulate(
  publicKey: Uint8Array,
  variant: PureMlKemVariant = 'ml-kem-768',
  msgRand32?: Uint8Array
): { cipherText: Uint8Array; sharedSecret: Uint8Array } {
  const spec = getMlKemSpec(variant);
  validateMlKemEncapsulationKey(publicKey, variant);

  if (msgRand32 !== undefined) {
    if (!(msgRand32 instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError('msgRand32 must be a Uint8Array');
    }
    if (msgRand32.length !== spec.msgRandBytes) {
      throw new PqcKeyLengthError(`${variant} msgRand`, spec.msgRandBytes, msgRand32.length);
    }
    return spec.impl.encapsulate(publicKey, msgRand32);
  }
  return spec.impl.encapsulate(publicKey);
}

/**
 * Decapsulates a 32-byte shared secret using Fujisaki-Okamoto implicit rejection (FIPS 203 §7.3).
 */
export function mlKemDecapsulate(
  cipherText: Uint8Array,
  secretKey: Uint8Array,
  variant: PureMlKemVariant = 'ml-kem-768'
): Uint8Array {
  const spec = getMlKemSpec(variant);
  if (!(cipherText instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${variant} cipherText must be a Uint8Array`);
  }
  if (cipherText.length !== spec.cipherTextBytes) {
    throw new PqcKeyLengthError(`${variant} cipherText`, spec.cipherTextBytes, cipherText.length);
  }
  validateMlKemDecapsulationKey(secretKey, variant);
  return spec.impl.decapsulate(cipherText, secretKey);
}

export const coreKem = {
  specs: ML_KEM_SPECS,
  getSpec: getMlKemSpec,
  validateEncapsulationKey: validateMlKemEncapsulationKey,
  validateDecapsulationKey: validateMlKemDecapsulationKey,
  keygen: mlKemKeygen,
  encapsulate: mlKemEncapsulate,
  decapsulate: mlKemDecapsulate,
} as const;
