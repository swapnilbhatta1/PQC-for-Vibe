import {
  slh_dsa_sha2_128f,
  slh_dsa_sha2_128s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_256f,
  slh_dsa_sha2_256s,
  slh_dsa_shake_128f,
  slh_dsa_shake_128s,
  slh_dsa_shake_192f,
  slh_dsa_shake_192s,
  slh_dsa_shake_256f,
  slh_dsa_shake_256s,
  type SphincsSigner,
} from '@noble/post-quantum/slh-dsa.js';
import {
  MAX_SIGNATURE_CONTEXT_BYTE_LENGTH,
  type NistSecurityLevel,
  type SlhDsaParamSetId,
} from '../constants.js';
import { PqcContextError, PqcInvalidArgumentError, PqcKeyLengthError } from '../errors.js';
import { encodeUtf8, randomBytes, toBytes, zeroize } from '../utils/encoding.js';

export interface SlhDsaSpec {
  readonly id: SlhDsaParamSetId;
  readonly fipsStandard: 'FIPS 205';
  readonly archAlgId: number;
  readonly hashFamily: 'SHA2' | 'SHAKE';
  readonly profile: 'small' | 'fast';
  readonly nistLevel: NistSecurityLevel;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly seedBytes: number;
  readonly signRandBytes: number;
  readonly signatureBytes: number;
  readonly impl: SphincsSigner;
}

export const SLH_DSA_SPECS: Readonly<Record<SlhDsaParamSetId, SlhDsaSpec>> = {
  'slh-dsa-sha2-128s': {
    id: 'slh-dsa-sha2-128s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x01,
    hashFamily: 'SHA2',
    profile: 'small',
    nistLevel: 1,
    publicKeyBytes: 32,
    secretKeyBytes: 64,
    seedBytes: 48,
    signRandBytes: 16,
    signatureBytes: 7856,
    impl: slh_dsa_sha2_128s,
  },
  'slh-dsa-sha2-128f': {
    id: 'slh-dsa-sha2-128f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x02,
    hashFamily: 'SHA2',
    profile: 'fast',
    nistLevel: 1,
    publicKeyBytes: 32,
    secretKeyBytes: 64,
    seedBytes: 48,
    signRandBytes: 16,
    signatureBytes: 17088,
    impl: slh_dsa_sha2_128f,
  },
  'slh-dsa-sha2-192s': {
    id: 'slh-dsa-sha2-192s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x03,
    hashFamily: 'SHA2',
    profile: 'small',
    nistLevel: 3,
    publicKeyBytes: 48,
    secretKeyBytes: 96,
    seedBytes: 72,
    signRandBytes: 24,
    signatureBytes: 16224,
    impl: slh_dsa_sha2_192s,
  },
  'slh-dsa-sha2-192f': {
    id: 'slh-dsa-sha2-192f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x04,
    hashFamily: 'SHA2',
    profile: 'fast',
    nistLevel: 3,
    publicKeyBytes: 48,
    secretKeyBytes: 96,
    seedBytes: 72,
    signRandBytes: 24,
    signatureBytes: 35664,
    impl: slh_dsa_sha2_192f,
  },
  'slh-dsa-sha2-256s': {
    id: 'slh-dsa-sha2-256s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x05,
    hashFamily: 'SHA2',
    profile: 'small',
    nistLevel: 5,
    publicKeyBytes: 64,
    secretKeyBytes: 128,
    seedBytes: 96,
    signRandBytes: 32,
    signatureBytes: 29792,
    impl: slh_dsa_sha2_256s,
  },
  'slh-dsa-sha2-256f': {
    id: 'slh-dsa-sha2-256f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x06,
    hashFamily: 'SHA2',
    profile: 'fast',
    nistLevel: 5,
    publicKeyBytes: 64,
    secretKeyBytes: 128,
    seedBytes: 96,
    signRandBytes: 32,
    signatureBytes: 49856,
    impl: slh_dsa_sha2_256f,
  },
  'slh-dsa-shake-128s': {
    id: 'slh-dsa-shake-128s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x07,
    hashFamily: 'SHAKE',
    profile: 'small',
    nistLevel: 1,
    publicKeyBytes: 32,
    secretKeyBytes: 64,
    seedBytes: 48,
    signRandBytes: 16,
    signatureBytes: 7856,
    impl: slh_dsa_shake_128s,
  },
  'slh-dsa-shake-128f': {
    id: 'slh-dsa-shake-128f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x08,
    hashFamily: 'SHAKE',
    profile: 'fast',
    nistLevel: 1,
    publicKeyBytes: 32,
    secretKeyBytes: 64,
    seedBytes: 48,
    signRandBytes: 16,
    signatureBytes: 17088,
    impl: slh_dsa_shake_128f,
  },
  'slh-dsa-shake-192s': {
    id: 'slh-dsa-shake-192s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x09,
    hashFamily: 'SHAKE',
    profile: 'small',
    nistLevel: 3,
    publicKeyBytes: 48,
    secretKeyBytes: 96,
    seedBytes: 72,
    signRandBytes: 24,
    signatureBytes: 16224,
    impl: slh_dsa_shake_192s,
  },
  'slh-dsa-shake-192f': {
    id: 'slh-dsa-shake-192f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x0a,
    hashFamily: 'SHAKE',
    profile: 'fast',
    nistLevel: 3,
    publicKeyBytes: 48,
    secretKeyBytes: 96,
    seedBytes: 72,
    signRandBytes: 24,
    signatureBytes: 35664,
    impl: slh_dsa_shake_192f,
  },
  'slh-dsa-shake-256s': {
    id: 'slh-dsa-shake-256s',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x0b,
    hashFamily: 'SHAKE',
    profile: 'small',
    nistLevel: 5,
    publicKeyBytes: 64,
    secretKeyBytes: 128,
    seedBytes: 96,
    signRandBytes: 32,
    signatureBytes: 29792,
    impl: slh_dsa_shake_256s,
  },
  'slh-dsa-shake-256f': {
    id: 'slh-dsa-shake-256f',
    fipsStandard: 'FIPS 205',
    archAlgId: 0x0c,
    hashFamily: 'SHAKE',
    profile: 'fast',
    nistLevel: 5,
    publicKeyBytes: 64,
    secretKeyBytes: 128,
    seedBytes: 96,
    signRandBytes: 32,
    signatureBytes: 49856,
    impl: slh_dsa_shake_256f,
  },
} as const;

export function getSlhDsaSpec(paramSet: SlhDsaParamSetId): SlhDsaSpec {
  const spec = SLH_DSA_SPECS[paramSet];
  if (!spec) {
    throw new PqcInvalidArgumentError(`Unsupported FIPS 205 SLH-DSA parameter set: "${String(paramSet)}"`);
  }
  return spec;
}

export interface PureSlhDsaSignOptions {
  context?: Uint8Array | string;
  allowEmptyContext?: boolean;
  extraEntropy?: Uint8Array | false;
}

export interface PureSlhDsaVerifyOptions {
  context?: Uint8Array | string;
  allowEmptyContext?: boolean;
}

function resolveSlhContext(
  context: Uint8Array | string | undefined,
  allowEmpty: boolean = false
): Uint8Array | undefined {
  if (context === undefined) {
    if (allowEmpty) {
      return undefined;
    }
    throw new PqcContextError('FIPS 205 domain-separation context is required');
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
      `Domain-separation context exceeds ${MAX_SIGNATURE_CONTEXT_BYTE_LENGTH} bytes`
    );
  }
  return bytes.length === 0 ? undefined : bytes;
}

export function slhDsaKeygen(
  paramSet: SlhDsaParamSetId = 'slh-dsa-sha2-128s',
  seed?: Uint8Array
): { publicKey: Uint8Array; secretKey: Uint8Array } {
  const spec = getSlhDsaSpec(paramSet);
  let internalSeed: Uint8Array | null = null;
  try {
    let effectiveSeed: Uint8Array;
    if (seed !== undefined) {
      if (!(seed instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError(`${paramSet} seed must be a Uint8Array`);
      }
      if (seed.length !== spec.seedBytes) {
        throw new PqcKeyLengthError(`${paramSet} seed`, spec.seedBytes, seed.length);
      }
      effectiveSeed = seed;
    } else {
      internalSeed = randomBytes(spec.seedBytes);
      effectiveSeed = internalSeed;
    }
    return spec.impl.keygen(effectiveSeed);
  } finally {
    zeroize(internalSeed);
  }
}

export function slhDsaSign(
  message: Uint8Array | string,
  secretKey: Uint8Array,
  paramSet: SlhDsaParamSetId = 'slh-dsa-sha2-128s',
  options: PureSlhDsaSignOptions = {}
): Uint8Array {
  const spec = getSlhDsaSpec(paramSet);
  if (!(secretKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${paramSet} secretKey must be a Uint8Array`);
  }
  if (secretKey.length !== spec.secretKeyBytes) {
    throw new PqcKeyLengthError(`${paramSet} secretKey`, spec.secretKeyBytes, secretKey.length);
  }
  const msgBytes = toBytes(message);
  const ctx = resolveSlhContext(options.context, options.allowEmptyContext);

  let generatedEntropy: Uint8Array | null = null;
  try {
    let extraEntropy: Uint8Array | false;
    if (options.extraEntropy === false) {
      extraEntropy = false;
    } else if (options.extraEntropy instanceof Uint8Array) {
      if (options.extraEntropy.length !== spec.signRandBytes) {
        throw new PqcKeyLengthError(
          `${paramSet} extraEntropy`,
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

export function slhDsaVerify(
  signature: Uint8Array,
  message: Uint8Array | string,
  publicKey: Uint8Array,
  paramSet: SlhDsaParamSetId = 'slh-dsa-sha2-128s',
  options: PureSlhDsaVerifyOptions = {}
): boolean {
  const spec = getSlhDsaSpec(paramSet);
  if (!(publicKey instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError(`${paramSet} publicKey must be a Uint8Array`);
  }
  if (publicKey.length !== spec.publicKeyBytes) {
    throw new PqcKeyLengthError(`${paramSet} publicKey`, spec.publicKeyBytes, publicKey.length);
  }
  const ctx = resolveSlhContext(options.context, options.allowEmptyContext);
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

export const coreSlhDsa = {
  specs: SLH_DSA_SPECS,
  getSpec: getSlhDsaSpec,
  keygen: slhDsaKeygen,
  sign: slhDsaSign,
  verify: slhDsaVerify,
} as const;
