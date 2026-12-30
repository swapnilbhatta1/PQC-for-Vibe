import { protectKeyPair } from '../keys/handle.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import {
  DOMAIN_ARCHIVAL_V1,
  ED25519_PUBLIC_KEY_BYTE_LENGTH,
  ED25519_SECRET_KEY_BYTE_LENGTH,
  ED25519_SIGNATURE_BYTE_LENGTH,
  PQPK1_PUBLIC_KEY_PREFIX,
  type ArchivalSuiteId,
  type NistSecurityLevel,
  type SlhDsaParamSetId,
} from '../constants.js';
import { getSlhDsaSpec, SLH_DSA_SPECS, type SlhDsaSpec } from '../core/slh-dsa.js';
import { PqcInvalidArgumentError, PqcKeyLengthError } from '../errors.js';
import { isSecretKeyHandle, SecretKeyHandle } from '../keys/handle.js';
import { enforceArchivalSuitePolicy, type CryptoPolicy } from '../policy/crypto-policy.js';
import {
  concatBytes,
  constantTimeStringEqual,
  encodeUtf8,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toBytes,
  toHex,
  zeroize,
} from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import { validateContextString } from './hybrid-sign.js';

const ARCHIVAL_ED25519_PREAMBLE = encodeUtf8('PQC-VIBE-ARCHIVAL-ED25519-CTX-V1:');
const DEFAULT_SLH_PARAM_SET: SlhDsaParamSetId = 'slh-dsa-sha2-128s';

export interface ArchivalSuiteSpec {
  readonly id: ArchivalSuiteId;
  readonly archAlgId: number;
  readonly slhParamSet: SlhDsaParamSetId;
  readonly manifestAlgorithmLabel: string;
  readonly nistLevel: NistSecurityLevel;
  readonly isHybrid: true;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly seedBytes: number;
  readonly signatureBytes: number;
  readonly slhSpec: SlhDsaSpec;
}

export const ARCHIVAL_SIGNATURE_SUITES: Readonly<
  Record<ArchivalSuiteId, ArchivalSuiteSpec>
> = Object.freeze(
  Object.fromEntries(
    (Object.values(SLH_DSA_SPECS) as SlhDsaSpec[]).map((slh) => {
      const id = `ed25519-${slh.id}` as ArchivalSuiteId;
      // Preserve exact v1.0.0 manifest algorithm string for default SLH-DSA-SHA2-128s!
      const upperSlh = slh.id
        .toUpperCase()
        .replace(/-(128|192|256)([SF])$/, '-$1$2');
      const manifestLabel =
        slh.id === 'slh-dsa-sha2-128s'
          ? 'Ed25519+SLH-DSA-SHA2-128s'
          : `Ed25519+${upperSlh.slice(0, -1)}${upperSlh.slice(-1).toLowerCase()}`;

      const spec: ArchivalSuiteSpec = {
        id,
        archAlgId: slh.archAlgId,
        slhParamSet: slh.id,
        manifestAlgorithmLabel: manifestLabel,
        nistLevel: slh.nistLevel,
        isHybrid: true,
        publicKeyBytes: ED25519_PUBLIC_KEY_BYTE_LENGTH + slh.publicKeyBytes,
        secretKeyBytes: ED25519_SECRET_KEY_BYTE_LENGTH + slh.secretKeyBytes,
        seedBytes: ED25519_SECRET_KEY_BYTE_LENGTH + slh.seedBytes,
        signatureBytes: ED25519_SIGNATURE_BYTE_LENGTH + slh.signatureBytes,
        slhSpec: slh,
      };
      return [id, spec];
    })
  ) as Record<ArchivalSuiteId, ArchivalSuiteSpec>
);

const SUITE_BY_MANIFEST_LABEL = new Map<string, ArchivalSuiteSpec>(
  Object.values(ARCHIVAL_SIGNATURE_SUITES).map((s) => [s.manifestAlgorithmLabel, s])
);

export function getArchivalSuite(
  suiteOrParamSet: ArchivalSuiteId | SlhDsaParamSetId = 'ed25519-slh-dsa-sha2-128s'
): ArchivalSuiteSpec {
  const normalized = suiteOrParamSet.startsWith('ed25519-')
    ? (suiteOrParamSet as ArchivalSuiteId)
    : (`ed25519-${suiteOrParamSet}` as ArchivalSuiteId);
  const spec = ARCHIVAL_SIGNATURE_SUITES[normalized];
  if (!spec) {
    getSlhDsaSpec(suiteOrParamSet as SlhDsaParamSetId);
    throw new PqcInvalidArgumentError(`Unsupported archival signature suite: "${suiteOrParamSet}"`);
  }
  return spec;
}

export interface ArchivalKeyPair {
  suite: ArchivalSuiteId;
  archAlgId: number;
  nistLevel: NistSecurityLevel;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  secretKeyHandle: SecretKeyHandle;
  kid: Uint8Array;
  kidHex: string;
  publicKeyBase64Url: string;
  prefixedPublicKey: string;
  secretKeyBase64Url: string;
}

export interface ArchivalDocumentMetadataInput {
  filename?: string;
  mimeType?: string;
  signedAtUtc?: string;
  signerId?: string;
  suite?: ArchivalSuiteId | SlhDsaParamSetId;
}

export interface ArchivalManifest {
  version: 'pqc-archival-v1';
  algorithm: string;
  kid: string;
  filename: string;
  mimeType: string;
  byteLength: number;
  sha512: string;
  signedAtUtc: string;
  signerId?: string;
}

export interface ArchivalSignatureBundle {
  manifest: ArchivalManifest;
  manifestJson: string;
  signature: Uint8Array;
  signatureBase64Url: string;
  kidHex: string;
  suite: ArchivalSuiteId;
}

export interface VerifyArchivalOptions {
  suite?: ArchivalSuiteId | SlhDsaParamSetId;
  policy?: Partial<CryptoPolicy>;
}

function decodeArchivalPublicKey(
  publicKey: Uint8Array | string,
  suiteSpec: ArchivalSuiteSpec
): Uint8Array {
  let bytes: Uint8Array;
  if (typeof publicKey === 'string') {
    const raw = publicKey.startsWith(PQPK1_PUBLIC_KEY_PREFIX)
      ? publicKey.slice(PQPK1_PUBLIC_KEY_PREFIX.length)
      : publicKey;
    bytes = fromBase64Url(raw);
  } else if (publicKey instanceof Uint8Array) {
    bytes = publicKey;
  } else {
    throw new PqcInvalidArgumentError('Archival publicKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== suiteSpec.publicKeyBytes) {
    throw new PqcKeyLengthError(
      `Archival ${suiteSpec.id} publicKey`,
      suiteSpec.publicKeyBytes,
      bytes.length
    );
  }
  return bytes;
}

function extractArchivalSecretKey(
  secretKey:
    | Uint8Array
    | string
    | SecretKeyHandle
    | (Pick<ArchivalKeyPair, 'secretKey'> & { suite?: ArchivalSuiteId }),
  explicitSuite?: ArchivalSuiteId | SlhDsaParamSetId
): { skBytes: Uint8Array; suiteSpec: ArchivalSuiteSpec } {
  let rawBytes: Uint8Array;
  let inferredSuite: ArchivalSuiteId | SlhDsaParamSetId | undefined = explicitSuite;

  if (isSecretKeyHandle(secretKey)) {
    if (!inferredSuite && secretKey.suite.startsWith('ed25519-slh-dsa-')) {
      inferredSuite = secretKey.suite as ArchivalSuiteId;
    }
    rawBytes = secretKey.useSecretBytes((b) => b.slice());
  } else {
    if (
      typeof secretKey === 'object' &&
      !(secretKey instanceof Uint8Array) &&
      secretKey.suite &&
      !inferredSuite
    ) {
      inferredSuite = secretKey.suite;
    }
    const raw =
      typeof secretKey === 'object' && !(secretKey instanceof Uint8Array)
        ? secretKey.secretKey
        : secretKey;
    rawBytes = typeof raw === 'string' ? fromBase64Url(raw).slice() : raw instanceof Uint8Array ? new Uint8Array(raw) : (() => {
      throw new PqcInvalidArgumentError('Archival secretKey must be a Uint8Array, Base64URL string, or SecretKeyHandle');
    })();
  }

  const suiteSpec = getArchivalSuite(inferredSuite ?? `ed25519-${DEFAULT_SLH_PARAM_SET}`);
  if (rawBytes.length !== suiteSpec.secretKeyBytes) {
    zeroize(rawBytes);
    throw new PqcKeyLengthError(
      `Archival ${suiteSpec.id} secretKey`,
      suiteSpec.secretKeyBytes,
      rawBytes.length
    );
  }
  return { skBytes: rawBytes, suiteSpec };
}

function buildArchivalEd25519Transcript(
  manifestBytes: Uint8Array,
  contextBytes: Uint8Array
): Uint8Array {
  return concatBytes(
    ARCHIVAL_ED25519_PREAMBLE,
    new Uint8Array([contextBytes.length]),
    contextBytes,
    manifestBytes
  );
}

/**
 * Generates an archival hybrid signing keypair (`Ed25519` + any of the 12 NIST FIPS 205 SLH-DSA sets).
 * Defaults to `'ed25519-slh-dsa-sha2-128s'` (`arch:0x01`, 100% v1.0.0 compatible).
 */
export function generateArchivalKeyPair(
  seedOrOptions?:
    | Uint8Array
    | { seed?: Uint8Array; suite?: ArchivalSuiteId | SlhDsaParamSetId },
  suiteArg?: ArchivalSuiteId | SlhDsaParamSetId
): ArchivalKeyPair {
  let seed: Uint8Array | undefined;
  let suiteId: ArchivalSuiteId | SlhDsaParamSetId =
    suiteArg ?? `ed25519-${DEFAULT_SLH_PARAM_SET}`;

  if (seedOrOptions instanceof Uint8Array) {
    seed = seedOrOptions;
  } else if (seedOrOptions && typeof seedOrOptions === 'object') {
    seed = seedOrOptions.seed;
    if (seedOrOptions.suite !== undefined) {
      suiteId = seedOrOptions.suite;
    }
  }

  const suiteSpec = getArchivalSuite(suiteId);

  let effectiveSeed: Uint8Array;
  let generatedInternally = false;

  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError('Archival seed must be a Uint8Array');
    }
    if (seed.length !== suiteSpec.seedBytes) {
      throw new PqcKeyLengthError(
        `Archival ${suiteSpec.id} dual seed`,
        suiteSpec.seedBytes,
        seed.length
      );
    }
    effectiveSeed = new Uint8Array(seed);
  } else {
    effectiveSeed = randomBytes(suiteSpec.seedBytes);
    generatedInternally = true;
  }

  try {
    const edSeed = effectiveSeed.slice(0, ED25519_SECRET_KEY_BYTE_LENGTH);
    const slhSeed = effectiveSeed.slice(
      ED25519_SECRET_KEY_BYTE_LENGTH,
      suiteSpec.seedBytes
    );

    const edKeys = ed25519.keygen(edSeed);
    const slhKeys = suiteSpec.slhSpec.impl.keygen(slhSeed);

    const publicKey = concatBytes(edKeys.publicKey, slhKeys.publicKey);
    const secretKey = concatBytes(edKeys.secretKey, slhKeys.secretKey);
    const kid = computeKeyId(publicKey);
    const kidHex = formatKeyId(kid);
    const publicKeyBase64Url = toBase64Url(publicKey);

    const secretKeyHandle = new SecretKeyHandle(secretKey, {
      kid: kidHex,
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      purpose: 'archival',
    });

    zeroize(edSeed, slhSeed);

    return protectKeyPair({
      suite: suiteSpec.id,
      archAlgId: suiteSpec.archAlgId,
      nistLevel: suiteSpec.nistLevel,
      publicKey,
      secretKey,
      secretKeyHandle,
      kid,
      kidHex,
      publicKeyBase64Url,
      prefixedPublicKey: `${PQPK1_PUBLIC_KEY_PREFIX}${publicKeyBase64Url}`,
      secretKeyBase64Url: toBase64Url(secretKey),
    });
  } finally {
    if (generatedInternally) {
      zeroize(effectiveSeed);
    }
  }
}

export function signArchivalDocument(
  documentData: Uint8Array | string,
  secretKey:
    | Uint8Array
    | string
    | SecretKeyHandle
    | (Pick<ArchivalKeyPair, 'secretKey'> & { suite?: ArchivalSuiteId }),
  metadata: ArchivalDocumentMetadataInput = {}
): ArchivalSignatureBundle {
  const { skBytes, suiteSpec } = extractArchivalSecretKey(secretKey, metadata.suite);
  const docBytes = toBytes(documentData);

  const extraEntropy = randomBytes(suiteSpec.slhSpec.signRandBytes);

  try {
    const edSk = skBytes.subarray(0, ED25519_SECRET_KEY_BYTE_LENGTH);
    const slhSk = skBytes.subarray(
      ED25519_SECRET_KEY_BYTE_LENGTH,
      suiteSpec.secretKeyBytes
    );

    const edPk = ed25519.getPublicKey(edSk);
    const slhPk = suiteSpec.slhSpec.impl.getPublicKey(slhSk);
    const combinedPk = concatBytes(edPk, slhPk);
    const kidHex = formatKeyId(computeKeyId(combinedPk));

    const sha512Hex = toHex(sha512(docBytes));
    const signedAtUtc = metadata.signedAtUtc ?? new Date().toISOString();
    if (Number.isNaN(Date.parse(signedAtUtc))) {
      throw new PqcInvalidArgumentError(`Invalid ISO-8601 signedAtUtc timestamp: "${signedAtUtc}"`);
    }

    const manifest: ArchivalManifest = {
      version: 'pqc-archival-v1',
      algorithm: suiteSpec.manifestAlgorithmLabel,
      kid: kidHex,
      filename: metadata.filename ?? 'document.bin',
      mimeType: metadata.mimeType ?? 'application/octet-stream',
      byteLength: docBytes.length,
      sha512: sha512Hex,
      signedAtUtc,
      ...(metadata.signerId !== undefined ? { signerId: metadata.signerId } : {}),
    };

    const manifestJson = JSON.stringify(manifest);
    const manifestBytes = encodeUtf8(manifestJson);
    const contextBytes = validateContextString(DOMAIN_ARCHIVAL_V1);

    const edTranscript = buildArchivalEd25519Transcript(manifestBytes, contextBytes);
    const edSig = ed25519.sign(edTranscript, edSk);
    const slhSig = suiteSpec.slhSpec.impl.sign(manifestBytes, slhSk, {
      context: contextBytes,
      extraEntropy,
    });

    const signature = concatBytes(edSig, slhSig);

    return {
      manifest,
      manifestJson,
      signature,
      signatureBase64Url: toBase64Url(signature),
      kidHex,
      suite: suiteSpec.id,
    };
  } finally {
    zeroize(skBytes, extraEntropy);
  }
}

export function verifyArchivalDocument(
  bundle: Pick<ArchivalSignatureBundle, 'manifestJson'> & {
    signature?: Uint8Array;
    signatureBase64Url?: string;
    suite?: ArchivalSuiteId;
  },
  documentData: Uint8Array | string,
  publicKey: Uint8Array | string,
  options: VerifyArchivalOptions = {}
): boolean {
  let suiteSpec = getArchivalSuite(
    options.suite ?? bundle?.suite ?? `ed25519-${DEFAULT_SLH_PARAM_SET}`
  );

  if (!options.suite && !bundle?.suite && typeof bundle?.manifestJson === 'string') {
    try {
      const peek = JSON.parse(bundle.manifestJson) as Record<string, unknown>;
      if (typeof peek?.algorithm === 'string') {
        const matched = SUITE_BY_MANIFEST_LABEL.get(peek.algorithm);
        if (matched) {
          suiteSpec = matched;
        }
      }
    } catch {
      // Handled below
    }
  }

  const pkBytes = decodeArchivalPublicKey(publicKey, suiteSpec);
  const expectedKidHex = formatKeyId(computeKeyId(pkBytes));

  enforceArchivalSuitePolicy(
    {
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      isHybrid: suiteSpec.isHybrid,
      kidHex: expectedKidHex,
    },
    options.policy
  );

  const docBytes = toBytes(documentData);
  if (!bundle || typeof bundle.manifestJson !== 'string') {
    return false;
  }

  let sigBytes: Uint8Array;
  try {
    if (bundle.signature instanceof Uint8Array) {
      sigBytes = bundle.signature;
    } else if (typeof bundle.signatureBase64Url === 'string') {
      sigBytes = fromBase64Url(bundle.signatureBase64Url);
    } else {
      return false;
    }
  } catch {
    return false;
  }

  if (sigBytes.length !== suiteSpec.signatureBytes) {
    return false;
  }

  const contextBytes = validateContextString(DOMAIN_ARCHIVAL_V1);
  const manifestBytes = encodeUtf8(bundle.manifestJson);

  const edPk = pkBytes.subarray(0, ED25519_PUBLIC_KEY_BYTE_LENGTH);
  const slhPk = pkBytes.subarray(
    ED25519_PUBLIC_KEY_BYTE_LENGTH,
    suiteSpec.publicKeyBytes
  );

  const edSig = sigBytes.subarray(0, ED25519_SIGNATURE_BYTE_LENGTH);
  const slhSig = sigBytes.subarray(
    ED25519_SIGNATURE_BYTE_LENGTH,
    suiteSpec.signatureBytes
  );

  const edTranscript = buildArchivalEd25519Transcript(manifestBytes, contextBytes);

  let edValid = false;
  let slhValid = false;

  try {
    edValid = ed25519.verify(edSig, edTranscript, edPk, { zip215: false });
  } catch {
    edValid = false;
  }

  try {
    slhValid = suiteSpec.slhSpec.impl.verify(slhSig, manifestBytes, slhPk, {
      context: contextBytes,
    });
  } catch {
    slhValid = false;
  }

  if (!(edValid && slhValid)) {
    return false;
  }

  let parsedManifest: Record<string, unknown>;
  try {
    parsedManifest = JSON.parse(bundle.manifestJson) as Record<string, unknown>;
  } catch {
    return false;
  }

  if (
    parsedManifest.version !== 'pqc-archival-v1' ||
    parsedManifest.algorithm !== suiteSpec.manifestAlgorithmLabel ||
    typeof parsedManifest.sha512 !== 'string' ||
    typeof parsedManifest.byteLength !== 'number' ||
    typeof parsedManifest.kid !== 'string'
  ) {
    return false;
  }

  if (!constantTimeStringEqual(parsedManifest.kid, expectedKidHex)) {
    return false;
  }

  if (parsedManifest.byteLength !== docBytes.length) {
    return false;
  }

  const actualSha512Hex = toHex(sha512(docBytes));
  return constantTimeStringEqual(parsedManifest.sha512, actualSha512Hex);
}

export const pqcArchivalSign = {
  suites: ARCHIVAL_SIGNATURE_SUITES,
  getSuite: getArchivalSuite,
  generateKeyPair: generateArchivalKeyPair,
  signDocument: signArchivalDocument,
  verifyDocument: verifyArchivalDocument,
} as const;
