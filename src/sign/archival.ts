import { ed25519 } from '@noble/curves/ed25519.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import {
  ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH,
  ARCHIVAL_SECRET_KEY_BYTE_LENGTH,
  ARCHIVAL_SIGNATURE_BYTE_LENGTH,
  DOMAIN_ARCHIVAL_V1,
  ED25519_PUBLIC_KEY_BYTE_LENGTH,
  ED25519_SECRET_KEY_BYTE_LENGTH,
  ED25519_SIGNATURE_BYTE_LENGTH,
  SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH,
  SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH,
  SLH_DSA_128S_SEED_BYTE_LENGTH,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcKeyLengthError } from '../errors.js';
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
const ARCHIVAL_SEED_BYTE_LENGTH = ED25519_SECRET_KEY_BYTE_LENGTH + SLH_DSA_128S_SEED_BYTE_LENGTH; // 80

export interface ArchivalKeyPair {
  /** 64-byte combined public key: Ed25519 (32B) || SLH-DSA-SHA2-128s (32B) */
  publicKey: Uint8Array;
  /** 96-byte combined secret key: Ed25519 (32B) || SLH-DSA-SHA2-128s (64B) */
  secretKey: Uint8Array;
  /** 8-byte Key Identifier */
  kid: Uint8Array;
  /** 16-char hex Key Identifier */
  kidHex: string;
  /** Base64URL-encoded 64-byte public key */
  publicKeyBase64Url: string;
  /** Base64URL-encoded 96-byte secret key */
  secretKeyBase64Url: string;
}

export interface ArchivalDocumentMetadataInput {
  filename?: string;
  mimeType?: string;
  signedAtUtc?: string;
  signerId?: string;
}

export interface ArchivalManifest {
  version: 'pqc-archival-v1';
  algorithm: 'Ed25519+SLH-DSA-SHA2-128s';
  kid: string;
  filename: string;
  mimeType: string;
  byteLength: number;
  sha512: string;
  signedAtUtc: string;
  signerId?: string;
}

export interface ArchivalSignatureBundle {
  /** Structured archival manifest binding SHA-512 document digest & file metadata */
  manifest: ArchivalManifest;
  /** Canonical serialized JSON string of `manifest` that was dual-signed */
  manifestJson: string;
  /** 7,920-byte combined signature: Ed25519 (64B) || SLH-DSA-SHA2-128s (7,856B) */
  signature: Uint8Array;
  /** Base64URL representation of the 7,920-byte dual signature */
  signatureBase64Url: string;
  /** 16-char hex Key ID */
  kidHex: string;
}

function normalizeArchivalPublicKey(publicKey: Uint8Array | string): Uint8Array {
  const bytes = typeof publicKey === 'string' ? fromBase64Url(publicKey) : publicKey;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Archival publicKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'Archival Ed25519+SLH-DSA-SHA2-128s publicKey',
      ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
}

function normalizeArchivalSecretKey(
  secretKey: Uint8Array | string | Pick<ArchivalKeyPair, 'secretKey'>
): Uint8Array {
  const raw =
    typeof secretKey === 'object' && !(secretKey instanceof Uint8Array)
      ? secretKey.secretKey
      : secretKey;
  const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Archival secretKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== ARCHIVAL_SECRET_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'Archival Ed25519+SLH-DSA-SHA2-128s secretKey',
      ARCHIVAL_SECRET_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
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
 * Generates an ultra-conservative 30-year archival signing keypair combining
 * `Ed25519` (RFC 8032) + `SLH-DSA-SHA2-128s` (NIST FIPS 205 stateless hash-based signature).
 *
 * Security of the post-quantum half relies strictly on SHA-256 preimage & collision resistance
 * with zero lattice assumptions.
 */
export function generateArchivalKeyPair(seed?: Uint8Array): ArchivalKeyPair {
  let effectiveSeed: Uint8Array;
  let generatedInternally = false;

  if (seed !== undefined) {
    if (!(seed instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError('Archival seed must be a Uint8Array');
    }
    if (seed.length !== ARCHIVAL_SEED_BYTE_LENGTH) {
      throw new PqcKeyLengthError('Archival dual seed', ARCHIVAL_SEED_BYTE_LENGTH, seed.length);
    }
    effectiveSeed = seed.slice();
  } else {
    effectiveSeed = randomBytes(ARCHIVAL_SEED_BYTE_LENGTH);
    generatedInternally = true;
  }

  try {
    const edSeed = effectiveSeed.slice(0, ED25519_SECRET_KEY_BYTE_LENGTH);
    const slhSeed = effectiveSeed.slice(ED25519_SECRET_KEY_BYTE_LENGTH, ARCHIVAL_SEED_BYTE_LENGTH);

    const edKeys = ed25519.keygen(edSeed);
    const slhKeys = slh_dsa_sha2_128s.keygen(slhSeed);

    const publicKey = concatBytes(edKeys.publicKey, slhKeys.publicKey);
    const secretKey = concatBytes(edKeys.secretKey, slhKeys.secretKey);
    const kid = computeKeyId(publicKey);

    zeroize(slhSeed);

    return {
      publicKey,
      secretKey,
      kid,
      kidHex: formatKeyId(kid),
      publicKeyBase64Url: toBase64Url(publicKey),
      secretKeyBase64Url: toBase64Url(secretKey),
    };
  } finally {
    if (generatedInternally) {
      zeroize(effectiveSeed);
    }
  }
}

/**
 * Flow 3: Archival Hash-Based Dual Document Signing (`Ed25519 + SLH-DSA-SHA2-128s`).
 *
 * Pre-hashes multi-megabyte documents with SHA-512 alongside file metadata
 * (`filename`, `mimeType`, `byteLength`, `signedAtUtc`) into a canonical JSON manifest,
 * then dual-signs the manifest under FIPS 205 context `"pqc-vibe:archival:v1"`.
 */
export function signArchivalDocument(
  documentData: Uint8Array | string,
  secretKey: Uint8Array | string | Pick<ArchivalKeyPair, 'secretKey'>,
  metadata: ArchivalDocumentMetadataInput = {}
): ArchivalSignatureBundle {
  const skBytes = normalizeArchivalSecretKey(secretKey);
  const docBytes = toBytes(documentData);

  const edSk = skBytes.subarray(0, ED25519_SECRET_KEY_BYTE_LENGTH);
  const slhSk = skBytes.subarray(
    ED25519_SECRET_KEY_BYTE_LENGTH,
    ED25519_SECRET_KEY_BYTE_LENGTH + SLH_DSA_128S_SECRET_KEY_BYTE_LENGTH
  );

  const edPk = ed25519.getPublicKey(edSk);
  const slhPk = slh_dsa_sha2_128s.getPublicKey(slhSk);
  const combinedPk = concatBytes(edPk, slhPk);
  const kidHex = formatKeyId(computeKeyId(combinedPk));

  const sha512Hex = toHex(sha512(docBytes));
  const signedAtUtc = metadata.signedAtUtc ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(signedAtUtc))) {
    throw new PqcInvalidArgumentError(`Invalid ISO-8601 signedAtUtc timestamp: "${signedAtUtc}"`);
  }

  const manifest: ArchivalManifest = {
    version: 'pqc-archival-v1',
    algorithm: 'Ed25519+SLH-DSA-SHA2-128s',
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
  const extraEntropy = randomBytes(slh_dsa_sha2_128s.lengths.signRand ?? 16);

  try {
    const edTranscript = buildArchivalEd25519Transcript(manifestBytes, contextBytes);
    const edSig = ed25519.sign(edTranscript, edSk);
    const slhSig = slh_dsa_sha2_128s.sign(manifestBytes, slhSk, {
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
    };
  } finally {
    zeroize(extraEntropy);
  }
}

/**
 * Verifies an archival dual-signed document bundle (`Ed25519 + SLH-DSA-SHA2-128s`).
 *
 * Enforces Strict AND-Verification:
 * 1. `documentData` byte length and SHA-512 digest match `manifest.byteLength` and `manifest.sha512`.
 * 2. `manifestJson` deserializes identically to `manifest` and matches `publicKey`'s `kid`.
 * 3. Both `Ed25519` (64B) AND `SLH-DSA-SHA2-128s` (7,856B) signatures verify under `"pqc-vibe:archival:v1"`.
 */
export function verifyArchivalDocument(
  bundle: Pick<ArchivalSignatureBundle, 'manifestJson'> & {
    signature?: Uint8Array;
    signatureBase64Url?: string;
  },
  documentData: Uint8Array | string,
  publicKey: Uint8Array | string
): boolean {
  const pkBytes = normalizeArchivalPublicKey(publicKey);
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

  if (sigBytes.length !== ARCHIVAL_SIGNATURE_BYTE_LENGTH) {
    return false;
  }

  const contextBytes = validateContextString(DOMAIN_ARCHIVAL_V1);
  const manifestBytes = encodeUtf8(bundle.manifestJson);

  const edPk = pkBytes.subarray(0, ED25519_PUBLIC_KEY_BYTE_LENGTH);
  const slhPk = pkBytes.subarray(
    ED25519_PUBLIC_KEY_BYTE_LENGTH,
    ED25519_PUBLIC_KEY_BYTE_LENGTH + SLH_DSA_128S_PUBLIC_KEY_BYTE_LENGTH
  );

  const edSig = sigBytes.subarray(0, ED25519_SIGNATURE_BYTE_LENGTH);
  const slhSig = sigBytes.subarray(
    ED25519_SIGNATURE_BYTE_LENGTH,
    ARCHIVAL_SIGNATURE_BYTE_LENGTH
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
    slhValid = slh_dsa_sha2_128s.verify(slhSig, manifestBytes, slhPk, {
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
    parsedManifest.algorithm !== 'Ed25519+SLH-DSA-SHA2-128s' ||
    typeof parsedManifest.sha512 !== 'string' ||
    typeof parsedManifest.byteLength !== 'number' ||
    typeof parsedManifest.kid !== 'string'
  ) {
    return false;
  }

  const expectedKidHex = formatKeyId(computeKeyId(pkBytes));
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
  generateKeyPair: generateArchivalKeyPair,
  signDocument: signArchivalDocument,
  verifyDocument: verifyArchivalDocument,
} as const;
