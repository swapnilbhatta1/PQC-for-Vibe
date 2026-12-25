import { sha256 } from '@noble/hashes/sha2.js';
import {
  AES_GCM_IV_BYTE_LENGTH,
  ALG_ID_XWING_HKDF_AES256GCM,
  HKDF_SALT_BYTE_LENGTH,
  KID_BYTE_LENGTH,
  PQV1_HEADER_BYTE_LENGTH,
  PQV1_MAGIC,
  PQV1_MAGIC_ASCII,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcWireFormatError } from '../errors.js';
import { concatBytes, constantTimeEqual, decodeUtf8, encodeUtf8, toHex } from './encoding.js';

export interface Pqv1HeaderParams {
  algId?: number;
  kid: Uint8Array;
  hkdfSalt: Uint8Array;
  wrapIv: Uint8Array;
  payloadIv: Uint8Array;
  magic?: Uint8Array;
}

export interface ParsedPqv1Header {
  magic: string;
  algId: number;
  kid: Uint8Array;
  kidHex: string;
  hkdfSalt: Uint8Array;
  wrapIv: Uint8Array;
  payloadIv: Uint8Array;
  rawHeader: Uint8Array;
}

/**
 * Computes an 8-byte deterministic Key Identifier (`kid`) from any public key:
 * `kid = SHA-256(publicKey)[0..8]`
 */
export function computeKeyId(publicKey: Uint8Array): Uint8Array {
  if (!(publicKey instanceof Uint8Array) || publicKey.length === 0) {
    throw new PqcInvalidArgumentError('Public key must be a non-empty Uint8Array');
  }
  return sha256(publicKey).slice(0, KID_BYTE_LENGTH);
}

/**
 * Formats an 8-byte Key Identifier (`kid`) as a 16-character lowercase hex string.
 */
export function formatKeyId(kid: Uint8Array): string {
  if (!(kid instanceof Uint8Array) || kid.length !== KID_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(`Key ID must be ${KID_BYTE_LENGTH} bytes`);
  }
  return toHex(kid);
}

/**
 * Serializes the canonical 53-byte PQV1 binary header:
 * `magic (4B) || algId (1B) || kid (8B) || hkdfSalt (16B) || wrapIv (12B) || payloadIv (12B)`
 */
export function serializePqv1Header(params: Pqv1HeaderParams): Uint8Array {
  const magic = params.magic ?? PQV1_MAGIC;
  const algId = params.algId ?? ALG_ID_XWING_HKDF_AES256GCM;

  if (magic.length !== 4) {
    throw new PqcInvalidArgumentError('Wire magic must be exactly 4 bytes');
  }
  if (!Number.isInteger(algId) || algId < 0 || algId > 0xff) {
    throw new PqcInvalidArgumentError('algId must be an unsigned byte (0..255)');
  }
  if (params.kid.length !== KID_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(`kid must be ${KID_BYTE_LENGTH} bytes`);
  }
  if (params.hkdfSalt.length !== HKDF_SALT_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(`hkdfSalt must be ${HKDF_SALT_BYTE_LENGTH} bytes`);
  }
  if (params.wrapIv.length !== AES_GCM_IV_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(`wrapIv must be ${AES_GCM_IV_BYTE_LENGTH} bytes`);
  }
  if (params.payloadIv.length !== AES_GCM_IV_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(`payloadIv must be ${AES_GCM_IV_BYTE_LENGTH} bytes`);
  }

  const header = new Uint8Array(PQV1_HEADER_BYTE_LENGTH);
  let offset = 0;

  header.set(magic, offset);
  offset += 4;

  header[offset] = algId;
  offset += 1;

  header.set(params.kid, offset);
  offset += KID_BYTE_LENGTH;

  header.set(params.hkdfSalt, offset);
  offset += HKDF_SALT_BYTE_LENGTH;

  header.set(params.wrapIv, offset);
  offset += AES_GCM_IV_BYTE_LENGTH;

  header.set(params.payloadIv, offset);
  return header;
}

/**
 * Parses and validates a 53-byte PQV1 binary header from the prefix of an envelope buffer.
 * Pass `expectedAlgId = null` to accept any valid suite `algId` for subsequent suite lookup.
 */
export function parsePqv1Header(
  envelopeBytes: Uint8Array,
  expectedMagic: Uint8Array = PQV1_MAGIC,
  expectedAlgId: number | readonly number[] | null = ALG_ID_XWING_HKDF_AES256GCM
): ParsedPqv1Header {
  if (!(envelopeBytes instanceof Uint8Array) || envelopeBytes.length < PQV1_HEADER_BYTE_LENGTH) {
    throw new PqcWireFormatError(
      `Envelope shorter than ${PQV1_HEADER_BYTE_LENGTH}-byte canonical header`
    );
  }

  const magicSlice = envelopeBytes.subarray(0, 4);
  if (!constantTimeEqual(magicSlice, expectedMagic)) {
    throw new PqcWireFormatError('Invalid envelope magic bytes');
  }

  const algId = envelopeBytes[4]!;
  if (typeof expectedAlgId === 'number' && algId !== expectedAlgId) {
    throw new PqcWireFormatError(
      `Unsupported envelope algorithm ID: 0x${algId.toString(16).padStart(2, '0')}`
    );
  } else if (Array.isArray(expectedAlgId) && !expectedAlgId.includes(algId)) {
    throw new PqcWireFormatError(
      `Unsupported envelope algorithm ID: 0x${algId.toString(16).padStart(2, '0')}`
    );
  }

  let offset = 5;
  const kid = envelopeBytes.slice(offset, offset + KID_BYTE_LENGTH);
  offset += KID_BYTE_LENGTH;

  const hkdfSalt = envelopeBytes.slice(offset, offset + HKDF_SALT_BYTE_LENGTH);
  offset += HKDF_SALT_BYTE_LENGTH;

  const wrapIv = envelopeBytes.slice(offset, offset + AES_GCM_IV_BYTE_LENGTH);
  offset += AES_GCM_IV_BYTE_LENGTH;

  const payloadIv = envelopeBytes.slice(offset, offset + AES_GCM_IV_BYTE_LENGTH);

  const rawHeader = envelopeBytes.slice(0, PQV1_HEADER_BYTE_LENGTH);
  const magicAscii = expectedMagic === PQV1_MAGIC ? PQV1_MAGIC_ASCII : decodeUtf8(magicSlice);

  return {
    magic: magicAscii,
    algId,
    kid,
    kidHex: toHex(kid),
    hkdfSalt,
    wrapIv,
    payloadIv,
    rawHeader,
  };
}

/**
 * Computes the combined payload Additional Authenticated Data (AAD):
 * `effectiveAAD = SHA-256(header || encodeUTF8(aadContext || ""))`
 */
export function computeEffectiveAad(
  headerBytes: Uint8Array,
  aadContext?: string | Uint8Array
): Uint8Array {
  if (!(headerBytes instanceof Uint8Array) || headerBytes.length !== PQV1_HEADER_BYTE_LENGTH) {
    throw new PqcInvalidArgumentError(
      `Header must be exactly ${PQV1_HEADER_BYTE_LENGTH} bytes for AAD binding`
    );
  }
  const contextBytes =
    aadContext === undefined
      ? new Uint8Array(0)
      : typeof aadContext === 'string'
        ? encodeUtf8(aadContext)
        : aadContext;

  return sha256(concatBytes(headerBytes, contextBytes));
}
