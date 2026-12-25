import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import {
  AES_GCM_IV_BYTE_LENGTH,
  AES_GCM_TAG_BYTE_LENGTH,
  ALG_ID_XWING_STREAM_AES256GCM,
  DEK_BYTE_LENGTH,
  DOMAIN_STREAM_KEK_V1,
  HKDF_SALT_BYTE_LENGTH,
  KEK_BYTE_LENGTH,
  PQV1_HEADER_BYTE_LENGTH,
  PQS1_MAGIC,
  STREAM_DEFAULT_CHUNK_BYTE_LENGTH,
  STREAM_MAX_CHUNK_BYTE_LENGTH,
  STREAM_MIN_CHUNK_BYTE_LENGTH,
  WRAPPED_DEK_BYTE_LENGTH,
  XWING_CIPHERTEXT_BYTE_LENGTH,
  XWING_PUBLIC_KEY_BYTE_LENGTH,
  XWING_SECRET_KEY_BYTE_LENGTH,
} from '../constants.js';
import {
  PqcAuthenticationError,
  PqcInvalidArgumentError,
  PqcKeyLengthError,
} from '../errors.js';
import {
  concatBytes,
  constantTimeEqual,
  encodeUtf8,
  fromBase64Url,
  randomBytes,
  toBufferSource,
  zeroize,
} from '../utils/encoding.js';
import { computeKeyId, parsePqv1Header, serializePqv1Header } from '../utils/header.js';
import type { DecryptionKeyCandidate } from './hybrid-vault.js';

const STREAM_KEK_INFO = encodeUtf8(DOMAIN_STREAM_KEK_V1);

/**
 * Preamble length before chunk frames begin:
 * `header (53B) || kemCipherText (1120B) || wrappedDek (48B) = 1,221 bytes`
 */
export const PQS1_PREAMBLE_BYTE_LENGTH =
  PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH + WRAPPED_DEK_BYTE_LENGTH; // 1221

const CHUNK_FRAME_HEADER_LENGTH = 5; // uint32BE(plainLen) (4B) || isFinal (1B)

export interface EncryptStreamOptions {
  /** Plaintext bytes per AEAD frame (default: 65,536 = 64 KiB) */
  chunkByteLength?: number;
  /** Optional contextual AAD (e.g. `"room:med-91|file:mri-scan.dcm"`) */
  aadContext?: string | Uint8Array;
}

export interface DecryptStreamOptions {
  aadContext?: string | Uint8Array;
}

function normalizeRecipientPublicKey(publicKey: Uint8Array | string): Uint8Array {
  const bytes = typeof publicKey === 'string' ? fromBase64Url(publicKey) : publicKey;
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('recipientPublicKey must be a Uint8Array or Base64URL string');
  }
  if (bytes.length !== XWING_PUBLIC_KEY_BYTE_LENGTH) {
    throw new PqcKeyLengthError(
      'X-Wing recipientPublicKey',
      XWING_PUBLIC_KEY_BYTE_LENGTH,
      bytes.length
    );
  }
  return bytes;
}

function resolveStreamSecretKey(
  keyOrRing: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  targetKid: Uint8Array
): Uint8Array {
  const candidates = Array.isArray(keyOrRing)
    ? (keyOrRing as readonly DecryptionKeyCandidate[])
    : [keyOrRing as DecryptionKeyCandidate];

  if (candidates.length === 0) {
    throw new PqcInvalidArgumentError('At least one decryption secret key must be provided');
  }

  const normalized = candidates.map((item) => {
    const raw =
      typeof item === 'object' && !(item instanceof Uint8Array) ? item.secretKey : item;
    const bytes = typeof raw === 'string' ? fromBase64Url(raw) : raw;
    if (!(bytes instanceof Uint8Array)) {
      throw new PqcInvalidArgumentError(
        'recipientSecretKey must be a Uint8Array or Base64URL string'
      );
    }
    if (bytes.length !== XWING_SECRET_KEY_BYTE_LENGTH) {
      throw new PqcKeyLengthError(
        'X-Wing recipientSecretKey',
        XWING_SECRET_KEY_BYTE_LENGTH,
        bytes.length
      );
    }
    return bytes;
  });

  for (const sk of normalized) {
    const pk = ml_kem768_x25519.getPublicKey(sk);
    if (constantTimeEqual(computeKeyId(pk), targetKid)) {
      return sk;
    }
  }
  throw new PqcAuthenticationError();
}

function deriveChunkIv(noncePrefix8: Uint8Array, chunkIndex: number): Uint8Array {
  const iv = new Uint8Array(AES_GCM_IV_BYTE_LENGTH);
  iv.set(noncePrefix8, 0);
  const view = new DataView(iv.buffer, iv.byteOffset, iv.byteLength);
  view.setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

function computeChunkAad(
  headerBytes: Uint8Array,
  contextBytes: Uint8Array,
  chunkIndex: number,
  isFinal: boolean
): Uint8Array {
  const meta = new Uint8Array(5);
  const view = new DataView(meta.buffer);
  view.setUint32(0, chunkIndex >>> 0, false);
  meta[4] = isFinal ? 0x01 : 0x00;
  return sha256(concatBytes(headerBytes, contextBytes, meta));
}

/**
 * Chunked 64 KiB STREAM-AEAD hybrid encryption generator (`PQS1`).
 *
 * Encrypts arbitrarily large files or streams with constant ~1.2 KiB X-Wing KEM overhead
 * and bounded memory usage, preventing chunk reordering, truncation, and splice attacks.
 */
export async function* encryptStream(
  source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  recipientPublicKey: Uint8Array | string,
  options: EncryptStreamOptions = {}
): AsyncGenerator<Uint8Array, void, undefined> {
  const pk = normalizeRecipientPublicKey(recipientPublicKey);
  const chunkSize = options.chunkByteLength ?? STREAM_DEFAULT_CHUNK_BYTE_LENGTH;

  if (
    !Number.isInteger(chunkSize) ||
    chunkSize < STREAM_MIN_CHUNK_BYTE_LENGTH ||
    chunkSize > STREAM_MAX_CHUNK_BYTE_LENGTH
  ) {
    throw new PqcInvalidArgumentError(
      `chunkByteLength must be an integer between ${STREAM_MIN_CHUNK_BYTE_LENGTH} and ${STREAM_MAX_CHUNK_BYTE_LENGTH}`
    );
  }

  const contextBytes =
    options.aadContext === undefined
      ? new Uint8Array(0)
      : typeof options.aadContext === 'string'
        ? encodeUtf8(options.aadContext)
        : options.aadContext;

  const dek = randomBytes(DEK_BYTE_LENGTH);
  const hkdfSalt = randomBytes(HKDF_SALT_BYTE_LENGTH);
  const wrapIv = randomBytes(AES_GCM_IV_BYTE_LENGTH);
  const noncePrefix = randomBytes(8);

  // Store 8B noncePrefix || 4B uint32BE(chunkSize) inside the 12-byte payloadIv header slot
  const streamMeta12 = new Uint8Array(12);
  streamMeta12.set(noncePrefix, 0);
  new DataView(streamMeta12.buffer).setUint32(8, chunkSize, false);

  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;
  let dekKey: CryptoKey | null = null;

  try {
    const encapsulated = ml_kem768_x25519.encapsulate(pk);
    sharedSecret = encapsulated.sharedSecret;
    kek = hkdf(sha256, sharedSecret, hkdfSalt, STREAM_KEK_INFO, KEK_BYTE_LENGTH);

    const kid = computeKeyId(pk);
    const header = serializePqv1Header({
      magic: PQS1_MAGIC,
      algId: ALG_ID_XWING_STREAM_AES256GCM,
      kid,
      hkdfSalt,
      wrapIv,
      payloadIv: streamMeta12,
    });

    const kekKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toBufferSource(kek),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const wrappedDekBuf = await globalThis.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toBufferSource(wrapIv),
        additionalData: toBufferSource(header),
        tagLength: 128,
      },
      kekKey,
      toBufferSource(dek)
    );

    dekKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toBufferSource(dek),
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );

    // Zeroize raw key bytes as soon as non-extractable WebCrypto CryptoKey is imported
    zeroize(dek, kek, sharedSecret);

    // Yield 1,221-byte stream preamble first
    yield concatBytes(header, encapsulated.cipherText, new Uint8Array(wrappedDekBuf));

    let pending: Uint8Array = new Uint8Array(0);
    let chunkIndex = 0;

    const encryptFrame = async (plainSlice: Uint8Array, isFinal: boolean): Promise<Uint8Array> => {
      if (chunkIndex > 0xffffffff) {
        throw new PqcInvalidArgumentError('Stream chunk counter overflow');
      }
      const iv = deriveChunkIv(noncePrefix, chunkIndex);
      const aad = computeChunkAad(header, contextBytes, chunkIndex, isFinal);
      const cipherBuf = await globalThis.crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: toBufferSource(iv),
          additionalData: toBufferSource(aad),
          tagLength: 128,
        },
        dekKey!,
        toBufferSource(plainSlice)
      );

      const frameHeader = new Uint8Array(CHUNK_FRAME_HEADER_LENGTH);
      new DataView(frameHeader.buffer).setUint32(0, plainSlice.length, false);
      frameHeader[4] = isFinal ? 0x01 : 0x00;

      chunkIndex += 1;
      return concatBytes(frameHeader, new Uint8Array(cipherBuf));
    };

    for await (const incoming of source) {
      if (!(incoming instanceof Uint8Array)) {
        throw new PqcInvalidArgumentError('Stream chunks must be Uint8Arrays');
      }
      if (incoming.length === 0) {
        continue;
      }
      pending = pending.length === 0 ? incoming : concatBytes(pending, incoming);

      // Always keep at least 1 byte in `pending` so we know unambiguously which frame is final
      while (pending.length > chunkSize) {
        const slice = pending.subarray(0, chunkSize);
        yield await encryptFrame(slice, false);
        pending = pending.slice(chunkSize);
      }
    }

    // Emit the authenticated terminal frame (even for 0-byte empty streams)
    yield await encryptFrame(pending, true);
  } finally {
    zeroize(dek, kek, sharedSecret);
  }
}

/**
 * Chunked STREAM-AEAD hybrid decryption generator (`PQS1`).
 *
 * Verifies every chunk's AES-256-GCM tag, monotonic chunk counter, contextual AAD,
 * and final-frame termination marker before yielding plaintext bytes.
 */
export async function* decryptStream(
  encryptedSource: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  recipientSecretKey: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  options: DecryptStreamOptions = {}
): AsyncGenerator<Uint8Array, void, undefined> {
  const contextBytes =
    options.aadContext === undefined
      ? new Uint8Array(0)
      : typeof options.aadContext === 'string'
        ? encodeUtf8(options.aadContext)
        : options.aadContext;

  let buffer: Uint8Array = new Uint8Array(0);
  let preambleParsed = false;
  let rawHeader: Uint8Array | null = null;
  let noncePrefix: Uint8Array | null = null;
  let maxChunkSize = 0;
  let dekKey: CryptoKey | null = null;
  let chunkIndex = 0;
  let sawFinalFrame = false;

  let sharedSecret: Uint8Array | null = null;
  let kek: Uint8Array | null = null;
  let dekBytes: Uint8Array | null = null;

  try {
    for await (const incoming of encryptedSource) {
      if (!(incoming instanceof Uint8Array)) {
        throw new PqcAuthenticationError();
      }
      if (incoming.length === 0) {
        continue;
      }
      buffer = buffer.length === 0 ? incoming.slice() : concatBytes(buffer, incoming);

      if (!preambleParsed && buffer.length >= PQS1_PREAMBLE_BYTE_LENGTH) {
        let parsed;
        try {
          parsed = parsePqv1Header(buffer, PQS1_MAGIC, ALG_ID_XWING_STREAM_AES256GCM);
        } catch {
          throw new PqcAuthenticationError();
        }

        const matchingSk = resolveStreamSecretKey(recipientSecretKey, parsed.kid);

        rawHeader = parsed.rawHeader;
        noncePrefix = parsed.payloadIv.slice(0, 8);
        maxChunkSize = new DataView(
          parsed.payloadIv.buffer,
          parsed.payloadIv.byteOffset,
          parsed.payloadIv.byteLength
        ).getUint32(8, false);

        if (
          maxChunkSize < STREAM_MIN_CHUNK_BYTE_LENGTH ||
          maxChunkSize > STREAM_MAX_CHUNK_BYTE_LENGTH
        ) {
          throw new PqcAuthenticationError();
        }

        const kemCt = buffer.subarray(
          PQV1_HEADER_BYTE_LENGTH,
          PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH
        );
        const wrappedDek = buffer.subarray(
          PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH,
          PQS1_PREAMBLE_BYTE_LENGTH
        );

        try {
          sharedSecret = ml_kem768_x25519.decapsulate(kemCt, matchingSk);
          kek = hkdf(sha256, sharedSecret, parsed.hkdfSalt, STREAM_KEK_INFO, KEK_BYTE_LENGTH);

          const kekKey = await globalThis.crypto.subtle.importKey(
            'raw',
            toBufferSource(kek),
            { name: 'AES-GCM', length: 256 },
            false,
            ['decrypt']
          );
          const dekBuf = await globalThis.crypto.subtle.decrypt(
            {
              name: 'AES-GCM',
              iv: toBufferSource(parsed.wrapIv),
              additionalData: toBufferSource(rawHeader),
              tagLength: 128,
            },
            kekKey,
            toBufferSource(wrappedDek)
          );
          dekBytes = new Uint8Array(dekBuf);
          dekKey = await globalThis.crypto.subtle.importKey(
            'raw',
            toBufferSource(dekBytes),
            { name: 'AES-GCM', length: 256 },
            false,
            ['decrypt']
          );
        } catch {
          throw new PqcAuthenticationError();
        } finally {
          zeroize(dekBytes, kek, sharedSecret);
        }

        buffer = buffer.slice(PQS1_PREAMBLE_BYTE_LENGTH);
        preambleParsed = true;
      }

      while (preambleParsed && buffer.length >= CHUNK_FRAME_HEADER_LENGTH) {
        if (sawFinalFrame) {
          // Trailing bytes after the authenticated final frame = splice attack!
          throw new PqcAuthenticationError();
        }

        const plainLen = new DataView(
          buffer.buffer,
          buffer.byteOffset,
          buffer.byteLength
        ).getUint32(0, false);
        const isFinalByte = buffer[4]!;

        if (
          plainLen > maxChunkSize ||
          (isFinalByte !== 0x00 && isFinalByte !== 0x01) ||
          (isFinalByte === 0x00 && plainLen !== maxChunkSize)
        ) {
          throw new PqcAuthenticationError();
        }

        const totalFrameLen = CHUNK_FRAME_HEADER_LENGTH + plainLen + AES_GCM_TAG_BYTE_LENGTH;
        if (buffer.length < totalFrameLen) {
          break;
        }

        const isFinal = isFinalByte === 0x01;
        const cipherAndTag = buffer.subarray(CHUNK_FRAME_HEADER_LENGTH, totalFrameLen);
        const iv = deriveChunkIv(noncePrefix!, chunkIndex);
        const aad = computeChunkAad(rawHeader!, contextBytes, chunkIndex, isFinal);

        let plainBuf: ArrayBuffer;
        try {
          plainBuf = await globalThis.crypto.subtle.decrypt(
            {
              name: 'AES-GCM',
              iv: toBufferSource(iv),
              additionalData: toBufferSource(aad),
              tagLength: 128,
            },
            dekKey!,
            toBufferSource(cipherAndTag)
          );
        } catch {
          throw new PqcAuthenticationError();
        }

        chunkIndex += 1;
        buffer = buffer.slice(totalFrameLen);

        if (isFinal) {
          sawFinalFrame = true;
        }

        const plainChunk = new Uint8Array(plainBuf);
        if (plainChunk.length > 0 || isFinal) {
          if (plainChunk.length > 0) {
            yield plainChunk;
          }
        }
      }
    }

    if (!preambleParsed || !sawFinalFrame || buffer.length !== 0) {
      // Early truncation or leftover unauthenticated bytes
      throw new PqcAuthenticationError();
    }
  } finally {
    zeroize(dekBytes, kek, sharedSecret);
  }
}

/**
 * Convenience helper to encrypt a multi-megabyte buffer via chunked `PQS1` STREAM-AEAD.
 */
export async function encryptLargePayload(
  payload: Uint8Array,
  recipientPublicKey: Uint8Array | string,
  options: EncryptStreamOptions = {}
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const frame of encryptStream([payload], recipientPublicKey, options)) {
    chunks.push(frame);
  }
  return concatBytes(...chunks);
}

/**
 * Convenience helper to decrypt a chunked `PQS1` STREAM-AEAD payload back into a single Uint8Array.
 */
export async function decryptLargePayload(
  encryptedPayload: Uint8Array,
  recipientSecretKey: DecryptionKeyCandidate | readonly DecryptionKeyCandidate[],
  options: DecryptStreamOptions = {}
): Promise<Uint8Array> {
  const chunks: Uint8Array[] = [];
  for await (const plain of decryptStream([encryptedPayload], recipientSecretKey, options)) {
    chunks.push(plain);
  }
  return concatBytes(...chunks);
}

export const pqcStream = {
  encryptStream,
  decryptStream,
  encryptBuffer: encryptLargePayload,
  decryptBuffer: decryptLargePayload,
} as const;
