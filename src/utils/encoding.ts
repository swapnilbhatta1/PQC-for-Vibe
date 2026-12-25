import { PqcInvalidArgumentError, PqcWireFormatError } from '../errors.js';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

const BASE64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const BASE64URL_LOOKUP = (() => {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
    table[BASE64URL_ALPHABET.charCodeAt(i)] = i;
  }
  return table;
})();

const BASE64URL_REGEX = /^[A-Za-z0-9_-]*$/;
const HEX_REGEX = /^[0-9a-fA-F]*$/;

/**
 * Encodes a JavaScript UTF-8 string into a Uint8Array.
 */
export function encodeUtf8(input: string): Uint8Array {
  if (typeof input !== 'string') {
    throw new PqcInvalidArgumentError('Expected a UTF-8 string');
  }
  return textEncoder.encode(input);
}

/**
 * Strictly decodes a Uint8Array as valid UTF-8, rejecting invalid byte sequences.
 */
export function decodeUtf8(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('Expected a Uint8Array');
  }
  try {
    return textDecoder.decode(bytes);
  } catch {
    throw new PqcWireFormatError('Invalid UTF-8 byte sequence');
  }
}

/**
 * Normalizes a UTF-8 string or Uint8Array input into a detached Uint8Array view.
 */
export function toBytes(input: Uint8Array | string): Uint8Array {
  if (typeof input === 'string') {
    return encodeUtf8(input);
  }
  if (input instanceof Uint8Array) {
    return input;
  }
  throw new PqcInvalidArgumentError('Input must be a Uint8Array or string');
}

/**
 * Concatenates multiple Uint8Arrays into a single contiguous Uint8Array.
 */
export function concatBytes(...arrays: readonly Uint8Array[]): Uint8Array {
  let totalLength = 0;
  for (const arr of arrays) {
    totalLength += arr.length;
  }
  const result = new Uint8Array(totalLength);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

/**
 * Strict RFC 4648 §5 Base64URL encoder (unpadded, URL- and filename-safe, runtime-agnostic).
 * Works identically across Node.js, Edge Workers, Bun, Deno, and Browsers.
 */
export function toBase64Url(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new PqcInvalidArgumentError('toBase64Url expects a Uint8Array');
  }
  let out = '';
  const len = bytes.length;
  let i = 0;

  while (i + 2 < len) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
    i += 3;
  }

  const remaining = len - i;
  if (remaining === 1) {
    const n = bytes[i]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 2) & 63]! +
      BASE64URL_ALPHABET[(n & 3) << 4]!;
  } else if (remaining === 2) {
    const n = (bytes[i]! << 8) | bytes[i + 1]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 10) & 63]! +
      BASE64URL_ALPHABET[(n >>> 4) & 63]! +
      BASE64URL_ALPHABET[(n & 15) << 2]!;
  }

  return out;
}

/**
 * Strict canonical RFC 4648 §5 Base64URL decoder.
 * Rejects padding (`=`), non-URL characters (`+`, `/`), invalid trailing bits (malleability),
 * and impossible remainder lengths (`len % 4 === 1`).
 */
export function fromBase64Url(encoded: string): Uint8Array {
  if (typeof encoded !== 'string' || !BASE64URL_REGEX.test(encoded)) {
    throw new PqcWireFormatError('Invalid Base64URL encoding');
  }

  const len = encoded.length;
  const rem = len % 4;
  if (rem === 1) {
    throw new PqcWireFormatError('Invalid Base64URL length');
  }

  const fullGroups = Math.floor(len / 4);
  const extraBytes = rem === 2 ? 1 : rem === 3 ? 2 : 0;
  const out = new Uint8Array(fullGroups * 3 + extraBytes);

  let inIdx = 0;
  let outIdx = 0;

  for (let g = 0; g < fullGroups; g++) {
    const c0 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c1 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c2 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c3 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  if (rem === 2) {
    const c0 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c1 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    // Reject non-canonical non-zero trailing bits in c1 (lower 4 bits must be 0)
    if ((c1 & 0x0f) !== 0) {
      throw new PqcWireFormatError('Non-canonical Base64URL trailing bits');
    }
    out[outIdx++] = ((c0 << 2) | (c1 >>> 4)) & 0xff;
  } else if (rem === 3) {
    const c0 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c1 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    const c2 = BASE64URL_LOOKUP[encoded.charCodeAt(inIdx++)]!;
    // Reject non-canonical non-zero trailing bits in c2 (lower 2 bits must be 0)
    if ((c2 & 0x03) !== 0) {
      throw new PqcWireFormatError('Non-canonical Base64URL trailing bits');
    }
    const n = (c0 << 10) | (c1 << 4) | (c2 >>> 2);
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  return out;
}

/**
 * Encodes a Uint8Array to lowercase hexadecimal string.
 */
export function toHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Decodes a hexadecimal string into a Uint8Array.
 */
export function fromHex(hex: string): Uint8Array {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !HEX_REGEX.test(hex)) {
    throw new PqcWireFormatError('Invalid hexadecimal string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Constant-time byte array equality check.
 * Accumulates bitwise XOR across every byte without early branching on content mismatch.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Constant-time UTF-8 string equality check.
 */
export function constantTimeStringEqual(a: string, b: string): boolean {
  if (typeof a !== 'string' || typeof b !== 'string') {
    return false;
  }
  return constantTimeEqual(encodeUtf8(a), encodeUtf8(b));
}

/**
 * Overwrites one or more sensitive secret buffers in place with zeros.
 */
export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf instanceof Uint8Array) {
      buf.fill(0);
    }
  }
}

/**
 * Draws cryptographically secure random bytes from global WebCrypto CSPRNG.
 */
export function randomBytes(byteLength: number): Uint8Array {
  if (!Number.isInteger(byteLength) || byteLength < 0) {
    throw new PqcInvalidArgumentError(`Invalid random byte length: ${byteLength}`);
  }
  const buf = new Uint8Array(byteLength);
  if (byteLength === 0) {
    return buf;
  }
  // WebCrypto getRandomValues has a 65,536-byte limit per call
  const maxChunk = 65536;
  for (let offset = 0; offset < byteLength; offset += maxChunk) {
    const end = Math.min(offset + maxChunk, byteLength);
    globalThis.crypto.getRandomValues(buf.subarray(offset, end));
  }
  return buf;
}

/**
 * Converts a Uint8Array view safely into an ArrayBuffer slice compatible with WebCrypto BufferSource.
 */
export function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}
