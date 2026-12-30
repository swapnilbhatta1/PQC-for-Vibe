import type {
  ArchivalSuiteId,
  KemSuiteId,
  NistSecurityLevel,
  SignatureSuiteId,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcKeyDisposedError } from '../errors.js';
import { zeroize } from '../utils/encoding.js';

const NODE_INSPECT_CUSTOM = Symbol.for('nodejs.util.inspect.custom');

export type ManagedSuiteId = KemSuiteId | SignatureSuiteId | ArchivalSuiteId | string;

export interface SecretKeyHandleMetadata {
  readonly kid: string;
  readonly suite: ManagedSuiteId;
  readonly nistLevel: NistSecurityLevel;
  readonly purpose: 'kem' | 'signature' | 'archival' | 'symmetric';
  readonly createdAt?: string;
}

/**
 * Redacted in-memory secret key wrapper (`SecretKeyHandle`).
 *
 * Security Properties:
 * 1. Stores raw secret key bytes inside an ECMAScript private field (`#secretBytes`) inaccessible
 *    via `Object.keys()`, `Object.getOwnPropertyNames()`, structured logging, or `JSON.stringify()`.
 * 2. Custom `toString()`, `toJSON()`, `[Symbol.toPrimitive]`, and Node `util.inspect` hooks
 *    always emit `"[REDACTED PQC SECRET KEY kid=<kid>]"` so accidental `console.log(key)` or
 *    error telemetry in vibe-coded applications never leaks key material.
 * 3. `.zeroize()` overwrites the backing `Uint8Array` buffer with zeros and transitions the handle
 *    permanently to `disposed = true`.
 */
export class SecretKeyHandle {
  #secretBytes: Uint8Array | null;
  #disposed = false;

  public readonly kid: string;
  public readonly suite: ManagedSuiteId;
  public readonly nistLevel: NistSecurityLevel;
  public readonly purpose: 'kem' | 'signature' | 'archival' | 'symmetric';
  public readonly createdAt: string;

  constructor(secretBytes: Uint8Array, metadata: SecretKeyHandleMetadata) {
    if (!(secretBytes instanceof Uint8Array) || secretBytes.length === 0) {
      throw new PqcInvalidArgumentError('SecretKeyHandle requires a non-empty Uint8Array');
    }
    if (typeof metadata?.kid !== 'string' || metadata.kid.trim().length === 0) {
      throw new PqcInvalidArgumentError('SecretKeyHandle requires a non-empty kid string');
    }
    // Detach into an owned copy so external caller mutation or retention cannot alias internal state
    this.#secretBytes = new Uint8Array(secretBytes);
    this.kid = metadata.kid.trim().toLowerCase();
    this.suite = metadata.suite;
    this.nistLevel = metadata.nistLevel;
    this.purpose = metadata.purpose;
    this.createdAt = metadata.createdAt ?? new Date().toISOString();
    Object.freeze(this);
  }

  public get disposed(): boolean {
    return this.#disposed;
  }

  public get byteLength(): number {
    if (this.#disposed || !this.#secretBytes) {
      throw new PqcKeyDisposedError(this.kid);
    }
    return this.#secretBytes.length;
  }

  public get redactedLabel(): string {
    return `[REDACTED PQC SECRET KEY kid=${this.kid}]`;
  }

  /**
   * Executes a cryptographic callback with temporary read access to a detached copy of the secret key,
   * automatically zeroizing the temporary scratch buffer in a `finally` block.
   */
  public useSecretBytes<T>(fn: (secretKeyBytes: Uint8Array) => T): T {
    if (this.#disposed || !this.#secretBytes) {
      throw new PqcKeyDisposedError(this.kid);
    }
    const scratch = this.#secretBytes.slice();
    try {
      return fn(scratch);
    } finally {
      zeroize(scratch);
    }
  }

  /**
   * Async variant of `useSecretBytes` that zeroizes the scratch copy after the promise settles.
   */
  public async useSecretBytesAsync<T>(
    fn: (secretKeyBytes: Uint8Array) => Promise<T>
  ): Promise<T> {
    if (this.#disposed || !this.#secretBytes) {
      throw new PqcKeyDisposedError(this.kid);
    }
    const scratch = this.#secretBytes.slice();
    try {
      return await fn(scratch);
    } finally {
      zeroize(scratch);
    }
  }

  /**
   * Overwrites the underlying `Uint8Array` buffer with zeros and permanently disposes this handle.
   * Safe and idempotent to call multiple times.
   */
  public zeroize(): void {
    if (this.#secretBytes) {
      zeroize(this.#secretBytes);
      this.#secretBytes = null;
    }
    this.#disposed = true;
  }

  public toString(): string {
    return this.redactedLabel;
  }

  public toJSON(): string {
    return this.redactedLabel;
  }

  public valueOf(): string {
    return this.redactedLabel;
  }

  public [Symbol.toPrimitive](): string {
    return this.redactedLabel;
  }

  public get [Symbol.toStringTag](): string {
    return 'SecretKeyHandle';
  }

  public [NODE_INSPECT_CUSTOM](): string {
    return this.redactedLabel;
  }
}

export function isSecretKeyHandle(value: unknown): value is SecretKeyHandle {
  return value instanceof SecretKeyHandle;
}

/** Keep explicit export access while excluding key material from routine logging and object spreads. */
export function protectKeyPair<T extends object>(pair: T): T {
  for (const name of ['seed', 'secretKey', 'secretKeyBase64Url', 'seedBase64Url']) {
    if (Object.hasOwn(pair, name)) Object.defineProperty(pair, name, { enumerable: false });
  }
  return pair;
}
