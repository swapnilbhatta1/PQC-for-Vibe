import type { KemSuiteId, NistSecurityLevel, SignatureSuiteId } from '../constants.js';
import {
  PqcAuthenticationError,
  PqcInvalidArgumentError,
  PqcKeyIdMismatchError,
  PqcPolicyViolationError,
} from '../errors.js';
import {
  generateSigningKeyPair,
  deriveSigningPublicKey,
  normalizeSigningSecretKeyForSuite,
  resolveSigningPublicKeyAndSuite,
  signWithContextBytes,
  type SigningSecretKeyInput,
} from '../sign/hybrid-sign.js';
import { concatBytes, constantTimeEqual, zeroize } from '../utils/encoding.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import { getHybridKemSuite, HYBRID_KEM_SUITES } from '../vault/kem-suites.js';
import { SecretKeyHandle } from './handle.js';

export type KeyLifecycleStatus = 'active' | 'verify_only' | 'decrypt_only' | 'revoked';

export interface KeyMetadata {
  readonly kid: string;
  readonly suite: string;
  readonly nistLevel: NistSecurityLevel;
  readonly createdAt: string;
  readonly expiresAt?: string;
  readonly status: KeyLifecycleStatus;
}

export interface KeyAuditEvent {
  readonly timestamp: string;
  readonly operation:
    | 'generate'
    | 'import'
    | 'rotate'
    | 'revoke'
    | 'decapsulate'
    | 'sign'
    | 'verify_lookup';
  readonly kid: string;
  readonly suite: string;
  readonly status: KeyLifecycleStatus;
}

/**
 * Pluggable Zero-Bloat Async Key Management Interface (`KeyProvider`).
 *
 * Compatible across Browser/Edge (`InMemoryKeyRingProvider`), Node filesystem (`FileKeyRingProvider`),
 * and enterprise Cloud KMS / Vault / PKCS#11 HSM adapters (`references/kms-and-hsm-adapters.md`).
 */
export interface KeyProvider {
  getActiveEncryptionPublicKey(
    suite?: KemSuiteId
  ): Promise<{ kid: string; publicKey: Uint8Array; metadata: KeyMetadata }>;
  decapsulateWithKid(kid: string, kemCipherText: Uint8Array): Promise<Uint8Array>;
  signWithActiveKey(
    transcript: Uint8Array,
    context: Uint8Array
  ): Promise<{ kid: string; signature: Uint8Array }>;
  getVerificationPublicKey(
    kid: string
  ): Promise<{ publicKey: Uint8Array; metadata: KeyMetadata } | null>;
  listKeys(): Promise<readonly KeyMetadata[]>;
}

export function isKeyProvider(candidate: unknown): candidate is KeyProvider {
  if (!candidate || typeof candidate !== 'object') {
    return false;
  }
  const obj = candidate as Record<string, unknown>;
  return (
    typeof obj.getActiveEncryptionPublicKey === 'function' &&
    typeof obj.decapsulateWithKid === 'function' &&
    typeof obj.signWithActiveKey === 'function' &&
    typeof obj.getVerificationPublicKey === 'function' &&
    typeof obj.listKeys === 'function'
  );
}

interface StoredEncryptionKeyEntry {
  kind: 'kem';
  suite: KemSuiteId;
  publicKey: Uint8Array;
  secretHandle: SecretKeyHandle;
  metadata: KeyMetadata;
}

interface StoredSigningKeyEntry {
  kind: 'signature';
  suite: SignatureSuiteId;
  publicKey: Uint8Array;
  secretHandle?: SecretKeyHandle;
  metadata: KeyMetadata;
}

type StoredKeyEntry = StoredEncryptionKeyEntry | StoredSigningKeyEntry;

export interface InMemoryKeyRingOptions {
  onKeyOperation?: (event: KeyAuditEvent) => void;
}

/**
 * Portable Browser / Edge / Node `InMemoryKeyRingProvider`.
 *
 * Wraps all secret key material inside auto-redacted `SecretKeyHandle` instances and supports
 * seamless zero-downtime key rotation (`active` -> `decrypt_only` / `verify_only`) and
 * instant compromise revocation (`revoked`).
 */
export class InMemoryKeyRingProvider implements KeyProvider {
  readonly #entries = new Map<string, StoredKeyEntry>();
  readonly #onKeyOperation?: (event: KeyAuditEvent) => void;

  constructor(options: InMemoryKeyRingOptions = {}) {
    this.#onKeyOperation = options.onKeyOperation;
  }

  #emit(operation: KeyAuditEvent['operation'], metadata: KeyMetadata): void {
    this.#onKeyOperation?.({
      timestamp: new Date().toISOString(),
      operation,
      kid: metadata.kid,
      suite: metadata.suite,
      status: metadata.status,
    });
  }

  /**
   * Generates a new Hybrid KEM keypair and registers it in the keyring.
   * When `makeActive` is true (default), demotes existing `active` KEM keys of the same suite to `decrypt_only`.
   */
  public generateEncryptionKey(
    suite: KemSuiteId = 'x-wing',
    options: { makeActive?: boolean; expiresAt?: string } = {}
  ): KeyMetadata {
    const spec = getHybridKemSuite(suite);
    const { publicKey, secretKey } = spec.impl.keygen();
    try {
      return this.importEncryptionKey({
        suite,
        publicKey,
        secretKey,
        status: options.makeActive === false ? 'decrypt_only' : 'active',
        expiresAt: options.expiresAt,
        operationLabel: 'generate',
      });
    } finally {
      zeroize(secretKey);
    }
  }

  public importEncryptionKey(params: {
    suite?: KemSuiteId;
    publicKey?: Uint8Array;
    secretKey: Uint8Array;
    status?: 'active' | 'decrypt_only' | 'revoked';
    createdAt?: string;
    expiresAt?: string;
    operationLabel?: 'generate' | 'import';
  }): KeyMetadata {
    const suite = params.suite ?? 'x-wing';
    const spec = getHybridKemSuite(suite);
    const publicKey = params.publicKey
      ? new Uint8Array(params.publicKey)
      : spec.impl.getPublicKey(params.secretKey);

    if (
      params.publicKey &&
      params.status !== 'revoked' &&
      !constantTimeEqual(publicKey, spec.impl.getPublicKey(params.secretKey))
    ) {
      throw new PqcInvalidArgumentError('Encryption key pair mismatch');
    }
    if (publicKey.length !== spec.publicKeyBytes) {
      throw new PqcInvalidArgumentError(
        `Invalid ${suite} publicKey length: expected ${spec.publicKeyBytes}, got ${publicKey.length}`
      );
    }

    const kid = formatKeyId(computeKeyId(publicKey));
    if (this.#entries.get(kid)?.metadata.status === 'revoked') {
      throw new PqcPolicyViolationError('Cannot re-import a revoked key');
    }
    const status = params.status ?? 'active';

    if (status === 'active') {
      for (const [existingKid, existing] of this.#entries.entries()) {
        if (
          existing.kind === 'kem' &&
          existing.suite === suite &&
          existing.metadata.status === 'active'
        ) {
          this.#entries.set(existingKid, {
            ...existing,
            metadata: Object.freeze({ ...existing.metadata, status: 'decrypt_only' }),
          });
        }
      }
    }

    const createdAt = params.createdAt ?? new Date().toISOString();
    const metadata: KeyMetadata = Object.freeze({
      kid,
      suite,
      nistLevel: spec.nistLevel,
      createdAt,
      ...(params.expiresAt !== undefined ? { expiresAt: params.expiresAt } : {}),
      status,
    });

    const secretHandle = new SecretKeyHandle(params.secretKey, {
      kid,
      suite,
      nistLevel: spec.nistLevel,
      purpose: 'kem',
      createdAt,
    });

    this.#entries.get(kid)?.secretHandle?.zeroize();
    this.#entries.set(kid, {
      kind: 'kem',
      suite,
      publicKey,
      secretHandle,
      metadata,
    });

    this.#emit(params.operationLabel ?? 'import', metadata);
    return metadata;
  }

  /**
   * Generates a new active Hybrid KEM keypair, automatically demoting previous active keys to `decrypt_only`.
   */
  public rotateEncryptionKey(suite: KemSuiteId = 'x-wing'): KeyMetadata {
    const meta = this.generateEncryptionKey(suite, { makeActive: true });
    this.#emit('rotate', meta);
    return meta;
  }

  /**
   * Generates a new Hybrid Signing keypair and registers it in the keyring.
   * When `makeActive` is true (default), demotes existing `active` signing keys to `verify_only`.
   */
  public generateSigningKey(
    suite: SignatureSuiteId = 'ed25519-ml-dsa-65',
    options: { makeActive?: boolean; expiresAt?: string } = {}
  ): KeyMetadata {
    const kp = generateSigningKeyPair({ suite });
    try {
      return this.importSigningKey({
        suite,
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
        status: options.makeActive === false ? 'verify_only' : 'active',
        expiresAt: options.expiresAt,
        operationLabel: 'generate',
      });
    } finally {
      zeroize(kp.secretKey, kp.seed);
      kp.secretKeyHandle.zeroize();
    }
  }

  public importSigningKey(params: {
    suite?: SignatureSuiteId;
    publicKey: Uint8Array;
    secretKey?: SigningSecretKeyInput;
    status?: 'active' | 'verify_only' | 'revoked';
    createdAt?: string;
    expiresAt?: string;
    operationLabel?: 'generate' | 'import';
  }): KeyMetadata {
    const { pkBytes, suiteSpec } = resolveSigningPublicKeyAndSuite(params.publicKey, params.suite);
    const kid = formatKeyId(computeKeyId(pkBytes));
    if (this.#entries.get(kid)?.metadata.status === 'revoked') {
      throw new PqcPolicyViolationError('Cannot re-import a revoked key');
    }
    const status = params.status ?? 'active';
    let secretHandle: SecretKeyHandle | undefined;
    if (status === 'active') {
      if (
        !params.secretKey ||
        !constantTimeEqual(pkBytes, deriveSigningPublicKey(params.secretKey, suiteSpec.id))
      ) {
        throw new PqcInvalidArgumentError('Missing or mismatched signing key');
      }
      const parts = normalizeSigningSecretKeyForSuite(params.secretKey, suiteSpec.id);
      const owned = concatBytes(parts.classicalSecretKey, parts.mlDsaSecretKey);
      try {
        secretHandle = new SecretKeyHandle(owned, {
          kid,
          suite: suiteSpec.id,
          nistLevel: suiteSpec.nistLevel,
          purpose: 'signature',
          createdAt: params.createdAt,
        });
      } finally {
        zeroize(owned);
        if (parts.ephemeralClassical) zeroize(parts.classicalSecretKey);
        if (parts.ephemeralMlDsa) zeroize(parts.mlDsaSecretKey);
      }
      for (const [existingKid, existing] of this.#entries.entries()) {
        if (existing.kind === 'signature' && existing.metadata.status === 'active') {
          existing.secretHandle?.zeroize();
          this.#entries.set(existingKid, {
            ...existing,
            secretHandle: undefined,
            metadata: Object.freeze({ ...existing.metadata, status: 'verify_only' }),
          });
        }
      }
    }

    const createdAt = params.createdAt ?? new Date().toISOString();
    const metadata: KeyMetadata = Object.freeze({
      kid,
      suite: suiteSpec.id,
      nistLevel: suiteSpec.nistLevel,
      createdAt,
      ...(params.expiresAt !== undefined ? { expiresAt: params.expiresAt } : {}),
      status,
    });

    this.#entries.get(kid)?.secretHandle?.zeroize();
    this.#entries.set(kid, {
      kind: 'signature',
      suite: suiteSpec.id,
      publicKey: new Uint8Array(pkBytes),
      secretHandle,
      metadata,
    });

    this.#emit(params.operationLabel ?? 'import', metadata);
    return metadata;
  }

  public rotateSigningKey(suite: SignatureSuiteId = 'ed25519-ml-dsa-65'): KeyMetadata {
    const meta = this.generateSigningKey(suite, { makeActive: true });
    this.#emit('rotate', meta);
    return meta;
  }

  /**
   * Immediately marks a key `revoked` and zeroizes its in-memory `SecretKeyHandle`.
   */
  public revokeKey(kid: string): KeyMetadata {
    const normalized = kid.trim().toLowerCase();
    const entry = this.#entries.get(normalized);
    if (!entry) {
      throw new PqcKeyIdMismatchError(normalized);
    }
    entry.secretHandle?.zeroize();
    const updatedMeta: KeyMetadata = Object.freeze({
      ...entry.metadata,
      status: 'revoked',
    });
    this.#entries.set(normalized, {
      ...entry,
      metadata: updatedMeta,
    });
    this.#emit('revoke', updatedMeta);
    return updatedMeta;
  }

  public async getActiveEncryptionPublicKey(
    suite?: KemSuiteId
  ): Promise<{ kid: string; publicKey: Uint8Array; metadata: KeyMetadata }> {
    for (const entry of this.#entries.values()) {
      if (
        entry.kind === 'kem' &&
        entry.metadata.status === 'active' &&
        (suite === undefined || entry.suite === suite)
      ) {
        return {
          kid: entry.metadata.kid,
          publicKey: entry.publicKey.slice(),
          metadata: entry.metadata,
        };
      }
    }
    throw new PqcInvalidArgumentError(
      `No active encryption key registered in KeyProvider${suite ? ` for suite "${suite}"` : ''}`
    );
  }

  public async decapsulateWithKid(kid: string, kemCipherText: Uint8Array): Promise<Uint8Array> {
    const normalized = kid.trim().toLowerCase();
    const entry = this.#entries.get(normalized);
    if (!entry || entry.kind !== 'kem') {
      throw new PqcAuthenticationError();
    }
    if (entry.metadata.status === 'revoked') {
      throw new PqcPolicyViolationError(`Key ID "${normalized}" is revoked`);
    }
    const spec = HYBRID_KEM_SUITES[entry.suite];
    if (kemCipherText.length !== spec.cipherTextBytes) {
      throw new PqcAuthenticationError();
    }
    this.#emit('decapsulate', entry.metadata);
    return entry.secretHandle.useSecretBytes((sk) => spec.impl.decapsulate(kemCipherText, sk));
  }

  public async signWithActiveKey(
    transcript: Uint8Array,
    context: Uint8Array
  ): Promise<{ kid: string; signature: Uint8Array }> {
    for (const entry of this.#entries.values()) {
      if (entry.kind === 'signature' && entry.metadata.status === 'active') {
        if (!entry.secretHandle) throw new PqcInvalidArgumentError('Missing signing key');
        const signature = signWithContextBytes(
          transcript,
          entry.secretHandle,
          context,
          entry.suite
        );
        this.#emit('sign', entry.metadata);
        return { kid: entry.metadata.kid, signature };
      }
    }
    throw new PqcInvalidArgumentError('No active signing key registered in KeyProvider');
  }

  public async getVerificationPublicKey(
    kid: string
  ): Promise<{ publicKey: Uint8Array; metadata: KeyMetadata } | null> {
    const normalized = kid.trim().toLowerCase();
    const entry = this.#entries.get(normalized);
    if (!entry || entry.kind !== 'signature') {
      return null;
    }
    if (entry.metadata.status === 'revoked') {
      throw new PqcPolicyViolationError(`Signing Key ID "${normalized}" is revoked`);
    }
    this.#emit('verify_lookup', entry.metadata);
    return {
      publicKey: entry.publicKey.slice(),
      metadata: entry.metadata,
    };
  }

  public async listKeys(): Promise<readonly KeyMetadata[]> {
    return Array.from(this.#entries.values(), (e) => e.metadata);
  }

  /**
   * Zeroizes all secret key handles stored in this keyring.
   */
  public disposeAll(): void {
    for (const entry of this.#entries.values()) {
      entry.secretHandle?.zeroize();
    }
  }
}
