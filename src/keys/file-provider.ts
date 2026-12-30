import { existsSync, lstatSync } from 'node:fs';
import { appendFile, mkdir, open, readFile, rename, unlink } from 'node:fs/promises';
import path from 'node:path';
import type {
  ArchivalSuiteId,
  KemSuiteId,
  NistSecurityLevel,
  SignatureSuiteId,
} from '../constants.js';
import { PqcInvalidArgumentError, PqcPolicyViolationError } from '../errors.js';
import { generateArchivalKeyPair } from '../sign/archival.js';
import { generateSigningKeyPair, resolveSigningPublicKeyAndSuite } from '../sign/hybrid-sign.js';
import { fromBase64Url, randomBytes, toBase64Url, toHex } from '../utils/encoding.js';
import { getHybridKemSuite, inferHybridKemSuiteFromPublicKey } from '../vault/kem-suites.js';
import { computeKeyId, formatKeyId } from '../utils/header.js';
import { generateEncryptionKeyPair } from '../vault/hybrid-vault.js';
import {
  sealWithPassphrase,
  unsealWithPassphraseToString,
  type Argon2KdfParams,
} from '../vault/passphrase-vault.js';
import {
  InMemoryKeyRingProvider,
  type InMemoryKeyRingOptions,
  type KeyLifecycleStatus,
  type KeyMetadata,
} from './provider.js';

const FILE_KEYRING_AAD = 'pqc-vibe:file-keyring:v1';

export interface ZeroLeakKeyWriteResult {
  readonly kid: string;
  readonly suite: string;
  readonly nistLevel: NistSecurityLevel;
  readonly publicKey: string;
  readonly secretKeySavedTo: string;
  readonly secretEnvVarName: string;
  readonly publicEnvVarName: string;
  /** Requested mode for new files. Windows access is governed by the parent ACL. */
  readonly filePermissions: '0600';
  readonly gitignoreUpdated: boolean;
}

/**
 * Resolves `relativeOrChildPath` strictly inside `workspaceRoot`, rejecting any `..` traversal
 * or symlink/drive escape outside the workspace boundary.
 */
export function resolveSafeWorkspacePath(
  workspaceRoot: string,
  relativeOrChildPath: string
): { resolvedRoot: string; resolvedTarget: string; relativeDisplay: string } {
  const resolvedRoot = path.resolve(workspaceRoot);
  const resolvedTarget = path.resolve(resolvedRoot, relativeOrChildPath);
  const rel = path.relative(resolvedRoot, resolvedTarget);

  if (!rel || rel.startsWith('..') || path.isAbsolute(rel) || rel.includes(':')) {
    throw new PqcPolicyViolationError(
      `Refusing to write or read key file outside workspace root: "${relativeOrChildPath}"`
    );
  }

  let current = resolvedRoot;
  for (const segment of rel.split(path.sep)) {
    current = path.join(current, segment);
    if (lstatSync(current, { throwIfNoEntry: false })?.isSymbolicLink()) {
      throw new PqcPolicyViolationError('Symlinks are not allowed in output paths');
    }
  }
  return {
    resolvedRoot,
    resolvedTarget,
    relativeDisplay: (rel || path.basename(resolvedTarget)).replace(/\\/g, '/'),
  };
}

/**
 * Ensures `.env.pqc` and `.pqc/` are present inside `<workspaceRoot>/.gitignore` so generated
 * local secret keys are never accidentally committed to Git.
 */
export async function ensureWorkspaceGitignoreSafety(
  workspaceRoot: string,
  relativePath = '.env.pqc'
): Promise<boolean> {
  const gitignorePath = resolveSafeWorkspacePath(workspaceRoot, '.gitignore').resolvedTarget;
  if (
    !/^[a-zA-Z0-9_./ -]+$/.test(relativePath) ||
    relativePath.trim() !== relativePath ||
    relativePath.split('/').some((part) => ['.git', '.gitignore'].includes(part.toLowerCase()))
  ) {
    throw new PqcPolicyViolationError('Invalid key file path');
  }
  const requiredEntries = ['.env.pqc', '.pqc/', '.env.pqc.tmp.*'];
  if (relativePath !== '.env.pqc')
    requiredEntries.push('/' + relativePath, '/' + relativePath + '.tmp.*');

  let existing = '';
  if (existsSync(gitignorePath)) {
    existing = await readFile(gitignorePath, 'utf8');
  }

  const lines = new Set(
    existing
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0)
  );

  const missing = requiredEntries.filter((entry) => !lines.has(entry));
  if (missing.length === 0) {
    return false;
  }

  const prefix = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
  const addition = `${prefix}\n# PQC-for-Vibe Local Secret Keys\n${missing.join('\n')}\n`;
  await appendFile(gitignorePath, addition, 'utf8');
  return true;
}

/**
 * Atomically writes file content with strict POSIX `0o600` (owner read/write only) permissions.
 */
export async function writeAtomic0600File(filePath: string, content: string): Promise<void> {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tempPath = `${filePath}.tmp.${toHex(randomBytes(6))}`;
  const file = await open(tempPath, 'wx', 0o600);
  try {
    try {
      await file.writeFile(content, 'utf8');
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(tempPath, filePath);
  } catch (err) {
    await unlink(tempPath).catch(() => {});
    throw err;
  }
}

function parseEnv(text: string): Map<string, string> {
  const vars = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (!/^(?:export\s+)?PQC_/i.test(line.trim())) continue;
    const match = /^(PQC_[A-Z0-9_]+)=(?:"([^"]+)"|'([^']+)'|([\w$-]+))$/.exec(line.trim());
    if (!match || vars.has(match[1]!)) {
      throw new PqcInvalidArgumentError(
        'Malformed or duplicate PQC variable. Check your key file.'
      );
    }
    vars.set(match[1]!, (match[2] ?? match[3] ?? match[4])!);
  }
  return vars;
}

function publicBytes(value: string): Uint8Array {
  return fromBase64Url(value.replace(/^pqpk1\$/, ''));
}

function checkKid(vars: Map<string, string>, prefix: string, bytes: Uint8Array): string {
  const kid = formatKeyId(computeKeyId(bytes));
  const stored = vars.get(prefix + 'KID');
  if (stored && stored !== kid) throw new PqcInvalidArgumentError('Stored key ID mismatch');
  return kid;
}

function upsertEnvVariables(
  existingEnvText: string,
  updates: ReadonlyArray<{ key: string; value: string; comment?: string }>
): string {
  const lines = existingEnvText.length > 0 ? existingEnvText.split(/\r?\n/) : [];
  if (lines.length === 0) {
    lines.push(
      '# Generated by PQC-for-Vibe (plaintext private key material)',
      '# NEVER commit this file or expose *_SECRET_KEY variables via NEXT_PUBLIC_ or VITE_!',
      ''
    );
  }

  for (const item of updates) {
    const keyPrefix = `${item.key}=`;
    const existingIdx = lines.findIndex((l) => l.trim().startsWith(keyPrefix));
    const formattedLine = `${item.key}="${item.value}"`;
    if (existingIdx >= 0) {
      lines[existingIdx] = formattedLine;
    } else {
      if (item.comment) {
        lines.push(`# ${item.comment}`);
      }
      lines.push(formattedLine);
    }
  }

  return lines.join('\n').trimEnd() + '\n';
}

export interface ProvisionZeroLeakKeysOptions {
  workspaceRoot?: string;
  outRelativePath?: string;
  keyType: 'vault' | 'sign' | 'archival';
  kemSuite?: KemSuiteId;
  signatureSuite?: SignatureSuiteId;
  archivalSuite?: ArchivalSuiteId;
  rotate?: boolean;
}

/**
 * Generates or rotates a post-quantum hybrid keypair, writes the secret key directly to disk
 * inside `workspaceRoot` with `0o600` permissions, updates `.gitignore`, and returns ONLY
 * public metadata (zero secret key material ever returned to callers or MCP LLM prompts!).
 */
export async function provisionZeroLeakKeyFile(
  options: ProvisionZeroLeakKeysOptions
): Promise<ZeroLeakKeyWriteResult> {
  return (await provisionKeySet(options))[0]!;
}

type BatchOptions = Omit<ProvisionZeroLeakKeysOptions, 'keyType'> & {
  keyType: ProvisionZeroLeakKeysOptions['keyType'] | 'all';
};

/** Validate and commit all requested families in a single file replacement. */
export async function provisionKeySet(options: BatchOptions): Promise<ZeroLeakKeyWriteResult[]> {
  if (options.rotate && options.keyType === 'all') {
    throw new PqcPolicyViolationError('Rotate one key family at a time');
  }
  const workspaceRoot = options.workspaceRoot ?? process.cwd();
  const targetRel = options.outRelativePath ?? '.env.pqc';
  const { resolvedRoot, resolvedTarget, relativeDisplay } = resolveSafeWorkspacePath(
    workspaceRoot,
    targetRel
  );

  await mkdir(path.dirname(resolvedTarget), { recursive: true, mode: 0o700 });
  // Serialize the entire read / validate / replace sequence, including CLI and MCP callers.
  const lock = resolvedTarget + '.lock';
  const guard = await open(lock, 'wx', 0o600);
  try {
    const gitignoreUpdated = await ensureWorkspaceGitignoreSafety(resolvedRoot, relativeDisplay);
    const existing = existsSync(resolvedTarget) ? await readFile(resolvedTarget, 'utf8') : '';
    const vars = parseEnv(existing);
    if (existing.trim() && !vars.size && !path.basename(resolvedTarget).startsWith('.env')) {
      throw new PqcPolicyViolationError('Refusing to edit an unrelated file');
    }
    const updates: Array<{ key: string; value: string }> = [];
    const results: ZeroLeakKeyWriteResult[] = [];
    const families: ProvisionZeroLeakKeysOptions['keyType'][] =
      options.keyType === 'all' ? ['vault', 'sign', 'archival'] : [options.keyType];
    for (const keyType of families) {
      const prefix = { vault: 'PQC_VAULT_', sign: 'PQC_SIGNING_', archival: 'PQC_ARCHIVAL_' }[
        keyType
      ];
      const publicEnvVarName = prefix + 'PUBLIC_KEY';
      const secretEnvVarName = prefix + 'SECRET_KEY';
      const pub = vars.get(publicEnvVarName);
      const sk = vars.get(secretEnvVarName);
      let oldSuite: string | undefined;
      if (
        !options.rotate &&
        (pub || sk || vars.has(prefix + 'KID') || vars.has(prefix + 'SUITE'))
      ) {
        throw new PqcPolicyViolationError(
          'Key already exists. Use explicit rotation to retain earlier keys.'
        );
      }
      if (options.rotate) {
        if (keyType === 'archival' || !pub || !sk) {
          throw new PqcPolicyViolationError('Rotation requires an existing vault or signing pair');
        }
        const ring = await FileKeyRingProvider.fromEnvFile(resolvedTarget);
        const oldKid = checkKid(vars, prefix, publicBytes(pub));
        const old = (await ring.listKeys()).find((k) => k.kid === oldKid && k.status === 'active');
        ring.disposeAll();
        if (!old) throw new PqcInvalidArgumentError('Missing active key');
        oldSuite = old.suite;
        // Retain every historical vault seed, but only public verification keys for signing.
        let history = prefix + 'PREVIOUS_';
        if ([...vars.keys()].some((name) => name.startsWith(history)))
          history += oldKid.toUpperCase() + '_';
        if ([...vars.keys()].some((name) => name.startsWith(history))) {
          throw new PqcPolicyViolationError('Duplicate key history');
        }
        updates.push(
          { key: history + 'SUITE', value: old.suite },
          { key: history + 'KID', value: oldKid },
          { key: history + 'PUBLIC_KEY', value: pub }
        );
        if (keyType === 'vault') updates.push({ key: history + 'SECRET_KEY', value: sk });
      }
      const kp =
        keyType === 'vault'
          ? generateEncryptionKeyPair({
              suite: options.kemSuite ?? (oldSuite as KemSuiteId | undefined),
            })
          : keyType === 'sign'
            ? generateSigningKeyPair({
                suite: options.signatureSuite ?? (oldSuite as SignatureSuiteId | undefined),
              })
            : generateArchivalKeyPair({ suite: options.archivalSuite });
      try {
        updates.push(
          { key: prefix + 'SUITE', value: kp.suite },
          { key: prefix + 'KID', value: kp.kidHex },
          { key: publicEnvVarName, value: kp.prefixedPublicKey },
          {
            key: secretEnvVarName,
            value:
              'seedBase64Url' in kp && keyType === 'sign'
                ? kp.seedBase64Url
                : kp.secretKeyBase64Url,
          }
        );
        results.push({
          kid: kp.kidHex,
          suite: kp.suite,
          nistLevel: kp.nistLevel,
          publicKey: kp.prefixedPublicKey,
          secretKeySavedTo: relativeDisplay,
          secretEnvVarName,
          publicEnvVarName,
          filePermissions: '0600',
          gitignoreUpdated,
        });
      } finally {
        kp.secretKey.fill(0);
        if ('seed' in kp) kp.seed.fill(0);
        kp.secretKeyHandle.zeroize();
      }
    }
    await writeAtomic0600File(resolvedTarget, upsertEnvVariables(existing, updates));
    return results;
  } finally {
    await guard.close();
    await unlink(lock);
  }
}

interface SerializedKeyRingRecord {
  kind: 'kem' | 'signature';
  suite: string;
  status: KeyLifecycleStatus;
  createdAt: string;
  expiresAt?: string;
  publicKeyB64: string;
  secretKeyB64: string;
}

interface SerializedKeyRingDocument {
  version: 'pqc-keyring-v1';
  records: SerializedKeyRingRecord[];
}

/**
 * Node.js Encrypted-at-Rest & `.env.pqc` File KeyRing Provider (`pqc-for-vibe/node`).
 *
 * Supports:
 * 1. Saving & loading multi-key rotation keyrings encrypted at rest under Argon2id + AES-256-GCM (`0o600`).
 * 2. Loading active + previous rotated keys directly from a `.env.pqc` file.
 * 3. `onKeyOperation` audit hooks with zero secret-key exposure.
 */
export class FileKeyRingProvider extends InMemoryKeyRingProvider {
  readonly #recordsForPersistence = new Map<string, SerializedKeyRingRecord>();

  constructor(options: InMemoryKeyRingOptions = {}) {
    super(options);
  }

  public addManagedEncryptionKey(
    suite: KemSuiteId = 'x-wing',
    status: 'active' | 'decrypt_only' = 'active'
  ): KeyMetadata {
    const kp = generateEncryptionKeyPair({ suite });
    try {
      if (status === 'active') {
        for (const rec of this.#recordsForPersistence.values()) {
          if (rec.kind === 'kem' && rec.suite === suite && rec.status === 'active') {
            rec.status = 'decrypt_only';
          }
        }
      }
      const meta = this.importEncryptionKey({
        suite,
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
        status,
        operationLabel: 'generate',
      });
      this.#recordsForPersistence.set(meta.kid, {
        kind: 'kem',
        suite,
        status: meta.status,
        createdAt: meta.createdAt,
        publicKeyB64: kp.publicKeyBase64Url,
        secretKeyB64: kp.secretKeyBase64Url,
      });
      return meta;
    } finally {
      kp.secretKey.fill(0);
      kp.secretKeyHandle.zeroize();
    }
  }

  public addManagedSigningKey(
    suite: SignatureSuiteId = 'ed25519-ml-dsa-65',
    status: 'active' | 'verify_only' = 'active'
  ): KeyMetadata {
    const kp = generateSigningKeyPair({ suite });
    try {
      if (status === 'active') {
        for (const rec of this.#recordsForPersistence.values()) {
          if (rec.kind === 'signature' && rec.status === 'active') {
            rec.status = 'verify_only';
          }
        }
      }
      const meta = this.importSigningKey({
        suite,
        publicKey: kp.publicKey,
        secretKey: kp.secretKey,
        status,
        operationLabel: 'generate',
      });
      this.#recordsForPersistence.set(meta.kid, {
        kind: 'signature',
        suite,
        status: meta.status,
        createdAt: meta.createdAt,
        publicKeyB64: kp.publicKeyBase64Url,
        secretKeyB64: toBase64Url(kp.secretKey),
      });
      return meta;
    } finally {
      kp.secretKey.fill(0);
      kp.seed.fill(0);
      kp.secretKeyHandle.zeroize();
    }
  }

  /**
   * Saves the entire keyring encrypted at rest with Argon2id + HKDF-SHA512 + AES-256-GCM (`PQP1`)
   * using atomic `0o600` file permissions.
   */
  public async saveEncrypted(
    filePath: string,
    passphrase: string,
    kdfParams: Argon2KdfParams = {}
  ): Promise<void> {
    const liveKeys = await this.listKeys();
    const statusByKid = new Map(liveKeys.map((k) => [k.kid, k.status]));

    if (liveKeys.length !== this.#recordsForPersistence.size) {
      throw new PqcInvalidArgumentError(
        'Cannot persist unmanaged entries. Use addManagedEncryptionKey or addManagedSigningKey.'
      );
    }
    const records: SerializedKeyRingRecord[] = [];
    for (const [kid, rec] of this.#recordsForPersistence.entries()) {
      const currentStatus = statusByKid.get(kid) ?? rec.status;
      records.push({
        ...rec,
        status: currentStatus,
        secretKeyB64:
          currentStatus === 'revoked' || currentStatus === 'verify_only' ? '' : rec.secretKeyB64,
      });
    }

    const doc: SerializedKeyRingDocument = {
      version: 'pqc-keyring-v1',
      records,
    };

    const sealed = await sealWithPassphrase(JSON.stringify(doc), passphrase, {
      ...kdfParams,
      aadContext: FILE_KEYRING_AAD,
    });
    await writeAtomic0600File(path.resolve(filePath), sealed.serialized + '\n');
  }

  /**
   * Loads an Argon2id-encrypted keyring file created by `saveEncrypted`.
   */
  public static async loadEncrypted(
    filePath: string,
    passphrase: string,
    options: InMemoryKeyRingOptions = {}
  ): Promise<FileKeyRingProvider> {
    const raw = (await readFile(path.resolve(filePath), 'utf8')).trim();
    const json = await unsealWithPassphraseToString(raw, passphrase, {
      aadContext: FILE_KEYRING_AAD,
    });
    const doc = JSON.parse(json) as SerializedKeyRingDocument;
    if (doc.version !== 'pqc-keyring-v1' || !Array.isArray(doc.records)) {
      throw new PqcInvalidArgumentError('Malformed encrypted PQC keyring document');
    }

    const provider = new FileKeyRingProvider(options);
    for (const rec of doc.records) {
      const pubBytes = fromBase64Url(rec.publicKeyB64);
      if (rec.kind === 'kem') {
        const skBytes =
          rec.status === 'revoked' ? randomBytes(32) : fromBase64Url(rec.secretKeyB64);
        const meta = provider.importEncryptionKey({
          suite: rec.suite as KemSuiteId,
          publicKey: pubBytes,
          secretKey: skBytes,
          status: rec.status as 'active' | 'decrypt_only' | 'revoked',
          createdAt: rec.createdAt,
          expiresAt: rec.expiresAt,
        });
        skBytes?.fill(0);
        provider.#recordsForPersistence.set(meta.kid, { ...rec });
        if (rec.status === 'revoked') {
          provider.revokeKey(meta.kid);
        }
      } else {
        const skBytes = rec.status !== 'active' ? undefined : fromBase64Url(rec.secretKeyB64);
        const meta = provider.importSigningKey({
          suite: rec.suite as SignatureSuiteId,
          publicKey: pubBytes,
          secretKey: skBytes,
          status: rec.status as 'active' | 'verify_only' | 'revoked',
          createdAt: rec.createdAt,
          expiresAt: rec.expiresAt,
        });
        skBytes?.fill(0);
        provider.#recordsForPersistence.set(meta.kid, { ...rec });
        if (rec.status === 'revoked') {
          provider.revokeKey(meta.kid);
        }
      }
    }
    return provider;
  }

  /**
   * Loads active and previous rotated keys directly from a `.env.pqc` file on disk.
   */
  public static async fromEnvFile(
    envFilePath: string,
    options: InMemoryKeyRingOptions = {}
  ): Promise<FileKeyRingProvider> {
    const vars = parseEnv(await readFile(path.resolve(envFilePath), 'utf8'));
    const provider = new FileKeyRingProvider(options);
    const prefixes = new Set<string>();
    for (const name of vars.keys()) {
      const match =
        /^(PQC_(?:VAULT|SIGNING)_(?:PREVIOUS_(?:[0-9A-F]{16}_)?)?)(?:SUITE|KID|PUBLIC_KEY|SECRET_KEY)$/.exec(
          name
        );
      if (match) prefixes.add(match[1]!);
    }
    try {
      for (const prefix of prefixes) {
        const previous = prefix.includes('PREVIOUS_');
        const pub = vars.get(prefix + 'PUBLIC_KEY');
        const stored = vars.get(prefix + 'SECRET_KEY');
        const suite = vars.get(prefix + 'SUITE');
        const bytes = pub ? publicBytes(pub) : undefined;
        const secret = stored ? fromBase64Url(stored) : undefined;
        try {
          let meta: KeyMetadata;
          let kind: SerializedKeyRingRecord['kind'];
          let pk: Uint8Array;
          if (prefix.startsWith('PQC_VAULT_')) {
            if (!secret) throw new PqcInvalidArgumentError('Missing vault secret');
            // Legacy files contained just the previous X-Wing seed.
            const spec = bytes
              ? inferHybridKemSuiteFromPublicKey(bytes, suite as KemSuiteId | undefined)
              : getHybridKemSuite((suite ?? 'x-wing') as KemSuiteId);
            pk = bytes ?? spec.impl.getPublicKey(secret);
            checkKid(vars, prefix, pk);
            kind = 'kem';
            meta = provider.importEncryptionKey({
              suite: spec.id,
              publicKey: pk,
              secretKey: secret,
              status: previous ? 'decrypt_only' : 'active',
            });
          } else {
            if (!bytes) throw new PqcInvalidArgumentError('Missing signing public key');
            pk = bytes;
            checkKid(vars, prefix, pk);
            const { suiteSpec } = resolveSigningPublicKeyAndSuite(
              pk,
              suite as SignatureSuiteId | undefined
            );
            kind = 'signature';
            meta = provider.importSigningKey({
              suite: suiteSpec.id,
              publicKey: pk,
              secretKey: secret,
              status: previous ? 'verify_only' : 'active',
            });
          }
          if (provider.#recordsForPersistence.has(meta.kid)) {
            throw new PqcInvalidArgumentError('Duplicate key ID in key file');
          }
          provider.#recordsForPersistence.set(meta.kid, {
            kind,
            suite: meta.suite,
            createdAt: meta.createdAt,
            status: meta.status,
            publicKeyB64: toBase64Url(pk),
            secretKeyB64: meta.status === 'verify_only' ? '' : stored!,
          });
        } finally {
          secret?.fill(0);
        }
      }
      return provider;
    } catch (err) {
      provider.disposeAll();
      throw err;
    }
  }
}
