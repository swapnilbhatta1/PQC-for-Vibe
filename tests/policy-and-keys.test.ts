import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import util from 'node:util';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CNSA_2_0_CRYPTO_POLICY,
  InMemoryKeyRingProvider,
  PqcKeyDisposedError,
  PqcPolicyViolationError,
  SecretKeyHandle,
  pqcLicense,
  pqcSign,
  pqcStandards,
  pqcToken,
  pqcVault,
  pqcWebhook,
  setGlobalCryptoPolicy,
} from '../src/index.js';
import { createPqcMcpServer } from '../src/mcp/server.js';
import {
  FileKeyRingProvider,
  provisionZeroLeakKeyFile,
} from '../src/node.js';

describe('Phase 1: Downgrade-Resistant CryptoPolicy, SecretKeyHandle, KeyProvider & Zero-Leak MCP', () => {
  afterEach(() => {
    setGlobalCryptoPolicy(null);
  });

  it('blocks suite downgrade attacks and revoked Key IDs (kid) across pqcVault, pqcToken, pqcWebhook, and pqcLicense', async () => {
    // 1. KEM downgrade rejection: Level 1 ml-kem-512-x25519 rejected under minSecurityLevel: 3
    const level1Keys = pqcVault.generateKeyPair({ suite: 'ml-kem-512-x25519' });
    const level1Env = await pqcVault.encrypt('iot-sensor-reading', level1Keys.publicKey);
    expect(level1Env.algId).toBe(0x02);

    await expect(
      pqcVault.decrypt(level1Env.bytes, level1Keys.secretKeyHandle, {
        policy: { minSecurityLevel: 3 },
      })
    ).rejects.toThrow(PqcPolicyViolationError);

    // Level 3 X-Wing rejected under CNSA 2.0 (minSecurityLevel: 5)
    const level3Keys = pqcVault.generateKeyPair({ suite: 'x-wing' });
    const level3Env = await pqcVault.encrypt('corp-data', level3Keys.publicKey);
    await expect(
      pqcVault.decrypt(level3Env.bytes, level3Keys.secretKeyHandle, {
        policy: CNSA_2_0_CRYPTO_POLICY,
      })
    ).rejects.toThrow(PqcPolicyViolationError);

    // Level 5 ml-kem-1024-p384 succeeds under CNSA 2.0 policy
    const level5Keys = pqcVault.generateKeyPair({ suite: 'ml-kem-1024-p384' });
    const level5Env = await pqcVault.encrypt('sovereign-secret', level5Keys.publicKey, {
      policy: CNSA_2_0_CRYPTO_POLICY,
    });
    expect(
      await pqcVault.decryptString(level5Env.serialized, level5Keys.secretKeyHandle, {
        policy: CNSA_2_0_CRYPTO_POLICY,
      })
    ).toBe('sovereign-secret');

    // 2. Revoked kid rejection BEFORE lattice decapsulation
    await expect(
      pqcVault.decrypt(level5Env.bytes, level5Keys.secretKeyHandle, {
        policy: { minSecurityLevel: 5, revokedKeyIds: [level5Keys.kidHex] },
      })
    ).rejects.toThrow(PqcPolicyViolationError);

    // 3. Signature downgrade rejection: Level 2 ed25519-ml-dsa-44 token rejected under minSecurityLevel: 3
    const level2Sign = pqcSign.generateKeyPair({ suite: 'ed25519-ml-dsa-44' });
    const level2Token = pqcToken.issue({ sub: 'u1' }, level2Sign.secretKeyHandle, {
      suite: 'ed25519-ml-dsa-44',
    });
    expect(() =>
      pqcToken.verify(level2Token, level2Sign.publicKey, {
        policy: { minSecurityLevel: 3 },
      })
    ).toThrow(PqcPolicyViolationError);

    // Allowed when caller explicitly configures minSecurityLevel: 2
    const verifiedL2 = pqcToken.verify(level2Token, level2Sign.publicKey, {
      policy: { minSecurityLevel: 2 },
    });
    expect(verifiedL2).not.toBe(false);

    // 4. Revoked signing kid blocked across webhook & license
    const l3Sign = pqcSign.generateKeyPair();
    const wh = pqcWebhook.signPayload('{"ok":true}', l3Sign.secretKeyHandle);
    const lic = pqcLicense.generate(
      { productId: 'p1', customerId: 'c1', tier: 'pro', expiresAt: null },
      l3Sign.secretKeyHandle
    );

    expect(() =>
      pqcWebhook.verifyPayload('{"ok":true}', wh.headers, l3Sign.publicKey, {
        policy: { revokedKeyIds: [l3Sign.kidHex] },
      })
    ).toThrow(PqcPolicyViolationError);

    expect(() =>
      pqcLicense.verify(lic.licenseKey, l3Sign.publicKey, {
        policy: { revokedKeyIds: [l3Sign.kidHex] },
      })
    ).toThrow(PqcPolicyViolationError);
  });

  it('keeps global revocations and strength requirements across call overrides', () => {
    const keys = pqcSign.generateKeyPair();
    const token = pqcToken.issue({demo:true},keys.secretKeyHandle);
    setGlobalCryptoPolicy({revokedKeyIds:[keys.kidHex]});
    expect(() => pqcToken.verify(token,keys.publicKey,{policy:{revokedKeyIds:[]}})).toThrow(PqcPolicyViolationError);
    setGlobalCryptoPolicy({minSecurityLevel:5});
    expect(() => pqcToken.verify(token,keys.publicKey,{policy:{minSecurityLevel:1}})).toThrow(PqcPolicyViolationError);
  });

  it('redacts SecretKeyHandle across console/util.inspect, JSON.stringify, and String() and enforces zeroize() disposal', async () => {
    const kp = pqcVault.generateKeyPair();
    const handle = kp.secretKeyHandle;
    const secretB64 = kp.secretKeyBase64Url;

    const expectedBanner = `[REDACTED PQC SECRET KEY kid=${kp.kidHex}]`;
    expect(String(handle)).toBe(expectedBanner);
    expect(handle.toString()).toBe(expectedBanner);
    expect(JSON.stringify({ key: handle })).toBe(JSON.stringify({ key: expectedBanner }));
    expect(util.inspect(handle)).toBe(expectedBanner);

    // Secret bytes must not appear in any enumerable or own property
    for (const prop of Object.getOwnPropertyNames(handle)) {
      const val = String((handle as unknown as Record<string, unknown>)[prop]);
      expect(val.includes(secretB64)).toBe(false);
    }

    // Functional while alive, throws PqcKeyDisposedError after zeroize()
    const env = await pqcVault.encrypt('handle-protected', kp.publicKey);
    expect(await pqcVault.decryptString(env.serialized, handle)).toBe('handle-protected');

    handle.zeroize();
    expect(handle.disposed).toBe(true);
    expect(() => handle.byteLength).toThrow(PqcKeyDisposedError);
    await expect(pqcVault.decrypt(env.bytes, handle)).rejects.toThrow(PqcKeyDisposedError);

    // Custom raw handle buffer zeroization check
    const raw = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const h2 = new SecretKeyHandle(raw, {
      kid: '0011223344556677',
      suite: 'x-wing',
      nistLevel: 3,
      purpose: 'kem',
    });
    h2.zeroize();
    expect(h2.disposed).toBe(true);
  });

  it('supports InMemoryKeyRingProvider & FileKeyRingProvider rotation, revocation, and Argon2id encrypted persistence', async () => {
    const auditLog: string[] = [];
    const ring = new InMemoryKeyRingProvider({
      onKeyOperation: (ev) => auditLog.push(`${ev.operation}:${ev.kid}:${ev.status}`),
    });

    const v1Meta = ring.generateEncryptionKey('x-wing');
    const envUnderV1 = await pqcVault.encrypt('secret-v1', ring);

    // Rotate active encryption key -> v1 becomes decrypt_only, v2 becomes active
    const v2Meta = ring.rotateEncryptionKey('x-wing');
    expect(v2Meta.kid).not.toBe(v1Meta.kid);
    const envUnderV2 = await pqcVault.encrypt('secret-v2', ring);
    expect(envUnderV2.kidHex).toBe(v2Meta.kid);

    // Both v1 (decrypt_only) and v2 (active) envelopes decrypt cleanly
    expect(await pqcVault.decryptString(envUnderV1.serialized, ring)).toBe('secret-v1');
    expect(await pqcVault.decryptString(envUnderV2.serialized, ring)).toBe('secret-v2');

    // Token signing & rotation via KeyProvider
    const s1 = ring.generateSigningKey('ed25519-ml-dsa-65');
    const tok1 = await pqcToken.issueWithProvider({ role: 'member' }, ring);
    const s2 = ring.rotateSigningKey('p256-ml-dsa-65');
    expect(s2.kid).not.toBe(s1.kid);
    const tok2 = await pqcToken.issueWithProvider({ role: 'lead' }, ring);

    expect((await pqcToken.verifyWithProvider(tok1, ring)) !== false).toBe(true);
    expect((await pqcToken.verifyWithProvider(tok2, ring)) !== false).toBe(true);

    // Revoking v1 encryption key & s1 signing key immediately blocks decryption/verification
    ring.revokeKey(v1Meta.kid);
    ring.revokeKey(s1.kid);
    await expect(pqcVault.decrypt(envUnderV1.bytes, ring)).rejects.toThrow(
      PqcPolicyViolationError
    );
    await expect(pqcToken.verifyWithProvider(tok1, ring)).rejects.toThrow(
      PqcPolicyViolationError
    );
    expect(auditLog.length).toBeGreaterThanOrEqual(6);

    // Node FileKeyRingProvider encrypted-at-rest persistence
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'pqc-keyring-'));
    try {
      const keyringFile = path.join(tmpDir, 'keyring.pqc.enc');
      const fileProvider = new FileKeyRingProvider();
      const fk1 = fileProvider.addManagedEncryptionKey('x-wing');
      const fk2 = fileProvider.addManagedEncryptionKey('ml-kem-768-p256');
      expect(fk1.kid).not.toBe(fk2.kid);

      const sealedData = await pqcVault.encrypt('persisted-secret', fileProvider, {
        suite: 'ml-kem-768-p256',
      });

      await fileProvider.saveEncrypted(keyringFile, 'master-keyring-pass', {
        memoryKiB: 8192,
        passes: 1,
        parallelism: 1,
      });

      const reloaded = await FileKeyRingProvider.loadEncrypted(
        keyringFile,
        'master-keyring-pass'
      );
      expect(await pqcVault.decryptString(sealedData.serialized, reloaded)).toBe(
        'persisted-secret'
      );
    } finally {
      ring.disposeAll();
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('guarantees Zero-Private-Key-Leak in MCP keygen & rotate_key tools, blocks path traversal, and queries PQC standards', async () => {
    const tmpWorkspace = await mkdtemp(path.join(os.tmpdir(), 'pqc-mcp-zeroleak-'));
    const server = createPqcMcpServer(tmpWorkspace);
    const client = new Client({ name: 'test-mcp-client', version: '1.3.0' });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();

    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    try {
      // 1. Call MCP `keygen` -> response MUST NOT contain any secret key bytes
      const keygenRes = await client.callTool({
        name: 'keygen',
        arguments: {
          keyType: 'vault',
          kemSuite: 'x-wing',
          workspaceRoot: tmpWorkspace,
          outFile: '.env.pqc',
        },
      });

      const responseText = (keygenRes.content as Array<{ type: string; text: string }>)[0]!.text;
      const parsedMeta = JSON.parse(responseText) as Record<string, unknown>;

      expect(parsedMeta.suite).toBe('x-wing');
      expect(parsedMeta.nistLevel).toBe(3);
      expect(String(parsedMeta.publicKey).startsWith('pqpk1$')).toBe(true);
      expect(parsedMeta.secretKeySavedTo).toBe('.env.pqc');
      expect(parsedMeta.filePermissions).toBe('0600');
      expect(parsedMeta.gitignoreUpdated).toBe(true);
      expect('secretKey' in parsedMeta).toBe(false);
      expect('seed' in parsedMeta).toBe(false);

      // Verify actual secret written on disk is ABSENT from the MCP response string!
      const envDiskContent = await readFile(path.join(tmpWorkspace, '.env.pqc'), 'utf8');
      const secretMatch = /PQC_VAULT_SECRET_KEY="([^"]+)"/.exec(envDiskContent);
      expect(secretMatch?.[1]).toBeTruthy();
      expect(responseText.includes(secretMatch![1]!)).toBe(false);

      // Verify .gitignore updated automatically
      const gitignoreText = await readFile(path.join(tmpWorkspace, '.gitignore'), 'utf8');
      expect(gitignoreText).toContain('.env.pqc');
      expect(gitignoreText).toContain('.pqc/');

      // Verify FileKeyRingProvider loads `.env.pqc` and round-trips encryption
      const envProvider = await FileKeyRingProvider.fromEnvFile(
        path.join(tmpWorkspace, '.env.pqc')
      );
      const sealed = await pqcVault.encrypt('zero-leak-roundtrip', String(parsedMeta.publicKey));
      expect(await pqcVault.decryptString(sealed.serialized, envProvider)).toBe(
        'zero-leak-roundtrip'
      );

      // 2. Call MCP `rotate_key` -> rotates active key while preserving previous key in PQC_VAULT_PREVIOUS_SECRET_KEY
      const rotateRes = await client.callTool({
        name: 'rotate_key',
        arguments: {
          keyType: 'vault',
          kemSuite: 'x-wing',
          workspaceRoot: tmpWorkspace,
          outFile: '.env.pqc',
        },
      });
      const rotateJson = JSON.parse(
        (rotateRes.content as Array<{ type: string; text: string }>)[0]!.text
      ) as Record<string, unknown>;
      expect(rotateJson.rotated).toBe(true);
      expect(rotateJson.kid).not.toBe(parsedMeta.kid);

      const rotatedProvider = await FileKeyRingProvider.fromEnvFile(
        path.join(tmpWorkspace, '.env.pqc')
      );
      // Old envelope encrypted before rotation STILL decrypts via PQC_VAULT_PREVIOUS_SECRET_KEY!
      expect(await pqcVault.decryptString(sealed.serialized, rotatedProvider)).toBe(
        'zero-leak-roundtrip'
      );

      // 3. Path traversal outside workspaceRoot MUST be blocked
      await expect(
        provisionZeroLeakKeyFile({
          workspaceRoot: tmpWorkspace,
          outRelativePath: '../escaped-secret.env',
          keyType: 'vault',
        })
      ).rejects.toThrow(PqcPolicyViolationError);

      // 4. Lookup PQC Standards Registry via MCP & SDK
      const fips206 = pqcStandards.get('FIPS-206-DRAFT');
      expect(fips206?.implementationStatusInRepo).toBe('intentionally_excluded');
      expect(fips206?.status).toBe('draft');

      const rsaTimeline = pqcStandards.getDeprecationTimeline('RSA-2048');
      expect(rsaTimeline?.deprecatedYear).toBe(2030);
      expect(rsaTimeline?.disallowedYear).toBe(2035);

      const stdMcpRes = await client.callTool({
        name: 'lookup_pqc_standard',
        arguments: { query: 'FIPS-203' },
      });
      const stdText = (stdMcpRes.content as Array<{ type: string; text: string }>)[0]!.text;
      expect(stdText).toContain('ML-KEM-768');
    } finally {
      await client.close();
      await server.close();
      await rm(tmpWorkspace, { recursive: true, force: true });
    }
  });
});
