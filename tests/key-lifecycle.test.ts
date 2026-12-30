import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { inspect } from 'node:util';
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  pqcSign,
  pqcVault,
  pqcToken,
  pqcWebhook,
  pqcLicense,
  InMemoryKeyRingProvider,
} from '../src/index.js';
import { FileKeyRingProvider, provisionZeroLeakKeyFile } from '../src/node.js';
import { runCli } from '../src/cli/index.js';

describe('key lifecycle and delivery state', () => {
  let workspaceRoot: string;
  let file: string;
  beforeEach(async () => {
    workspaceRoot = await mkdtemp(path.join(tmpdir(), 'pqc-life-'));
    file = path.join(workspaceRoot, '.env.pqc');
  });
  afterEach(async () => {
    await rm(workspaceRoot, { recursive: true, force: true });
  });

  it('never replaces an existing key on ordinary setup, even with two writers', async () => {
    const create = () => provisionZeroLeakKeyFile({ workspaceRoot, keyType: 'vault' });
    const results = await Promise.allSettled([create(), create()]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    const initial = await readFile(file, 'utf8');
    await expect(create()).rejects.toThrow(/already exists/);
    expect(await readFile(file, 'utf8')).toEqual(initial);
    const out = path.join(workspaceRoot, 'saved.json');
    await writeFile(out, 'existing');
    expect(await runCli(['keygen', '--type', 'sign', '--out', out, '--json'])).toBe(1);
    expect(await readFile(out, 'utf8')).toBe('existing');
  });

  it('does not partially change a key file on a failed multi-family setup', async () => {
    await provisionZeroLeakKeyFile({ workspaceRoot, keyType: 'sign' });
    const before = await readFile(file, 'utf8');
    expect(await runCli(['keygen', '--type', 'all', '--target', workspaceRoot])).toBe(1);
    expect(await readFile(file, 'utf8')).toBe(before);
  });

  it('reloads keys and retains all prior generations across suite changes', async () => {
    const tokens: string[] = [],
      envelopes: string[] = [];
    for (const [i, signatureSuite] of (
      ['p256-ml-dsa-65', 'ed25519-ml-dsa-44', 'ed25519-ml-dsa-87', 'ed25519-ml-dsa-65'] as const
    ).entries()) {
      const kemSuite = (
        ['ml-kem-1024-p384', 'ml-kem-512-x25519', 'ml-kem-768-p256', 'x-wing'] as const
      )[i]!;
      const opts = { workspaceRoot, rotate: i > 0 };
      const vault = await provisionZeroLeakKeyFile({ ...opts, keyType: 'vault', kemSuite });
      const sign = await provisionZeroLeakKeyFile({ ...opts, keyType: 'sign', signatureSuite });
      const ring = await FileKeyRingProvider.fromEnvFile(file);
      expect(
        (await ring.listKeys())
          .filter((k) => k.status === 'active')
          .map((k) => k.kid)
          .sort()
      ).toEqual([vault.kid, sign.kid].sort());
      tokens.push(await pqcToken.issueWithProvider({ i }, ring));
      envelopes.push((await pqcVault.encrypt('demo', ring)).serialized);
      for (const t of tokens) expect(await pqcToken.verifyWithProvider(t, ring)).toBeTruthy();
      for (const e of envelopes) expect(await pqcVault.decryptString(e, ring)).toBe('demo');
      ring.disposeAll();
    }
    const text = await readFile(file, 'utf8');
    expect(text).not.toMatch(/PQC_SIGNING_PREVIOUS_.*SECRET_KEY/);
    await writeFile(file, text.replace(/PQC_VAULT_KID=".*"/, 'PQC_VAULT_KID="invalid"'));
    await expect(FileKeyRingProvider.fromEnvFile(file)).rejects.toThrow(/mismatch/);
  });

  it('loads historical v1 env fields without stored suite metadata', async () => {
    const v = pqcVault.generateKeyPair(),
      s = pqcSign.generateKeyPair({ suite: 'p256-ml-dsa-65' });
    await writeFile(
      file,
      `PQC_VAULT_PREVIOUS_SECRET_KEY="${v.secretKeyBase64Url}"\nPQC_SIGNING_PUBLIC_KEY="${s.prefixedPublicKey}"\nPQC_SIGNING_SECRET_KEY="${s.seedBase64Url}"`
    );
    const ring = await FileKeyRingProvider.fromEnvFile(file);
    const e = await pqcVault.encrypt('v1', v.publicKey);
    expect(await pqcVault.decryptString(e.serialized, ring)).toBe('v1');
    expect(pqcToken.verify(await pqcToken.issueWithProvider({}, ring), s.publicKey)).toBeTruthy();
  });

  it('requires metadata for ambiguous signing material, including compact seeds', async () => {
    const k = pqcSign.generateKeyPair({ suite: 'p256-ml-dsa-65' });
    for (const key of [k.secretKey, k.secretKeyBase64Url, k.seed, k.seedBase64Url]) {
      expect(() => pqcSign.sign('demo', key)).toThrow(/suite/);
      const options = { suite: k.suite };
      expect(pqcSign.verify(pqcSign.sign('demo', key, options), 'demo', k.publicKey)).toBe(true);
      expect(pqcToken.verify(pqcToken.issue({}, key, options), k.publicKey)).toBeTruthy();
      expect(
        pqcWebhook.verifyPayload('demo', pqcWebhook.signPayload('demo', key, options), k.publicKey)
      ).toBe(true);
      const lic = pqcLicense.generate(
        { ...options, productId: 'abc', tier: 'test', customerId: 'bob', expiresAt: null },
        key
      );
      expect(pqcLicense.verify(lic.licenseKey, k.publicKey)).toBeTruthy();
    }
    const ring = new InMemoryKeyRingProvider();
    for (const secretKey of [
      k,
      k.secretKeyHandle,
      k.secretKeyBase64Url,
      k.seedBase64Url,
      k.secretKey,
    ]) {
      ring.importSigningKey({ publicKey: k.publicKey, secretKey });
      expect(pqcToken.verify(await pqcToken.issueWithProvider({}, ring), k.publicKey)).toBeTruthy();
    }
    expect(() =>
      ring.importSigningKey({
        publicKey: k.publicKey,
        secretKey: pqcSign.generateKeyPair().secretKey,
      })
    ).toThrow();
    expect(JSON.stringify(k)).not.toContain(k.seedBase64Url);
    expect(inspect(k)).not.toContain(k.secretKeyBase64Url);
  });

  it('deduplicates valid webhooks locally or through an atomic shared claim', async () => {
    const k = pqcSign.generateKeyPair(),
      h = pqcWebhook.signPayload('demo', k);
    expect(pqcWebhook.verifyPayload('demo', h, k.publicKey)).toBe(true);
    expect(pqcWebhook.verifyPayload('demo', h, k.publicKey, { seenNonces: new Set() })).toBe(false);
    let count = 0;
    const claim = async (_id: string, ttl: number) => ttl > 0 && ++count === 1;
    const deliver = (body: string) => pqcWebhook.verifyWithStore(body, h, k.publicKey, claim);
    expect(await deliver('wrong')).toBe(false);
    expect(count).toBe(0);
    expect(await Promise.all([deliver('demo'), deliver('demo')])).toEqual([true, false]);
  });
});
