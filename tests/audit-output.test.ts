import { mkdtemp, readFile, writeFile, rm } from 'node:fs/promises';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { generateCycloneDxCbom, scanCodebase, formatTerminalScorecard } from '../src/index.js';
import { runCli } from '../src/cli/index.js';
import { createPqcMcpServer } from '../src/mcp/server.js';

const requireCjs = createRequire(import.meta.url);
const { Ajv } = requireCjs('ajv') as typeof import('ajv');
const ajv = new Ajv({ strict: false, allErrors: true });
requireCjs('ajv-formats')(ajv);
const schema = (file: string) =>
  JSON.parse(readFileSync(new URL(`./schemas/${file}.json`, import.meta.url), 'utf8'));
const validate = ajv
  .addSchema(schema('spdx'))
  .addSchema(schema('jsf-0.82'))
  .compile(schema('schema'));

describe('scanner coverage and reporting', () => {
  let root: string;
  beforeEach(async () => {
    root = await mkdtemp(path.join(tmpdir(), 'pqc-scan-'));
  });
  afterEach(async () => {
    await rm(root, { recursive: true, force: true });
  });
  it('checks actual CycloneDX 1.6 schema and strips original source across report boundaries', async () => {
    const marker = 'SYNTHETIC_TEST_VALUE_ONLY_01234567890';
    await writeFile(path.join(root, '.env'), 'NEXT_PUBLIC_PRIVATE_KEY=' + marker);
    await writeFile(
      path.join(root, 'test.ts'),
      `const k = crypto.generateKeyPairSync("rsa"); // ${marker}`
    );
    const report = await scanCodebase(root);
    expect(report.counts.critical).toBeGreaterThan(0);
    expect(JSON.stringify(report)).not.toContain(marker);
    expect(formatTerminalScorecard(report)).not.toContain(marker);
    for (const r of [report, await scanCodebase('src')]) {
      const cbom = generateCycloneDxCbom(r);
      expect(validate(cbom), JSON.stringify(validate.errors)).toBe(true);
    }
    const server = createPqcMcpServer(root);
    const client = new Client({ name: 'test', version: '1.0.0' });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(b), client.connect(a)]);
    try {
      const result = await client.callTool({
        name: 'audit_codebase',
        arguments: { targetPath: root, writeCbomPath: 'cbom.json' },
      });
      expect(result.isError).not.toBe(true);
      expect(JSON.stringify(result)).not.toContain(marker);
      const data = await readFile(path.join(root, 'cbom.json'), 'utf8');
      expect(data).not.toContain(marker);
      expect(validate(JSON.parse(data)), JSON.stringify(validate.errors)).toBe(true);
    } finally {
      await client.close();
      await server.close();
    }
  });
  it('recognizes indirect algorithms and common platform APIs', async () => {
    const cases = {
      'a.ts': "const algorithm = 'RS256'; jwt.sign(data,key,{algorithm})",
      'b.ts': "import { Wallet } from 'ethers'; Wallet.createRandom()",
      'c.js': "import { createECDH as create } from 'node:crypto'; create('secp256k1')",
      'd.cs': 'using var rsa = RSA.Create(2048);',
      'e.swift': 'let key = P256.Signing.PrivateKey()',
      'f.ts': "const alg = 'RS256' as const; jwt.sign(data,key,{algorithm:alg})",
      'classical.py': 'key = X25519PrivateKey.generate()',
      'g.ts': 'const w = new ethers.Wallet(key)',
    };
    for (const [name, src] of Object.entries(cases)) await writeFile(path.join(root, name), src);
    const report = await scanCodebase(root);
    expect(report.analysisEngine).toContain('ast');
    expect(report.vulnerabilities.map((f) => f.file).sort()).toEqual(Object.keys(cases).sort());
    const cbom = generateCycloneDxCbom(report);
    expect(validate(cbom), JSON.stringify(validate.errors)).toBe(true);
  });
  it('distinguishes Node TLS options from scanner patterns and comments', async () => {
    await writeFile(
      path.join(root, 'options.mjs'),
      "export default {minVersion: 'TLSv1.3', ecdhCurve: 'X25519'}"
    );
    await writeFile(
      path.join(root, 'patterns.js'),
      "// ecdhCurve: 'X25519'\nconst pattern = /ecdhCurve/;"
    );
    const report = await scanCodebase(root);
    expect(report.protocolReports).toHaveLength(1);
    expect(report.protocolReports[0]).toMatchObject({ kind: 'node-tls', pqcReady: false });
    expect((await scanCodebase('src')).protocolReports).toHaveLength(0);
  });
  it('reports absent evidence and fails strict protocol checks consistently', async () => {
    await writeFile(path.join(root, 'other.unknown'), 'text');
    let report = await scanCodebase(root);
    expect(report.filesScanned).toBe(0);
    expect(report.skipped.unsupported).toBe(1);
    expect(report.grade).toBe('N/A');
    expect(report.quantumReadinessScore).toBeNull();
    expect(await runCli(['audit', root, '--strict'])).toBe(1);
    const config = path.join(root, 'nginx.conf');
    await writeFile(config, 'ssl_protocols TLSv1.2;\nssl_ecdh_curve secp384r1;');
    report = await scanCodebase(root);
    expect(report.protocolReports[0]?.pqcReady).toBe(false);
    expect(report.grade).not.toBe('A+');
    expect(await runCli(['audit', root, '--strict'])).toBe(1);
    expect(await runCli(['audit', '--protocol', config, '--strict'])).toBe(1);
  });
});
