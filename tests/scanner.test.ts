import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli/index.js';
import {
  generateCycloneDxCbom,
  pqcSign,
  pqcToken,
  scanCodebase,
  scanSourceText,
} from '../src/index.js';
import { createPqcMcpServer } from '../src/mcp/server.js';

describe('Flow 5: Quantum-Vulnerability & Vibe-Code Static Scanner + CycloneDX CBOM', () => {
  it('detects Critical vibe-coding bugs (hardcoded keys, NEXT_PUBLIC_ secrets, Math.random, alg:none, ECB, static IV, MD5)', () => {
    const vulnerableTs = [
      `const pem = "-----BEGIN " + "RSA PRIVATE KEY-----";`,
      `const realPem = \`-----BEGIN PRIVATE KEY-----`,
      `MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC`,
      `-----END PRIVATE KEY-----\`;`,
      `const leaked = process.env.NEXT_PUBLIC_WEBHOOK_SECRET_KEY;`,
      `const otpToken = Math.floor(Math.random() * 1000000);`,
      `const jwtOpts = { algorithms: ['none'] };`,
      `const ecb = crypto.createCipheriv('aes-256-ecb', key, null);`,
      `const staticGcm = crypto.createCipheriv('aes-256-gcm', key, Buffer.from('000000000000'));`,
      `const passwordDigest = crypto.createHash('md5').update(password).digest('hex');`,
    ].join('\n');

    const findings = scanSourceText(vulnerableTs, 'src/insecure-auth.ts');
    const ruleIds = new Set(findings.map((f) => f.ruleId));

    expect(ruleIds.has('PQC-CRIT-001')).toBe(true); // Hardcoded PEM key
    expect(ruleIds.has('PQC-CRIT-002')).toBe(true); // NEXT_PUBLIC_ exposed secret
    expect(ruleIds.has('PQC-CRIT-003')).toBe(true); // Math.random() near token
    expect(ruleIds.has('PQC-CRIT-004')).toBe(true); // alg: 'none'
    expect(ruleIds.has('PQC-CRIT-005')).toBe(true); // AES-ECB
    expect(ruleIds.has('PQC-CRIT-006')).toBe(true); // Static IV
    expect(ruleIds.has('PQC-CRIT-007')).toBe(true); // MD5 password hash
  });

  it('detects High quantum-vulnerable asymmetric crypto across TS/JS, Python, Go, and pre-standard Kyber drafts', () => {
    const jsFindings = scanSourceText(
      [
        `import NodeRSA from 'node-rsa';`,
        `import kyber from 'crystals-kyber';`,
        `crypto.generateKeyPair('rsa', { modulusLength: 2048 }, cb);`,
        `jwt.sign(payload, key, { algorithm: 'RS256' });`,
        `jose.SignJWT(payload).setProtectedHeader({ alg: 'ES256' });`,
      ].join('\n'),
      'auth.ts'
    );

    const jsRules = new Set(jsFindings.map((f) => f.ruleId));
    expect(jsRules.has('PQC-HIGH-001')).toBe(true); // generateKeyPair('rsa')
    expect(jsRules.has('PQC-HIGH-002')).toBe(true); // RS256 / ES256
    expect(jsRules.has('PQC-HIGH-003')).toBe(true); // node-rsa
    expect(jsRules.has('PQC-HIGH-005')).toBe(true); // crystals-kyber draft

    const pyFindings = scanSourceText(
      `private_key = ec.generate_private_key(ec.SECP256R1())`,
      'backend/keys.py'
    );
    expect(pyFindings.some((f) => f.ruleId === 'PQC-HIGH-004')).toBe(true);

    const goFindings = scanSourceText(`priv, err := rsa.GenerateKey(rand.Reader, 2048)`, 'main.go');
    expect(goFindings.some((f) => f.ruleId === 'PQC-HIGH-004')).toBe(true);
  });

  it('scores PQC-for-Vibe own src/ implementation at 100/100 (Grade A+) and generates valid CycloneDX v1.6 CBOM', async () => {
    const selfReport = await scanCodebase(path.resolve('src'));
    expect(selfReport.counts.critical).toBe(0);
    expect(selfReport.counts.high).toBe(0);
    expect(selfReport.counts.safe).toBeGreaterThan(0);
    expect(selfReport.quantumReadinessScore).toBe(100);
    expect(selfReport.grade).toBe('A+');

    // Verify CycloneDX CBOM export on a mixed temporary project
    const tmpDir = await mkdtemp(path.join(os.tmpdir(), 'pqc-audit-test-'));
    try {
      await writeFile(
        path.join(tmpDir, 'legacy.ts'),
        `import jwt from 'jsonwebtoken';\nexport const t = (p: object, k: string) => jwt.sign(p, k, { algorithm: 'RS256' });\n`,
        'utf8'
      );
      await writeFile(
        path.join(tmpDir, 'modern.ts'),
        `import { pqcVault } from 'pqc-for-vibe';\nexport const k = () => pqcVault.generateKeyPair();\n`,
        'utf8'
      );

      const report = await scanCodebase(tmpDir);
      expect(report.counts.high).toBe(1);
      expect(report.counts.safe).toBe(2);
      expect(report.quantumReadinessScore).toBe(88);

      const cbom = generateCycloneDxCbom(report, 'fintech-demo');
      expect(cbom.bomFormat).toBe('CycloneDX');
      expect(cbom.specVersion).toBe('1.6');
      expect(cbom.components.length).toBe(2);
      expect(cbom.components.every((c) => c.type === 'cryptographic-asset')).toBe(true);
      expect(cbom.vulnerabilities.length).toBe(1);
      expect(cbom.vulnerabilities[0]?.id).toBe('PQC-HIGH-002');
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });

  it('executes CLI init, keygen, audit --cbom, verify, and instantiates MCP server cleanly', async () => {
    const tmpWorkspace = await mkdtemp(path.join(os.tmpdir(), 'pqc-cli-test-'));
    try {
      // 1. CLI `init` installs SKILL.md, Cursor rule, CLAUDE.md, and GEMINI.md
      const initExit = await runCli(['init', '--target', tmpWorkspace]);
      expect(initExit).toBe(0);
      expect(existsSync(path.join(tmpWorkspace, '.cursor', 'rules', 'pqc-security.mdc'))).toBe(
        true
      );
      expect(
        existsSync(path.join(tmpWorkspace, '.claude', 'skills', 'pqc-for-vibe', 'SKILL.md'))
      ).toBe(true);
      expect(existsSync(path.join(tmpWorkspace, 'CLAUDE.md'))).toBe(true);
      expect(existsSync(path.join(tmpWorkspace, 'GEMINI.md'))).toBe(true);

      // 2. CLI `keygen` writes hybrid keys JSON
      const keysOutPath = path.join(tmpWorkspace, 'keys.json');
      const keygenExit = await runCli(['keygen', '--type', 'vault', '--json', '--out', keysOutPath]);
      expect(keygenExit).toBe(0);
      const keysJson = JSON.parse(await readFile(keysOutPath, 'utf8'));
      expect(keysJson.vault.kidHex).toMatch(/^[0-9a-f]{16}$/);

      // 3. CLI `audit --cbom` exports cbom.json
      const cbomOutPath = path.join(tmpWorkspace, 'cbom.json');
      const auditExit = await runCli(['audit', tmpWorkspace, '--cbom', cbomOutPath, '--strict']);
      expect(auditExit).toBe(0);
      expect((await scanCodebase(tmpWorkspace)).skipped.lineDirectives).toBe(2);
      const cbomRaw = JSON.parse(await readFile(cbomOutPath, 'utf8'));
      expect(cbomRaw.bomFormat).toBe('CycloneDX');

      // 4. CLI `verify` validates a signed PQT1 token
      const signKp = pqcSign.generateKeyPair();
      const token = pqcToken.issue({ sub: 'cli_user' }, signKp.secretKeyHandle);
      const verifyExit = await runCli([
        'verify',
        '--type',
        'token',
        '--input',
        token,
        '--public-key',
        signKp.publicKeyBase64Url,
      ]);
      expect(verifyExit).toBe(0);

      // 5. MCP Server instantiation
      const mcp = createPqcMcpServer();
      expect(mcp).toBeDefined();
      expect(mcp.isConnected()).toBe(false);
    } finally {
      await rm(tmpWorkspace, { recursive: true, force: true });
    }
  });
});
