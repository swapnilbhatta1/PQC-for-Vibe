import * as ts from 'typescript';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  evaluateMoscaTheorem,
  scanSourceText,
  validateProtocolConfigText,
} from '../src/index.js';
import { registerTypeScriptCompiler } from '../src/node.js';

describe('Phase 3: AST & Multi-Language Structural Analyzer, Mosca HNDL Planner & Protocol Config Validators', () => {
  beforeAll(() => {
    registerTypeScriptCompiler(ts);
  });

  it('eliminates false positives inside TS/JS comments and documentation strings via AST parsing', () => {
    const commentAndDocsOnlyTs = `
      // Never use crypto.generateKeyPairSync('rsa') or RS256 or crystals-kyber!
      /*
       * Block comment mentioning alg: 'none' and aes-256-ecb and NEXT_PUBLIC_JWT_SECRET
       */
      export const MIGRATION_DOCS = "Replace RS256, ES256, node-rsa, and crystals-kyber with pqc-for-vibe.";
      export function addNumbers(a: number, b: number): number {
        return a + b;
      }
    `;

    const findings = scanSourceText(commentAndDocsOnlyTs, 'src/docs/guide.ts');
    expect(findings.length).toBe(0);
  });

  it('catches aliased imports, namespace calls, and WebCrypto object parameters that regex scanners miss', () => {
    const trickyAliasedTs = `
      import { generateKeyPairSync as gen } from 'node:crypto';
      import * as jose from 'jose';

      export async function trickyCrypto() {
        const rsaKeys = gen('rsa', { modulusLength: 2048 });
        const ecdhKey = await crypto.subtle.generateKey(
          { name: 'ECDH', namedCurve: 'P-256' },
          true,
          ['deriveBits']
        );
        const jwt = await new jose.SignJWT({ sub: 'u1' })
          .setProtectedHeader({ alg: 'RS256' })
          .sign(rsaKeys.privateKey);
        return { ecdhKey, jwt };
      }
    `;

    const findings = scanSourceText(trickyAliasedTs, 'src/auth/aliased.ts');
    const ruleIds = findings.map((f) => f.ruleId);

    expect(ruleIds).toContain('PQC-HIGH-001'); // gen('rsa') AND subtle.generateKey({ name: 'ECDH' })
    expect(ruleIds).toContain('PQC-HIGH-002'); // setProtectedHeader({ alg: 'RS256' })

    // Verify Mosca HNDL Role Distinction:
    // rsa / ECDH -> CONFIDENTIALITY_AT_REST_OR_TRANSIT (Priority 1)
    // RS256 JWT in auth/aliased.ts -> EPHEMERAL_AUTH_SIGNATURE (Priority 3)
    const ecdhOrRsa = findings.filter((f) => f.ruleId === 'PQC-HIGH-001');
    expect(ecdhOrRsa.length).toBe(2);
    expect(
      ecdhOrRsa.every((f) => f.cryptoRole === 'CONFIDENTIALITY_AT_REST_OR_TRANSIT')
    ).toBe(true);
    expect(ecdhOrRsa.every((f) => f.migrationPriority === 1)).toBe(true);

    const jwtFinding = findings.find((f) => f.ruleId === 'PQC-HIGH-002')!;
    expect(jwtFinding.cryptoRole).toBe('EPHEMERAL_AUTH_SIGNATURE');
    expect(jwtFinding.migrationPriority).toBe(3);

    // Long-lived firmware / license RS256 -> LONG_LIVED_SIGNATURE (Priority 2)
    const firmwareTs = `
      import * as jose from 'jose';
      export const signFirmwareManifest = (m: object) =>
        new jose.SignJWT(m).setProtectedHeader({ alg: 'RS256' });
    `;
    const fwFindings = scanSourceText(firmwareTs, 'src/ota/firmware-manifest.ts');
    expect(fwFindings[0]?.cryptoRole).toBe('LONG_LIVED_SIGNATURE');
    expect(fwFindings[0]?.migrationPriority).toBe(2);
  });

  it('performs comment-immune, alias-aware structural discovery across Python, Go, Rust, and Java', () => {
    const pyCode = `
"""
Docstring mentioning rsa.generate_private_key and ec.SECP256R1() should be ignored!
"""
# Single line comment: Crypto.PublicKey.RSA and hashlib.md5(password)
from cryptography.hazmat.primitives.asymmetric import rsa as py_rsa, ec as py_ec

def make_keys():
    k1 = py_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    k2 = py_ec.generate_private_key(py_ec.SECP256R1())
    return k1, k2
`;
    const pyFindings = scanSourceText(pyCode, 'service/crypto_keys.py');
    expect(pyFindings.length).toBe(2);
    expect(pyFindings[0]?.cryptoRole).toBe('CONFIDENTIALITY_AT_REST_OR_TRANSIT');
    expect(pyFindings[1]?.cryptoRole).toBe('EPHEMERAL_AUTH_SIGNATURE');

    const goCode = `
package main
// rsa.GenerateKey(rand.Reader, 2048) in comment is ignored
import (
  myecdh "crypto/ecdh"
)
func kex() {
  curve := myecdh.P256()
  _ = curve
}
`;
    const goFindings = scanSourceText(goCode, 'pkg/kex.go');
    expect(goFindings.some((f) => f.ruleId === 'PQC-HIGH-004')).toBe(true);
    expect(
      goFindings.every((f) => f.cryptoRole === 'CONFIDENTIALITY_AT_REST_OR_TRANSIT')
    ).toBe(true);

    const rustCode = `
// use rsa::RsaPrivateKey; (ignored comment)
use x25519_dalek::EphemeralSecret;
`;
    const rustFindings = scanSourceText(rustCode, 'src/lib.rs');
    expect(rustFindings.length).toBe(1);
    expect(rustFindings[0]?.cryptoRole).toBe('CONFIDENTIALITY_AT_REST_OR_TRANSIT');

    const javaCode = `
/* KeyPairGenerator.getInstance("RSA") ignored in block comment */
public class Auth {
  public void init() throws Exception {
    var kpg = KeyPairGenerator.getInstance("EC");
  }
}
`;
    const javaFindings = scanSourceText(javaCode, 'src/Auth.java');
    expect(javaFindings.length).toBe(1);
    expect(javaFindings[0]?.ruleId).toBe('PQC-HIGH-004');

    const phpCode = `<?php
// OPENSSL_KEYTYPE_RSA in comment ignored
$key = openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA]);
$userPasswordHash = md5($userPassword);
`;
    const phpFindings = scanSourceText(phpCode, 'app/Auth.php');
    expect(phpFindings.map((f) => f.ruleId)).toContain('PQC-HIGH-004');
    expect(phpFindings.map((f) => f.ruleId)).toContain('PQC-CRIT-007');

    const dartCode = `
// RSAPrivateKey in comment ignored
RSAPrivateKey? legacyRsaKey;
`;
    const dartFindings = scanSourceText(dartCode, 'lib/crypto.dart');
    expect(dartFindings.length).toBe(1);
    expect(dartFindings[0]?.ruleId).toBe('PQC-HIGH-004');
  });

  it('catches camelCase Math.random() security identifiers without false positives on UI identifiers', () => {
    const camelVulnTs = `
      const authToken = Math.random().toString(36).slice(2);
      const myApiKey = Math.random().toString(16);
      const resetOtp = Math.floor(Math.random() * 1000000);
    `;
    const findings = scanSourceText(camelVulnTs, 'src/utils/tokens.ts');
    const crit003Lines = findings
      .filter((f) => f.ruleId === 'PQC-CRIT-003')
      .map((f) => f.line);
    expect(crit003Lines).toEqual([2, 3, 4]);

    const benignUiTs = `
      const videoWidth = Math.random() * 1920;
      const authorName = ['Alice', 'Bob'][Math.floor(Math.random() * 2)];
      const activeGrid = Math.random();
      const monkeyCount = Math.floor(Math.random() * 10);
    `;
    expect(scanSourceText(benignUiTs, 'src/ui/layout.ts')).toEqual([]);
  });

  it('evaluates Mosca theorem (X + Y > Z) accurately', () => {
    const breached = evaluateMoscaTheorem({
      dataShelfLifeYearsX: 10,
      migrationTimeYearsY: 2,
      crqcHorizonYearsZ: 8,
    });
    expect(breached.hndlWindowBreached).toBe(true);
    expect(breached.marginYears).toBe(-4);

    const safeMargin = evaluateMoscaTheorem({
      dataShelfLifeYearsX: 1,
      migrationTimeYearsY: 1,
      crqcHorizonYearsZ: 10,
    });
    expect(safeMargin.hndlWindowBreached).toBe(false);
    expect(safeMargin.marginYears).toBe(8);
  });

  it('validates Nginx / OpenSSL 3.5+ TLS 1.3 and OpenSSH configurations for hybrid PQC readiness', () => {
    // 1. Legacy vulnerable Nginx config
    const badNginx = `
      server {
        listen 443 ssl;
        ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;
        ssl_ecdh_curve X25519:X25519Kyber768Draft00;
      }
    `;
    const badNginxReport = validateProtocolConfigText(badNginx, 'nginx.conf')!;
    expect(badNginxReport.pqcReady).toBe(false);
    const badNginxIds = badNginxReport.issues.map((i) => i.id);
    expect(badNginxIds).toContain('PQC-PROTO-TLS-001'); // TLSv1.1
    expect(badNginxIds).toContain('PQC-PROTO-TLS-003'); // Kyber768Draft00
    expect(badNginxIds).toContain('PQC-PROTO-TLS-004'); // Missing X25519MLKEM768

    // 2. Compliant OpenSSL 3.5+ / Nginx hybrid TLS 1.3 config
    const goodNginx = `
      server {
        listen 443 ssl;
        ssl_protocols TLSv1.3;
        ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1;
      }
    `;
    const goodNginxReport = validateProtocolConfigText(goodNginx, 'nginx.conf')!;
    expect(goodNginxReport.pqcReady).toBe(true);
    expect(goodNginxReport.hybridGroupsDetected).toEqual([
      'X25519MLKEM768',
      'SecP256r1MLKEM768',
    ]);
    expect(goodNginxReport.issues.length).toBe(0);

    // 3. Vulnerable OpenSSH config vs OpenSSH 9.9+ PQC-ready config
    const badSshd = `
      Port 22
      KexAlgorithms diffie-hellman-group14-sha1,curve25519-sha256
    `;
    const badSshdReport = validateProtocolConfigText(badSshd, 'sshd_config')!;
    expect(badSshdReport.pqcReady).toBe(false);
    expect(badSshdReport.issues.some((i) => i.id === 'PQC-PROTO-SSH-001')).toBe(true);
    expect(badSshdReport.issues.some((i) => i.id === 'PQC-PROTO-SSH-002')).toBe(true);

    const goodSshd = `
      Port 22
      KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
    `;
    const goodSshdReport = validateProtocolConfigText(goodSshd, 'sshd_config')!;
    expect(goodSshdReport.pqcReady).toBe(true);
    expect(goodSshdReport.issues.length).toBe(0);
  });
});
