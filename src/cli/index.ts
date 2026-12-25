#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { generateCycloneDxCbom } from '../audit/cbom.js';
import { validateProtocolConfigText } from '../audit/protocol-config.js';
import { formatTerminalScorecard, scanCodebase } from '../audit/scanner.js';
import type { ArchivalSuiteId, KemSuiteId, SignatureSuiteId } from '../constants.js';
import {
  provisionZeroLeakKeyFile,
  writeAtomic0600File,
} from '../keys/file-provider.js';
import { resolvePackageRoot, startMcpServer } from '../mcp/server.js';
import { generateArchivalKeyPair } from '../sign/archival.js';
import { generateSigningKeyPair } from '../sign/hybrid-sign.js';
import { verifyLicense } from '../sign/license.js';
import { verifyToken } from '../sign/token.js';
import { verifyWebhookPayload } from '../sign/webhook.js';
import { pqcStandards } from '../standards/registry.js';
import { generateEncryptionKeyPair } from '../vault/hybrid-vault.js';

const CLI_VERSION = '1.3.0';

function printHelp(): void {
  const helpText = `
PQC-for-Vibe v${CLI_VERSION} — Post-Quantum Security Skill, Multi-Level Hybrid SDK, AST/HNDL Auditor & MCP Server

USAGE:
  npx pqc-for-vibe <command> [options]

COMMANDS:
  init [--target <dir>] [--force]
      Detects AI coding agent configs (.cursor/rules, .claude/skills, CLAUDE.md, GEMINI.md)
      and installs the PQC-for-Vibe SKILL.md and strict post-quantum IDE rules.

  keygen [--type vault|sign|archival|all] [--suite <id>] [--out <file>] [--json] [--print-secret-stdout]
      Provisions NIST FIPS 203/204/205 hybrid keypairs safely into .env.pqc (mode 0600) and
      updates .gitignore, printing ONLY public key & kid to stdout unless --print-secret-stdout is set.

  audit [path] [--cbom [file]] [--protocol <config-file>] [--json] [--strict] [--fail-under <0-100>]
      Runs alias-aware TypeScript AST + multi-language structural crypto discovery, Mosca HNDL
      migration prioritization, TLS 1.3 / OpenSSH PQC config validation, and CycloneDX v1.6 CBOM export.

  standards [--query <id-or-alg>] [--json]
      Queries the bundled NIST FIPS 203/204/205, Draft FIPS 206, CNSA 2.0, IETF & NIST IR 8547 registry.

  verify --type <token|license|webhook> --input <str> --public-key <b64url> [--body <raw>]
      Verifies a PQT1 token, offline .pqlic / PREFIX-Payload.Sig license, or signed webhook.

  mcp
      Starts the hardened Zero-Private-Key-Leak Model Context Protocol (MCP) server over stdio.

EXAMPLES:
  npx pqc-for-vibe init
  npx pqc-for-vibe keygen --type all
  npx pqc-for-vibe audit ./ --cbom cbom.json --strict
  npx pqc-for-vibe standards --query FIPS-203
  npx -y pqc-for-vibe mcp
`.trim();
  console.log(helpText);
}

interface ParsedFlags {
  positional: string[];
  flags: Map<string, string | boolean>;
}

function parseCliArgs(argv: readonly string[]): ParsedFlags {
  const positional: string[] = [];
  const flags = new Map<string, string | boolean>();

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const eqIdx = arg.indexOf('=');
      if (eqIdx > 0) {
        flags.set(arg.slice(2, eqIdx), arg.slice(eqIdx + 1));
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith('-')) {
          flags.set(key, next);
          i += 1;
        } else {
          flags.set(key, true);
        }
      }
    } else if (arg === '-h') {
      flags.set('help', true);
    } else if (arg === '-v') {
      flags.set('version', true);
    } else {
      positional.push(arg);
    }
  }

  return { positional, flags };
}

async function runInitCommand(flags: Map<string, string | boolean>): Promise<number> {
  const targetArg = flags.get('target');
  const targetDir = path.resolve(typeof targetArg === 'string' ? targetArg : process.cwd());
  const force = flags.get('force') === true;
  const pkgRoot = resolvePackageRoot();

  const srcSkillPath = path.join(pkgRoot, 'SKILL.md');
  const srcCursorRulePath = path.join(pkgRoot, '.cursor', 'rules', 'pqc-security.mdc');
  const srcClaudeMdPath = path.join(pkgRoot, 'CLAUDE.md');
  const srcGeminiMdPath = path.join(pkgRoot, 'GEMINI.md');

  const installed: string[] = [];
  const skipped: string[] = [];

  const destCursorDir = path.join(targetDir, '.cursor', 'rules');
  const destCursorRule = path.join(destCursorDir, 'pqc-security.mdc');
  await mkdir(destCursorDir, { recursive: true });
  if (!existsSync(destCursorRule) || force) {
    await copyFile(srcCursorRulePath, destCursorRule);
    installed.push(path.relative(targetDir, destCursorRule));
  } else {
    skipped.push(path.relative(targetDir, destCursorRule));
  }

  const destClaudeSkillDir = path.join(targetDir, '.claude', 'skills', 'pqc-for-vibe');
  const destClaudeSkill = path.join(destClaudeSkillDir, 'SKILL.md');
  await mkdir(destClaudeSkillDir, { recursive: true });
  if (!existsSync(destClaudeSkill) || force) {
    await copyFile(srcSkillPath, destClaudeSkill);
    installed.push(path.relative(targetDir, destClaudeSkill));
  } else {
    skipped.push(path.relative(targetDir, destClaudeSkill));
  }

  if (existsSync(path.join(targetDir, '.agents'))) {
    const destAgentsDir = path.join(targetDir, '.agents', 'skills', 'pqc-for-vibe');
    const destAgentsSkill = path.join(destAgentsDir, 'SKILL.md');
    await mkdir(destAgentsDir, { recursive: true });
    if (!existsSync(destAgentsSkill) || force) {
      await copyFile(srcSkillPath, destAgentsSkill);
      installed.push(path.relative(targetDir, destAgentsSkill));
    }
  }

  const guardBanner = // pqc-audit-ignore-line
    '\n\n<!-- PQC-FOR-VIBE-START -->\n## Post-Quantum Security Policy (PQC-for-Vibe)\nAlways follow `.claude/skills/pqc-for-vibe/SKILL.md` and `.cursor/rules/pqc-security.mdc` for all encryption, tokens, webhooks, licenses, and signatures. Never generate RSA, ECDSA, ECDH, RS256/ES256 JWTs, or pre-standard crystals-kyber code; always use `pqc-for-vibe` hybrid NIST FIPS 203/204/205 primitives and zero-leak `.env.pqc` key provisioning.\n<!-- PQC-FOR-VIBE-END -->\n'; // pqc-audit-ignore-line

  for (const [filename, templatePath] of [
    ['CLAUDE.md', srcClaudeMdPath],
    ['GEMINI.md', srcGeminiMdPath],
  ] as const) {
    const destDoc = path.join(targetDir, filename);
    if (!existsSync(destDoc)) {
      await copyFile(templatePath, destDoc);
      installed.push(filename);
    } else {
      const existing = await readFile(destDoc, 'utf8');
      if (!existing.includes('PQC-for-VIBE') && !existing.includes('PQC-for-Vibe')) {
        await writeFile(destDoc, existing.trimEnd() + guardBanner, 'utf8');
        installed.push(`${filename} (appended PQC policy section)`);
      } else {
        skipped.push(`${filename} (PQC policy already present)`);
      }
    }
  }

  console.log('PQC-for-Vibe AI Agent Skill & IDE Rules Initialized:');
  for (const item of installed) {
    console.log(`  [+] Installed: ${item}`);
  }
  for (const item of skipped) {
    console.log(`  [=] Kept existing: ${item} (pass --force to overwrite)`);
  }
  console.log('\nNext steps:');
  console.log('  1. npm install pqc-for-vibe');
  console.log('  2. npx pqc-for-vibe keygen --type all');
  console.log('  3. npx pqc-for-vibe audit ./ --cbom cbom.json');
  return 0;
}

async function runKeygenCommand(flags: Map<string, string | boolean>): Promise<number> {
  const typeFlag = String(flags.get('type') ?? 'all').toLowerCase();
  if (!['vault', 'sign', 'archival', 'all'].includes(typeFlag)) {
    console.error(`Invalid --type "${typeFlag}". Expected vault, sign, archival, or all.`);
    return 1;
  }

  const suiteArg = typeof flags.get('suite') === 'string' ? String(flags.get('suite')) : undefined;
  const printSecretStdout = flags.get('print-secret-stdout') === true;
  const outArg = flags.get('out');
  const wantJson = flags.get('json') === true;
  const rotate = flags.get('rotate') === true;

  // Explicit --out <file> or --print-secret-stdout workflow
  if (typeof outArg === 'string' || printSecretStdout) {
    const jsonOutput: Record<string, unknown> = {};
    const envLines: string[] = [
      '# Generated by PQC-for-Vibe (NIST FIPS 203 / 204 / 205 Hybrid Mode)',
      '# WARNING: NEVER expose *_SECRET_KEY variables via NEXT_PUBLIC_, VITE_, or EXPO_PUBLIC_!',
      '',
    ];

    if (typeFlag === 'vault' || typeFlag === 'all') {
      const kp = generateEncryptionKeyPair({
        suite: (suiteArg as KemSuiteId | undefined) ?? 'x-wing',
      });
      jsonOutput.vault = {
        algorithm: kp.suite,
        nistLevel: kp.nistLevel,
        kid: kp.kidHex,
        kidHex: kp.kidHex,
        publicKey: kp.publicKeyBase64Url,
        prefixedPublicKey: kp.prefixedPublicKey,
        secretKey: kp.secretKeyBase64Url,
      };
      envLines.push(`# Hybrid Encryption Vault (${kp.suite} | Level ${kp.nistLevel} | kid=${kp.kidHex})`);
      envLines.push(`PQC_VAULT_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
      envLines.push(`PQC_VAULT_SECRET_KEY="${kp.secretKeyBase64Url}"`);
      envLines.push('');
      kp.secretKey.fill(0);
      kp.secretKeyHandle.zeroize();
    }

    if (typeFlag === 'sign' || typeFlag === 'all') {
      const kp = generateSigningKeyPair({
        suite: (suiteArg as SignatureSuiteId | undefined) ?? 'ed25519-ml-dsa-65',
      });
      jsonOutput.sign = {
        algorithm: kp.suite,
        nistLevel: kp.nistLevel,
        kid: kp.kidHex,
        kidHex: kp.kidHex,
        publicKey: kp.publicKeyBase64Url,
        prefixedPublicKey: kp.prefixedPublicKey,
        secretSeed: kp.seedBase64Url,
      };
      envLines.push(`# Hybrid Digital Signatures (${kp.suite} | Level ${kp.nistLevel} | kid=${kp.kidHex})`);
      envLines.push(`PQC_SIGNING_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
      envLines.push(`PQC_SIGNING_SECRET_KEY="${kp.seedBase64Url}"`);
      envLines.push('');
      kp.secretKey.fill(0);
      kp.seed.fill(0);
      kp.secretKeyHandle.zeroize();
    }

    if (typeFlag === 'archival' || typeFlag === 'all') {
      const kp = generateArchivalKeyPair({
        suite: (suiteArg as ArchivalSuiteId | undefined) ?? 'ed25519-slh-dsa-sha2-128s',
      });
      jsonOutput.archival = {
        algorithm: kp.suite,
        nistLevel: kp.nistLevel,
        kid: kp.kidHex,
        kidHex: kp.kidHex,
        publicKey: kp.publicKeyBase64Url,
        prefixedPublicKey: kp.prefixedPublicKey,
        secretKey: kp.secretKeyBase64Url,
      };
      envLines.push(`# 30-Year Archival Signatures (${kp.suite} | Level ${kp.nistLevel} | kid=${kp.kidHex})`);
      envLines.push(`PQC_ARCHIVAL_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
      envLines.push(`PQC_ARCHIVAL_SECRET_KEY="${kp.secretKeyBase64Url}"`);
      envLines.push('');
      kp.secretKey.fill(0);
      kp.secretKeyHandle.zeroize();
    }

    const rendered = wantJson ? JSON.stringify(jsonOutput, null, 2) : envLines.join('\n');

    if (typeof outArg === 'string') {
      const outPath = path.resolve(outArg);
      await writeAtomic0600File(outPath, rendered + '\n');
      console.log(`Hybrid PQC keys written to ${outPath} (permissions: 0600)`);
      return 0;
    }

    console.log(rendered);
    return 0;
  }

  // Default Hardened Zero-Leak Mode: save secrets directly to .env.pqc (0600) + .gitignore, print ONLY public metadata!
  const workspaceDir =
    typeof flags.get('target') === 'string'
      ? path.resolve(String(flags.get('target')))
      : process.cwd();

  const typesToProvision: Array<'vault' | 'sign' | 'archival'> =
    typeFlag === 'all'
      ? ['vault', 'sign', 'archival']
      : [typeFlag as 'vault' | 'sign' | 'archival'];

  const results = [];
  for (const kt of typesToProvision) {
    const res = await provisionZeroLeakKeyFile({
      workspaceRoot: workspaceDir,
      outRelativePath: '.env.pqc',
      keyType: kt,
      ...(kt === 'vault' && suiteArg ? { kemSuite: suiteArg as KemSuiteId } : {}),
      ...(kt === 'sign' && suiteArg ? { signatureSuite: suiteArg as SignatureSuiteId } : {}),
      ...(kt === 'archival' && suiteArg ? { archivalSuite: suiteArg as ArchivalSuiteId } : {}),
      rotate,
    });
    results.push(res);
  }

  if (wantJson) {
    console.log(JSON.stringify(results.length === 1 ? results[0] : results, null, 2));
  } else {
    console.log(
      'PQC-for-Vibe Zero-Leak Key Provisioning Complete (secrets saved with mode 0600, omitted from stdout):'
    );
    for (const r of results) {
      console.log(`  [${r.suite} | NIST Level ${r.nistLevel}]`);
      console.log(`    kid             : ${r.kid}`);
      console.log(`    publicKey       : ${r.publicKey}`);
      console.log(`    secretSavedTo   : ${r.secretKeySavedTo} (${r.secretEnvVarName}, mode ${r.filePermissions})`);
      console.log(`    gitignoreSafe   : ${r.gitignoreUpdated ? 'updated .gitignore' : 'already protected'}`);
    }
  }
  return 0;
}

async function runAuditCommand(
  positional: readonly string[],
  flags: Map<string, string | boolean>
): Promise<number> {
  const protocolOnlyFile = flags.get('protocol');
  if (typeof protocolOnlyFile === 'string') {
    const full = path.resolve(protocolOnlyFile);
    const content = await readFile(full, 'utf8');
    const report = validateProtocolConfigText(content, protocolOnlyFile);
    if (flags.get('json') === true) {
      console.log(JSON.stringify(report, null, 2));
    } else if (!report) {
      console.error(`Could not identify protocol config format for "${protocolOnlyFile}"`);
      return 1;
    } else {
      console.log(
        `Protocol Config: ${report.file} (${report.kind}) -> ${report.pqcReady ? 'PQC READY' : 'ACTION REQUIRED'}`
      );
      for (const iss of report.issues) {
        console.log(`  [${iss.severity.toUpperCase()}] Line ${iss.line}: ${iss.title}`);
        console.log(`    Impact: ${iss.hndlImpact}`);
      }
      if (!report.pqcReady) {
        console.log('\nRecommended Configuration:\n' + report.remediationConfigSnippet);
      }
    }
    return report?.pqcReady === false && flags.get('strict') === true ? 1 : 0;
  }

  const targetPath = positional[1] ?? '.';
  const report = await scanCodebase(targetPath);

  const cbomFlag = flags.get('cbom');
  if (cbomFlag !== undefined) {
    const cbomPath = path.resolve(typeof cbomFlag === 'string' ? cbomFlag : 'cbom.json');
    const cbomDoc = generateCycloneDxCbom(
      report,
      path.basename(report.scannedPath) || 'workspace',
      CLI_VERSION
    );
    await writeFile(cbomPath, JSON.stringify(cbomDoc, null, 2) + '\n', 'utf8');
    if (flags.get('json') !== true) {
      console.log(`CycloneDX v1.6 CBOM exported to: ${cbomPath}\n`);
    }
  }

  if (flags.get('json') === true) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatTerminalScorecard(report));
  }

  const strict = flags.get('strict') === true;
  const failUnderRaw = flags.get('fail-under');
  const failUnder = typeof failUnderRaw === 'string' ? Number(failUnderRaw) : undefined;

  if (strict && report.vulnerabilities.length > 0) {
    return 1;
  }
  if (
    failUnder !== undefined &&
    !Number.isNaN(failUnder) &&
    report.quantumReadinessScore < failUnder
  ) {
    return 1;
  }
  return 0;
}

async function runStandardsCommand(
  positional: readonly string[],
  flags: Map<string, string | boolean>
): Promise<number> {
  const queryArg =
    typeof flags.get('query') === 'string' ? String(flags.get('query')) : positional[1];
  const wantJson = flags.get('json') === true;

  if (queryArg) {
    const std = pqcStandards.get(queryArg);
    const timeline = pqcStandards.getDeprecationTimeline(queryArg);
    if (!std && !timeline) {
      console.error(`No PQC standard or classical deprecation entry matched "${queryArg}".`);
      return 1;
    }
    console.log(JSON.stringify({ query: queryArg, standard: std, timeline }, null, 2));
    return 0;
  }

  if (wantJson) {
    console.log(JSON.stringify(pqcStandards.raw, null, 2));
  } else {
    console.log(pqcStandards.formatTable());
  }
  return 0;
}

async function runVerifyCommand(flags: Map<string, string | boolean>): Promise<number> {
  const verifyType = String(flags.get('type') ?? '').toLowerCase();
  const input = flags.get('input');
  const publicKey = flags.get('public-key');

  if (typeof input !== 'string' || typeof publicKey !== 'string') {
    console.error(
      'Usage: pqc-for-vibe verify --type <token|license|webhook> --input <str> --public-key <b64url> [--body <raw>]'
    );
    return 1;
  }

  if (verifyType === 'token') {
    const claims = verifyToken(input, publicKey);
    if (!claims) {
      console.error('VERIFICATION FAILED: Invalid or expired PQT1 token.');
      return 1;
    }
    console.log('VERIFIED PQT1 TOKEN:');
    console.log(JSON.stringify(claims, null, 2));
    return 0;
  }

  if (verifyType === 'license') {
    const claims = verifyLicense(input, publicKey);
    if (!claims) {
      console.error('VERIFICATION FAILED: Invalid or expired PQC license.');
      return 1;
    }
    console.log('VERIFIED PQC LICENSE:');
    console.log(JSON.stringify(claims, null, 2));
    return 0;
  }

  if (verifyType === 'webhook') {
    const rawBody = typeof flags.get('body') === 'string' ? String(flags.get('body')) : '';
    const ok = verifyWebhookPayload(rawBody, input, publicKey);
    if (!ok) {
      console.error('VERIFICATION FAILED: Invalid or stale PQC webhook signature.');
      return 1;
    }
    console.log('VERIFIED PQC WEBHOOK SIGNATURE: Authentic & Fresh.');
    return 0;
  }

  console.error(`Unknown --type "${verifyType}". Expected token, license, or webhook.`);
  return 1;
}

export async function runCli(argv: readonly string[] = process.argv.slice(2)): Promise<number> {
  const { positional, flags } = parseCliArgs(argv);
  const command = positional[0]?.toLowerCase();

  if (flags.get('version') === true || command === 'version') {
    console.log(CLI_VERSION);
    return 0;
  }

  if (flags.get('help') === true || !command || command === 'help') {
    printHelp();
    return 0;
  }

  try {
    switch (command) {
      case 'init':
        return await runInitCommand(flags);
      case 'keygen':
        return await runKeygenCommand(flags);
      case 'audit':
        return await runAuditCommand(positional, flags);
      case 'standards':
        return await runStandardsCommand(positional, flags);
      case 'verify':
        return await runVerifyCommand(flags);
      case 'mcp':
        await startMcpServer();
        return 0;
      default:
        console.error(`Unknown command "${command}". Run "pqc-for-vibe --help" for usage.`);
        return 1;
    }
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    return 1;
  }
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('cli.js') ||
    process.argv[1].endsWith('cli\\index.ts') ||
    process.argv[1].endsWith('cli/index.ts') ||
    process.argv[1].includes('pqc-for-vibe') ||
    process.argv[1].includes('pqc-audit'));

if (isDirectExecution) {
  runCli().then((code) => {
    if (code !== 0) {
      process.exitCode = code;
    }
  });
}
