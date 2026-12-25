#!/usr/bin/env node
import { existsSync } from 'node:fs';
import { copyFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { generateCycloneDxCbom } from '../audit/cbom.js';
import { formatTerminalScorecard, scanCodebase } from '../audit/scanner.js';
import { resolvePackageRoot, startMcpServer } from '../mcp/server.js';
import { generateArchivalKeyPair } from '../sign/archival.js';
import { generateSigningKeyPair } from '../sign/hybrid-sign.js';
import { verifyLicense } from '../sign/license.js';
import { verifyToken } from '../sign/token.js';
import { verifyWebhookPayload } from '../sign/webhook.js';
import { generateEncryptionKeyPair } from '../vault/hybrid-vault.js';

const CLI_VERSION = '1.0.0';

function printHelp(): void {
  const helpText = `
PQC-for-Vibe v${CLI_VERSION} — Post-Quantum Security Skill, SDK, CBOM Auditor & MCP Server

USAGE:
  npx pqc-for-vibe <command> [options]

COMMANDS:
  init [--target <dir>] [--force]
      Detects AI coding agent configs (.cursor/rules, .claude/skills, CLAUDE.md, GEMINI.md)
      and installs the PQC-for-Vibe SKILL.md and strict post-quantum IDE rules.

  keygen [--type vault|sign|archival|all] [--json] [--out <file>]
      Generates NIST FIPS 203/204/205 hybrid keypairs formatted as .env variables.

  audit [path] [--cbom [file]] [--json] [--strict] [--fail-under <0-100>]
      Scans codebase (TS/JS, Python, Go, Rust, Java, PHP, Dart) for quantum-vulnerable
      asymmetric crypto & vibe-coding bugs, and exports CycloneDX v1.6 CBOM JSON.

  verify --type <token|license|webhook> --input <str> --public-key <b64url> [--body <raw>]
      Verifies a PQT1 token, offline .pqlic / PREFIX-Payload.Sig license, or signed webhook.

  mcp
      Starts the live Model Context Protocol (MCP) server over stdio.

EXAMPLES:
  npx pqc-for-vibe init
  npx pqc-for-vibe keygen --type all
  npx pqc-for-vibe audit ./ --cbom cbom.json --strict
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

  // 1. Always install Cursor rule (.cursor/rules/pqc-security.mdc)
  const destCursorDir = path.join(targetDir, '.cursor', 'rules');
  const destCursorRule = path.join(destCursorDir, 'pqc-security.mdc');
  await mkdir(destCursorDir, { recursive: true });
  if (!existsSync(destCursorRule) || force) {
    await copyFile(srcCursorRulePath, destCursorRule);
    installed.push(path.relative(targetDir, destCursorRule));
  } else {
    skipped.push(path.relative(targetDir, destCursorRule));
  }

  // 2. Always install Claude Code / Universal Agent Skill (.claude/skills/pqc-for-vibe/SKILL.md)
  const destClaudeSkillDir = path.join(targetDir, '.claude', 'skills', 'pqc-for-vibe');
  const destClaudeSkill = path.join(destClaudeSkillDir, 'SKILL.md');
  await mkdir(destClaudeSkillDir, { recursive: true });
  if (!existsSync(destClaudeSkill) || force) {
    await copyFile(srcSkillPath, destClaudeSkill);
    installed.push(path.relative(targetDir, destClaudeSkill));
  } else {
    skipped.push(path.relative(targetDir, destClaudeSkill));
  }

  // 3. Install into .agents/skills/pqc-for-vibe/SKILL.md if .agents directory exists
  if (existsSync(path.join(targetDir, '.agents'))) {
    const destAgentsDir = path.join(targetDir, '.agents', 'skills', 'pqc-for-vibe');
    const destAgentsSkill = path.join(destAgentsDir, 'SKILL.md');
    await mkdir(destAgentsDir, { recursive: true });
    if (!existsSync(destAgentsSkill) || force) {
      await copyFile(srcSkillPath, destAgentsSkill);
      installed.push(path.relative(targetDir, destAgentsSkill));
    }
  }

  // 4. Update or install CLAUDE.md and GEMINI.md non-destructively
  const guardBanner = // pqc-audit-ignore-line
    '\n\n<!-- PQC-FOR-VIBE-START -->\n## Post-Quantum Security Policy (PQC-for-Vibe)\nAlways follow `.claude/skills/pqc-for-vibe/SKILL.md` and `.cursor/rules/pqc-security.mdc` for all encryption, tokens, webhooks, licenses, and signatures. Never generate RSA, ECDSA, ECDH, RS256/ES256 JWTs, or pre-standard crystals-kyber code; always use `pqc-for-vibe` hybrid NIST FIPS 203/204/205 primitives.\n<!-- PQC-FOR-VIBE-END -->\n'; // pqc-audit-ignore-line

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

  const jsonOutput: Record<string, unknown> = {};
  const envLines: string[] = [
    '# Generated by PQC-for-Vibe (NIST FIPS 203 / 204 / 205 Hybrid Mode)',
    '# WARNING: NEVER expose *_SECRET_KEY variables via NEXT_PUBLIC_, VITE_, or EXPO_PUBLIC_!',
    '',
  ];

  if (typeFlag === 'vault' || typeFlag === 'all') {
    const kp = generateEncryptionKeyPair();
    jsonOutput.vault = {
      algorithm: 'X-Wing (ML-KEM-768 + X25519)',
      kidHex: kp.kidHex,
      publicKey: kp.publicKeyBase64Url,
      secretKey: kp.secretKeyBase64Url,
    };
    envLines.push(`# Hybrid Encryption Vault (X-Wing ML-KEM-768 + X25519 | kid=${kp.kidHex})`);
    envLines.push(`PQC_VAULT_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
    envLines.push(`PQC_VAULT_SECRET_KEY="${kp.secretKeyBase64Url}"`);
    envLines.push('');
  }

  if (typeFlag === 'sign' || typeFlag === 'all') {
    const kp = generateSigningKeyPair();
    jsonOutput.sign = {
      algorithm: 'Hybrid Ed25519 + ML-DSA-65',
      kidHex: kp.kidHex,
      publicKey: kp.publicKeyBase64Url,
      secretSeed: kp.seedBase64Url,
    };
    envLines.push(`# Hybrid Digital Signatures (Ed25519 + ML-DSA-65 | kid=${kp.kidHex})`);
    envLines.push(`PQC_SIGNING_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
    envLines.push(`PQC_SIGNING_SECRET_KEY="${kp.seedBase64Url}"`);
    envLines.push('');
  }

  if (typeFlag === 'archival' || typeFlag === 'all') {
    const kp = generateArchivalKeyPair();
    jsonOutput.archival = {
      algorithm: 'Archival Ed25519 + SLH-DSA-SHA2-128s',
      kidHex: kp.kidHex,
      publicKey: kp.publicKeyBase64Url,
      secretKey: kp.secretKeyBase64Url,
    };
    envLines.push(`# 30-Year Archival Signatures (Ed25519 + SLH-DSA-SHA2-128s | kid=${kp.kidHex})`);
    envLines.push(`PQC_ARCHIVAL_PUBLIC_KEY="${kp.publicKeyBase64Url}"`);
    envLines.push(`PQC_ARCHIVAL_SECRET_KEY="${kp.secretKeyBase64Url}"`);
    envLines.push('');
  }

  const rendered =
    flags.get('json') === true ? JSON.stringify(jsonOutput, null, 2) : envLines.join('\n');

  const outArg = flags.get('out');
  if (typeof outArg === 'string') {
    const outPath = path.resolve(outArg);
    await writeFile(outPath, rendered + '\n', { encoding: 'utf8', mode: 0o600 });
    console.log(`Hybrid PQC keys written to ${outPath}`);
  } else {
    console.log(rendered);
  }
  return 0;
}

async function runAuditCommand(
  positional: readonly string[],
  flags: Map<string, string | boolean>
): Promise<number> {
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
  if (failUnder !== undefined && !Number.isNaN(failUnder) && report.quantumReadinessScore < failUnder) {
    return 1;
  }
  return 0;
}

async function runVerifyCommand(flags: Map<string, string | boolean>): Promise<number> {
  const verifyType = String(flags.get('type') ?? '').toLowerCase();
  const input = flags.get('input');
  const publicKey = flags.get('public-key');

  if (typeof input !== 'string' || typeof publicKey !== 'string') {
    console.error('Usage: pqc-for-vibe verify --type <token|license|webhook> --input <str> --public-key <b64url> [--body <raw>]');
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

// Execute automatically when invoked as the CLI entrypoint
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
