import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import {
  AUDIT_RULES,
  type AuditRule,
  type AuditSeverity,
  type CryptoPrimitiveType,
  type MigrationStatus,
} from './rules.js';

const IGNORED_DIRECTORIES = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'coverage',
  '.turbo',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'vendor',
]);

const SCANNABLE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.php',
  '.dart',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.env',
]);

const IGNORED_FILENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'Cargo.lock',
  'go.sum',
  'cbom.json',
]);

export interface AuditFinding {
  ruleId: string;
  title: string;
  severity: AuditSeverity;
  algorithmFamily: string;
  primitive: CryptoPrimitiveType;
  classicalSecurityBits: number;
  nistQuantumSecurityCategory: 0 | 1 | 2 | 3 | 5;
  migrationStatus: MigrationStatus;
  oid?: string;
  file: string;
  line: number;
  column: number;
  matchedSnippet: string;
  description: string;
  replacementSnippet: string;
}

export type ReadinessGrade = 'A+' | 'B' | 'C' | 'D' | 'F';

export interface AuditSummaryReport {
  scannedPath: string;
  scannedAtUtc: string;
  filesScanned: number;
  quantumReadinessScore: number;
  grade: ReadinessGrade;
  counts: {
    critical: number;
    high: number;
    safe: number;
  };
  vulnerabilities: AuditFinding[];
  compliantAssets: AuditFinding[];
  allFindings: AuditFinding[];
}

export interface ScanCodebaseOptions {
  /** Maximum file size in bytes to scan (default: 2 MiB) */
  maxFileSizeBytes?: number;
}

function isScannableFile(filePath: string): boolean {
  const base = path.basename(filePath);
  if (IGNORED_FILENAMES.has(base)) {
    return false;
  }
  if (base.startsWith('.env')) {
    return true;
  }
  const ext = path.extname(base).toLowerCase();
  return SCANNABLE_EXTENSIONS.has(ext);
}

function ruleMatchesExtension(rule: AuditRule, filePath: string): boolean {
  if (rule.extensions === '*') {
    return true;
  }
  const base = path.basename(filePath);
  const ext = base.startsWith('.env') ? '.env' : path.extname(base).toLowerCase();
  return rule.extensions.includes(ext);
}

function isPureCommentLine(trimmedLine: string): boolean {
  return (
    trimmedLine.startsWith('//') ||
    trimmedLine.startsWith('*') ||
    trimmedLine.startsWith('/*') ||
    trimmedLine.startsWith('#')
  );
}

async function collectFiles(rootPath: string, maxFileSizeBytes: number): Promise<string[]> {
  const rootStat = await stat(rootPath);
  if (rootStat.isFile()) {
    return rootStat.size <= maxFileSizeBytes ? [rootPath] : [];
  }

  const results: string[] = [];

  async function walk(currentDir: string): Promise<void> {
    const entries = await readdir(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRECTORIES.has(entry.name)) {
          await walk(fullPath);
        }
      } else if (entry.isFile() && isScannableFile(fullPath)) {
        const fileStat = await stat(fullPath);
        if (fileStat.size <= maxFileSizeBytes) {
          results.push(fullPath);
        }
      }
    }
  }

  await walk(rootPath);
  return results;
}

/**
 * Scans an in-memory source file string against the multi-language quantum & vibe-crypto ruleset.
 */
export function scanSourceText(content: string, virtualFilePath: string): AuditFinding[] {
  if (content.includes('pqc-audit-ignore-file')) {
    return [];
  }

  const lines = content.split(/\r?\n/);
  const findings: AuditFinding[] = [];

  for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
    const line = lines[lineIdx]!;
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      continue;
    }
    if (line.includes('pqc-audit-ignore-line')) {
      continue;
    }

    for (const rule of AUDIT_RULES) {
      if (!ruleMatchesExtension(rule, virtualFilePath)) {
        continue;
      }

      // Allow PEM key detection even inside block strings, skip pure single-line doc comments for code rules
      if (rule.id !== 'PQC-CRIT-001' && rule.id !== 'PQC-CRIT-002' && isPureCommentLine(trimmed)) {
        continue;
      }

      const match = rule.pattern.exec(line);
      if (!match) {
        continue;
      }

      if (rule.nearbyWindowPattern) {
        const startWindow = Math.max(0, lineIdx - 2);
        const endWindow = Math.min(lines.length - 1, lineIdx + 2);
        const windowText = lines.slice(startWindow, endWindow + 1).join('\n');
        if (!rule.nearbyWindowPattern.test(windowText)) {
          continue;
        }
      }

      findings.push({
        ruleId: rule.id,
        title: rule.title,
        severity: rule.severity,
        algorithmFamily: rule.algorithmFamily,
        primitive: rule.primitive,
        classicalSecurityBits: rule.classicalSecurityBits,
        nistQuantumSecurityCategory: rule.nistQuantumSecurityCategory,
        migrationStatus: rule.migrationStatus,
        ...(rule.oid !== undefined ? { oid: rule.oid } : {}),
        file: virtualFilePath.replace(/\\/g, '/'),
        line: lineIdx + 1,
        column: match.index + 1,
        matchedSnippet: trimmed.slice(0, 160),
        description: rule.description,
        replacementSnippet: rule.replacementSnippet,
      });
    }
  }

  return findings;
}

export function computeQuantumReadinessScore(findings: readonly AuditFinding[]): {
  score: number;
  grade: ReadinessGrade;
} {
  let penalty = 0;
  for (const f of findings) {
    if (f.severity === 'critical') {
      penalty += 25;
    } else if (f.severity === 'high') {
      penalty += 12;
    }
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  const grade: ReadinessGrade =
    score >= 95 ? 'A+' : score >= 80 ? 'B' : score >= 60 ? 'C' : score >= 35 ? 'D' : 'F';
  return { score, grade };
}

/**
 * Flow 5: Scans a directory or file across TS/JS, Python, Go, Rust, Java, PHP, Dart, and .env configs.
 */
export async function scanCodebase(
  targetPath: string,
  options: ScanCodebaseOptions = {}
): Promise<AuditSummaryReport> {
  const resolvedRoot = path.resolve(targetPath);
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 2 * 1024 * 1024;
  const files = await collectFiles(resolvedRoot, maxFileSizeBytes);

  const rootStat = await stat(resolvedRoot);
  const baseDir = rootStat.isDirectory() ? resolvedRoot : path.dirname(resolvedRoot);

  const allFindings: AuditFinding[] = [];

  for (const filePath of files) {
    let text: string;
    try {
      text = await readFile(filePath, 'utf8');
    } catch {
      continue;
    }
    // Skip binary files containing NUL bytes
    if (text.includes('\u0000')) {
      continue;
    }
    const relPath = path.relative(baseDir, filePath) || path.basename(filePath);
    const fileFindings = scanSourceText(text, relPath);
    allFindings.push(...fileFindings);
  }

  const vulnerabilities = allFindings.filter((f) => f.severity !== 'safe');
  const compliantAssets = allFindings.filter((f) => f.severity === 'safe');

  const criticalCount = vulnerabilities.filter((f) => f.severity === 'critical').length;
  const highCount = vulnerabilities.filter((f) => f.severity === 'high').length;
  const safeCount = compliantAssets.length;

  const { score, grade } = computeQuantumReadinessScore(allFindings);

  return {
    scannedPath: resolvedRoot,
    scannedAtUtc: new Date().toISOString(),
    filesScanned: files.length,
    quantumReadinessScore: score,
    grade,
    counts: {
      critical: criticalCount,
      high: highCount,
      safe: safeCount,
    },
    vulnerabilities,
    compliantAssets,
    allFindings,
  };
}

/**
 * Formats a human-readable terminal scorecard with Quantum Readiness Score, file:line findings,
 * and copy-paste `pqc-for-vibe` remediation snippets.
 */
export function formatTerminalScorecard(report: AuditSummaryReport): string {
  const lines: string[] = [];
  const barWidth = 30;
  const filled = Math.round((report.quantumReadinessScore / 100) * barWidth);
  const progressBar = `${'#'.repeat(filled)}${'-'.repeat(barWidth - filled)}`;

  lines.push('========================================================================');
  lines.push('  PQC-for-Vibe | Post-Quantum & Vibe-Coding Cryptographic Audit Report  ');
  lines.push('========================================================================');
  lines.push(`Target Path      : ${report.scannedPath}`);
  lines.push(`Files Scanned    : ${report.filesScanned}`);
  lines.push(
    `Quantum Score    : ${report.quantumReadinessScore}/100 (Grade: ${report.grade}) [${progressBar}]`
  );
  lines.push(
    `Findings Summary : ${report.counts.critical} Critical | ${report.counts.high} High (Quantum-Vulnerable) | ${report.counts.safe} Quantum-Safe`
  );
  lines.push('------------------------------------------------------------------------');

  if (report.vulnerabilities.length === 0) {
    lines.push('STATUS: PASS - Zero quantum-vulnerable or insecure vibe-crypto patterns found.');
  } else {
    lines.push('ACTIONABLE VULNERABILITIES:');
    lines.push('');
    const seenRules = new Set<string>();
    for (const v of report.vulnerabilities) {
      const badge = v.severity === 'critical' ? '[CRITICAL]' : '[HIGH/PQC]';
      lines.push(`${badge} ${v.ruleId}: ${v.title}`);
      lines.push(`  Location : ${v.file}:${v.line}:${v.column}`);
      lines.push(`  Detected : ${v.matchedSnippet}`);
      lines.push(`  Risk     : ${v.description}`);
      if (!seenRules.has(v.ruleId) && v.replacementSnippet) {
        seenRules.add(v.ruleId);
        lines.push('  Fix with pqc-for-vibe:');
        for (const snippetLine of v.replacementSnippet.split('\n')) {
          lines.push(`    ${snippetLine}`);
        }
      }
      lines.push('');
    }
  }

  if (report.compliantAssets.length > 0) {
    lines.push('------------------------------------------------------------------------');
    lines.push(
      `VERIFIED QUANTUM-SAFE ASSETS (${report.compliantAssets.length} detections across codebase):`
    );
    const grouped = new Map<string, number>();
    for (const asset of report.compliantAssets) {
      grouped.set(asset.algorithmFamily, (grouped.get(asset.algorithmFamily) ?? 0) + 1);
    }
    for (const [family, count] of grouped.entries()) {
      lines.push(`  [SAFE] ${family} (${count}x)`);
    }
  }

  lines.push('========================================================================');
  return lines.join('\n');
}
