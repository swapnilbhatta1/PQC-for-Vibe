import type * as tsTypes from 'typescript';
import {
  analyzeTypeScriptWithAst,
  hasTypeScriptCompiler,
  registerTypeScriptCompiler,
} from './ast-ts.js';
import {
  buildHndlMigrationReport,
  classifyFindingHndlRole,
  type CryptographicRole,
  type HndlExposureLevel,
  type HndlMigrationReport,
  type MigrationPriority,
  type MoscaParameters,
} from './hndl.js';
import {
  detectProtocolConfigKind,
  validateProtocolConfigText,
  type ProtocolConfigValidationReport,
} from './protocol-config.js';
import {
  AUDIT_RULES,
  type AuditRule,
  type AuditSeverity,
  type CryptoPrimitiveType,
  type MigrationStatus,
} from './rules.js';
import {
  analyzeMultiLanguageStructural,
  stripCommentsPreservingLines,
} from './structural-lang.js';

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
  '.cs',
  '.swift',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.env',
  '.conf',
  '.cnf',
]);

const SCANNABLE_BASENAMES = new Set([
  'nginx.conf',
  'openssl.cnf',
  'caddyfile',
  'sshd_config',
  'ssh_config',
]);

const IGNORED_FILENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lockb',
  'Cargo.lock',
  'go.sum',
  'cbom.json',
  'pqc-registry.v1.json',
  'local-regression.json',
  'golden-envelopes-v1.json',
]);

const JS_TS_EXT_SET = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']);
const STRUCTURAL_LANG_EXT_SET = new Set(['.py', '.go', '.rs', '.java', '.kt', '.php', '.dart', '.cs', '.swift']);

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
  /** Phase 3 HNDL & Mosca Migration Classifications */
  cryptoRole: CryptographicRole;
  hndlExposure: HndlExposureLevel;
  migrationPriority: MigrationPriority | null;
  estimatedWireSizeDeltaBytes: number;
  hndlRationale: string;
}

export type ReadinessGrade = 'N/A' | 'A+' | 'B' | 'C' | 'D' | 'F';

export interface AuditSummaryReport {
  scannedPath: string;
  scannedAtUtc: string;
  filesScanned: number;
  analysisEngine: 'ast+structural+protocol' | 'structural+protocol';
  quantumReadinessScore: number | null;
  skipped: { lineDirectives: number; unsupported: number; oversized: number; unreadable: number; ignored: number; binary: number; directories: number };
  grade: ReadinessGrade;
  counts: {
    critical: number;
    high: number;
    safe: number;
  };
  vulnerabilities: AuditFinding[];
  compliantAssets: AuditFinding[];
  allFindings: AuditFinding[];
  hndlReport: HndlMigrationReport;
  protocolReports: ProtocolConfigValidationReport[];
}

export interface ScanCodebaseOptions extends MoscaParameters {
  /** Maximum file size in bytes to scan (default: 2 MiB) */
  maxFileSizeBytes?: number;
}

// ---------------------------------------------------------------------------
// Zero-Dependency Runtime-Agnostic Path Helpers (0 bytes of node:path in dist/index.js!)
// ---------------------------------------------------------------------------

function normalizeSlashes(p: string): string {
  return p.replace(/\\/g, '/');
}

function getBasename(filePath: string): string {
  const norm = normalizeSlashes(filePath).replace(/\/+$/, '');
  const idx = norm.lastIndexOf('/');
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}

function getDirname(filePath: string): string {
  const norm = normalizeSlashes(filePath).replace(/\/+$/, '');
  const idx = norm.lastIndexOf('/');
  return idx >= 0 ? norm.slice(0, idx) || '/' : '.';
}

function getExtname(base: string): string {
  const idx = base.lastIndexOf('.');
  return idx > 0 ? base.slice(idx).toLowerCase() : '';
}

function joinPath(a: string, b: string): string {
  const sep = a.includes('\\') ? '\\' : '/';
  return `${a.replace(/[\\/]+$/, '')}${sep}${b.replace(/^[\\/]+/, '')}`;
}

function computeRelativePath(fromDir: string, toFile: string): string {
  const a = normalizeSlashes(fromDir).replace(/\/+$/, '');
  const b = normalizeSlashes(toFile);
  if (b.toLowerCase().startsWith(a.toLowerCase() + '/')) {
    return b.slice(a.length + 1);
  }
  return getBasename(toFile);
}

function isScannableFile(filePath: string): boolean {
  const base = getBasename(filePath);
  if (IGNORED_FILENAMES.has(base)) {
    return false;
  }
  if (SCANNABLE_BASENAMES.has(base.toLowerCase())) {
    return true;
  }
  if (base.startsWith('.env')) {
    return true;
  }
  return SCANNABLE_EXTENSIONS.has(getExtname(base));
}

function ruleMatchesExtension(rule: AuditRule, filePath: string): boolean {
  if (rule.extensions === '*') {
    return true;
  }
  const base = getBasename(filePath);
  const ext = base.startsWith('.env') ? '.env' : getExtname(base);
  return rule.extensions.includes(ext);
}

function toEnrichedFinding(
  rule: AuditRule,
  virtualFilePath: string,
  line: number,
  column: number,
  matchedSnippet: string,
  primitiveOverride?: CryptoPrimitiveType
): AuditFinding {
  const effectivePrimitive = primitiveOverride ?? rule.primitive;
  const normFile = normalizeSlashes(virtualFilePath);
  const hndl = classifyFindingHndlRole({
    ruleId: rule.id,
    severity: rule.severity,
    primitive: effectivePrimitive,
    matchedSnippet,
    file: normFile,
  });

  return {
    ruleId: rule.id,
    title: rule.title,
    severity: rule.severity,
    algorithmFamily: rule.algorithmFamily,
    primitive: effectivePrimitive,
    classicalSecurityBits: rule.classicalSecurityBits,
    nistQuantumSecurityCategory: rule.nistQuantumSecurityCategory,
    migrationStatus: rule.migrationStatus,
    ...(rule.oid !== undefined ? { oid: rule.oid } : {}),
    file: normFile,
    line,
    column,
    matchedSnippet: '[source redacted]',
    description: rule.description,
    replacementSnippet: rule.replacementSnippet,
    cryptoRole: hndl.cryptoRole,
    hndlExposure: hndl.hndlExposure,
    migrationPriority: hndl.migrationPriority,
    estimatedWireSizeDeltaBytes: hndl.estimatedWireSizeDeltaBytes,
    hndlRationale: hndl.rationale,
  };
}

/**
 * Scans an in-memory source file string using:
 * 1. TypeScript AST analysis on `.ts/.tsx/.js/.jsx/.mjs/.cjs` when `ts` compiler is loaded (or comment-stripped fallback in Edge/Browser).
 * 2. Comment-stripped, import-alias-aware structural analysis on Python, Go, Rust, Java, Kotlin, PHP, and Dart.
 * 3. Config/env secret scanning on `.env`, `.json`, `.yaml`, `.toml`.
 */
function hasIgnoreDirective(text: string): boolean {
  return /^\s*(?:\/\/|#|\/\*)\s*pqc-audit-ignore-file\b/.test(text);
}

export function scanSourceText(
  content: string,
  virtualFilePath: string,
  options: { tsCompiler?: typeof tsTypes } = {}
): AuditFinding[] {
  if (hasIgnoreDirective(content)) {
    return [];
  }

  const contentLines = content.split(/\r?\n/);
  const base = getBasename(virtualFilePath);
  const ext = base.startsWith('.env') ? '.env' : getExtname(base);

  // Path A: TypeScript / JavaScript AST Analyzer (comment-proof & alias-aware)
  if (JS_TS_EXT_SET.has(ext)) {
    const astMatches = analyzeTypeScriptWithAst(content, virtualFilePath, options.tsCompiler);
    if (astMatches !== null) {
      return astMatches.map((m) =>
        toEnrichedFinding(
          m.rule,
          virtualFilePath,
          m.line,
          m.column,
          contentLines[m.line - 1] ?? '',
          m.primitiveOverride
        )
      );
    }

    // Portable Browser/Edge fallback when `typescript` compiler isn't loaded: strip `//` & `/* ... */` comments first!
    const rawLines = content.split(/\r?\n/);
    const strippedLines = stripCommentsPreservingLines(content, 'c-family');
    return scanLinesWithRules(rawLines, strippedLines, virtualFilePath);
  }

  // Path B: Python, Go, Rust, Java, Kotlin, PHP, Dart Structural Comment-Stripped & Import-Aware Analyzer
  if (STRUCTURAL_LANG_EXT_SET.has(ext)) {
    const structMatches = analyzeMultiLanguageStructural(content, virtualFilePath);
    return structMatches.map((m) =>
      toEnrichedFinding(
        m.rule,
        virtualFilePath,
        m.line,
        m.column,
        contentLines[m.line - 1] ?? '',
        m.primitiveOverride
      )
    );
  }

  // Path C: Config / .env files
  const rawLines = content.split(/\r?\n/);
  const strippedLines = rawLines.map((l) => (l.trim().startsWith('#') ? '' : l));
  return scanLinesWithRules(rawLines, strippedLines, virtualFilePath);
}

function scanLinesWithRules(
  rawLines: readonly string[],
  cleanLines: readonly string[],
  virtualFilePath: string
): AuditFinding[] {
  const findings: AuditFinding[] = [];

  for (let lineIdx = 0; lineIdx < cleanLines.length; lineIdx++) {
    const line = cleanLines[lineIdx]!;
    const rawLine = rawLines[lineIdx] ?? '';
    const trimmed = line.trim();
    if (trimmed.length === 0 || /(?:\/\/|#|\/\*)\s*pqc-audit-ignore-line\b/.test(rawLine)) {
      continue;
    }

    for (const rule of AUDIT_RULES) {
      if (!ruleMatchesExtension(rule, virtualFilePath)) {
        continue;
      }

      const match = rule.pattern.exec(line);
      if (!match) {
        continue;
      }

      if (rule.nearbyWindowPattern) {
        const startWindow = Math.max(0, lineIdx - 2);
        const endWindow = Math.min(cleanLines.length - 1, lineIdx + 2);
        const windowText = cleanLines.slice(startWindow, endWindow + 1).join('\n');
        if (!rule.nearbyWindowPattern.test(windowText)) {
          continue;
        }
      }

      findings.push(
        toEnrichedFinding(
          rule,
          virtualFilePath,
          lineIdx + 1,
          match.index + 1,
          rawLine.trim().slice(0, 160)
        )
      );
    }
  }

  return findings;
}

export function computeQuantumReadinessScore(
  findings: readonly AuditFinding[], protocols: readonly ProtocolConfigValidationReport[] = []
): {
  score: number | null;
  grade: ReadinessGrade;
} {
  if (!findings.length && !protocols.length) return { score: null, grade: 'N/A' };
  let penalty = protocols.filter(p => !p.pqcReady).length * 12;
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

async function tryLoadNodeDependencies(): Promise<{
  fs: {
    readdir: (
      p: string,
      opts: { withFileTypes: true }
    ) => Promise<Array<{ name: string; isDirectory: () => boolean; isFile: () => boolean }>>;
    readFile: (p: string, enc: 'utf8') => Promise<string>;
    stat: (p: string) => Promise<{ isFile: () => boolean; isDirectory: () => boolean; size: number }>;
    realpath: (p: string) => Promise<string>;
  };
}> {
  // Opaque dynamic specifier keeps `dist/index.js` 100% free of static `node:fs` imports for Edge/Browser bundlers
  const fsSpecifier = ['node', 'fs/promises'].join(':');
  const fs = await import(fsSpecifier);

  if (!hasTypeScriptCompiler()) {
    try {
      const tsSpecifier = 'type' + 'script';
      const tsMod = await import(tsSpecifier);
      const resolvedTs = (tsMod.default ?? tsMod) as typeof tsTypes;
      if (typeof resolvedTs?.createSourceFile === 'function') {
        registerTypeScriptCompiler(resolvedTs);
      }
    } catch {
      // Optional peer/dev dependency: falls back cleanly to comment-stripped structural mode
    }
  }

  return { fs };
}

/**
 * Flow 5 (Upgraded Phase 3): Multi-Language AST + Structural + HNDL + Protocol Config Codebase Auditor.
 */
export async function scanCodebase(
  targetPath: string,
  options: ScanCodebaseOptions = {}
): Promise<AuditSummaryReport> {
  const { fs } = await tryLoadNodeDependencies();
  const resolvedRoot = await fs.realpath(targetPath).catch(() => targetPath);
  const maxFileSizeBytes = options.maxFileSizeBytes ?? 2 * 1024 * 1024;

  const rootStat = await fs.stat(resolvedRoot);
  const files: string[] = [];

  const skipped = { lineDirectives: 0, unsupported: 0, oversized: 0, unreadable: 0, ignored: 0, binary: 0, directories: 0 };
  let filesScanned = 0;
  if (rootStat.isFile()) {
    if (!isScannableFile(resolvedRoot)) skipped.unsupported++;
    else if (rootStat.size > maxFileSizeBytes) skipped.oversized++;
    else files.push(resolvedRoot);
  } else {
    async function walk(currentDir: string): Promise<void> {
      const entries = await fs.readdir(currentDir, { withFileTypes: true });
      entries.sort((a, b) => a.name.localeCompare(b.name));

      for (const entry of entries) {
        const fullPath = joinPath(currentDir, entry.name);
        if (entry.isDirectory()) {
          if (!IGNORED_DIRECTORIES.has(entry.name)) {
            await walk(fullPath);
          } else skipped.directories++;
        } else if (entry.isFile() && isScannableFile(fullPath)) {
          const fileStat = await fs.stat(fullPath);
          if (fileStat.size <= maxFileSizeBytes) {
            files.push(fullPath);
          } else skipped.oversized++;
        } else if (IGNORED_FILENAMES.has(entry.name)) skipped.ignored++;
        else skipped.unsupported++;
      }
    }
    await walk(resolvedRoot);
  }

  const baseDir = rootStat.isDirectory() ? resolvedRoot : getDirname(resolvedRoot);
  const allFindings: AuditFinding[] = [];
  const protocolReports: ProtocolConfigValidationReport[] = [];

  for (const filePath of files) {
    let text: string;
    try {
      text = await fs.readFile(filePath, 'utf8');
    } catch {
      skipped.unreadable++;
      continue;
    }
    if (text.includes('\u0000')) { skipped.binary++; continue; }
    if (hasIgnoreDirective(text)) { skipped.ignored++; continue; }
    skipped.lineDirectives += text.match(/(?:\/\/|#|\/\*)\s*pqc-audit-ignore-line\b/g)?.length ?? 0;
    filesScanned++;
    const relPath = computeRelativePath(baseDir, filePath);

    // Check TLS / OpenSSH protocol configuration readiness
    const protoKind = detectProtocolConfigKind(relPath, text);
    if (protoKind && protoKind !== 'node-tls') {
      const protoReport = validateProtocolConfigText(text, relPath, protoKind);
      if (protoReport) {
        protocolReports.push(protoReport);
      }
      continue;
    }

    if (protoKind === 'node-tls') {
      const protoReport = validateProtocolConfigText(text, relPath, 'node-tls');
      if (protoReport) {
        protocolReports.push(protoReport);
      }
    }

    const fileFindings = scanSourceText(text, relPath);
    allFindings.push(...fileFindings);
  }

  const vulnerabilities = allFindings.filter((f) => f.severity !== 'safe');
  const compliantAssets = allFindings.filter((f) => f.severity === 'safe');

  const criticalCount = vulnerabilities.filter((f) => f.severity === 'critical').length;
  const highCount = vulnerabilities.filter((f) => f.severity === 'high').length;
  const safeCount = compliantAssets.length;

  const { score, grade } = computeQuantumReadinessScore(allFindings, protocolReports);
  const hndlReport = buildHndlMigrationReport(allFindings, options);

  return {
    scannedPath: resolvedRoot,
    scannedAtUtc: new Date().toISOString(),
    filesScanned, skipped,
    analysisEngine: hasTypeScriptCompiler()
      ? 'ast+structural+protocol'
      : 'structural+protocol',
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
    hndlReport,
    protocolReports,
  };
}

/**
 * Formats a human-readable terminal scorecard including Quantum Readiness Score,
 * Mosca HNDL risk assessment, prioritized migration steps, and protocol configuration checks.
 */
export function formatTerminalScorecard(report: AuditSummaryReport): string {
  const lines: string[] = [];
  const barWidth = 30;
  const filled = Math.round(((report.quantumReadinessScore ?? 0) / 100) * barWidth);
  const progressBar = `${'#'.repeat(filled)}${'-'.repeat(barWidth - filled)}`;

  lines.push('========================================================================');
  lines.push('  PQC-for-Vibe | Post-Quantum, HNDL & Vibe-Coding Cryptographic Audit   ');
  lines.push('========================================================================');
  lines.push(`Target Path      : ${report.scannedPath}`);
  lines.push(`Analysis Engine  : ${report.analysisEngine} (${report.filesScanned} files scanned)`);
  lines.push(
    report.quantumReadinessScore === null ? 'Assessment: N/A (no recognized cryptographic evidence)' :
    `Pattern Score    : ${report.quantumReadinessScore}/100 (Grade: ${report.grade}) [${progressBar}]`
  );
  lines.push(
    `Findings Summary : ${report.counts.critical} Critical | ${report.counts.high} High (Quantum-Vulnerable) | ${report.counts.safe} recognized`
  );
  lines.push(`Skipped: ${JSON.stringify(report.skipped)}`);
  lines.push('Heuristic scan only. Matches cannot establish cryptographic security or compliance.');
  lines.push(`Mosca HNDL Check : ${report.hndlReport.mosca.summary}`);
  lines.push('------------------------------------------------------------------------');

  if (report.vulnerabilities.length === 0) {
    lines.push(report.protocolReports.some(p => !p.pqcReady) ? 'STATUS: PROTOCOL ACTION REQUIRED'
      : report.quantumReadinessScore === null ? 'STATUS: NOT ASSESSED' : 'STATUS: No flagged patterns in scanned files.');
  } else {
    lines.push('PRIORITIZED HNDL MIGRATION PLAN (Priority 1 -> 3):');
    for (const item of report.hndlReport.prioritizedPlan) {
      lines.push(
        `  [P${item.priority}] ${item.ruleId} (${item.cryptoRole} | +${item.estimatedWireSizeDeltaBytes}B wire delta | ${item.occurrences}x)`
      );
      lines.push(`       Locations : ${item.locations.join(', ')}`);
      lines.push(`       Why       : ${item.rationale}`);
    }
    lines.push('');
    lines.push('DETAILED FINDINGS:');
    lines.push('');
    const seenRules = new Set<string>();
    for (const v of report.vulnerabilities) {
      const badge = v.severity === 'critical' ? '[CRITICAL]' : '[HIGH/PQC]';
      lines.push(`${badge} ${v.ruleId}: ${v.title} (Role: ${v.cryptoRole})`);
      lines.push(`  Location : ${v.file}:${v.line}:${v.column}`);
      lines.push(`  Detected : ${v.matchedSnippet}`);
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

  if (report.protocolReports.length > 0) {
    lines.push('------------------------------------------------------------------------');
    lines.push(`PROTOCOL PQC READINESS (${report.protocolReports.length} config files):`);
    for (const pr of report.protocolReports) {
      lines.push(
        `  [${pr.pqcReady ? 'READY' : 'ACTION NEEDED'}] ${pr.file} (${pr.kind}) | Hybrid Groups: ${
          pr.hybridGroupsDetected.join(', ') || 'none'
        }`
      );
      for (const iss of pr.issues) {
        lines.push(`    - [${iss.severity.toUpperCase()}] Line ${iss.line}: ${iss.title}`);
      }
    }
  }

  if (report.compliantAssets.length > 0) {
    lines.push('------------------------------------------------------------------------');
    lines.push(
      `RECOGNIZED ALGORITHM PATTERNS (${report.compliantAssets.length} detections across codebase):`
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
