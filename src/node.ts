/**
 * Node.js-Specific Key Storage, AST Codebase Auditing & Protocol Config Validator Subpath
 * (`pqc-for-vibe/node`).
 *
 * Isolates all Node.js filesystem operations (`node:fs`, `node:path`) out of the root
 * Browser / Cloudflare Worker / Vercel Edge / Deno entry point (`pqc-for-vibe`).
 */

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import {
  validateProtocolConfigText,
  type ProtocolConfigKind,
  type ProtocolConfigValidationReport,
} from './audit/protocol-config.js';

export {
  ensureWorkspaceGitignoreSafety,
  FileKeyRingProvider,
  provisionZeroLeakKeyFile,
  resolveSafeWorkspacePath,
  writeAtomic0600File,
  type ProvisionZeroLeakKeysOptions,
  type ZeroLeakKeyWriteResult,
} from './keys/file-provider.js';

export {
  analyzeTypeScriptWithAst,
  hasTypeScriptCompiler,
  registerTypeScriptCompiler,
} from './audit/ast-ts.js';

export {
  computeQuantumReadinessScore,
  formatTerminalScorecard,
  scanCodebase,
  scanSourceText,
  type AuditFinding,
  type AuditSummaryReport,
  type ScanCodebaseOptions,
} from './audit/scanner.js';

export {
  detectProtocolConfigKind,
  validateProtocolConfigText,
  type ProtocolConfigIssue,
  type ProtocolConfigKind,
  type ProtocolConfigValidationReport,
} from './audit/protocol-config.js';

/**
 * Reads and validates a TLS 1.3 (`nginx.conf`, `openssl.cnf`, `Caddyfile`) or OpenSSH
 * (`sshd_config`, `ssh_config`) file on disk for hybrid post-quantum key-exchange readiness.
 */
export async function validateProtocolConfigFile(
  filePath: string,
  explicitKind?: ProtocolConfigKind
): Promise<ProtocolConfigValidationReport | null> {
  const resolved = path.resolve(filePath);
  const content = await readFile(resolved, 'utf8');
  return validateProtocolConfigText(content, filePath, explicitKind);
}
