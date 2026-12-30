import type * as tsTypes from 'typescript';
import { AUDIT_RULES, type AuditRule } from './rules.js';

type TypeScriptCompilerLike = typeof tsTypes;

let registeredTsCompiler: TypeScriptCompilerLike | null = null;

/**
 * Registers the TypeScript compiler API (`ts`) so `analyzeTypeScriptAst` can run full
 * semantic/syntactic AST traversal without bundling `typescript` into Browser/Edge builds.
 */
export function registerTypeScriptCompiler(tsModule: TypeScriptCompilerLike): void {
  registeredTsCompiler = tsModule;
}

export function hasTypeScriptCompiler(): boolean {
  return registeredTsCompiler !== null;
}

export interface RawAstMatch {
  rule: AuditRule;
  line: number;
  column: number;
  matchedSnippet: string;
  primitiveOverride?: AuditRule['primitive'];
}

const RULE_BY_ID = new Map<string, AuditRule>(AUDIT_RULES.map((r) => [r.id, r]));

function getRule(id: string): AuditRule {
  return RULE_BY_ID.get(id)!;
}

const LEGACY_ASYM_PACKAGES = new Set([
  'node-rsa',
  'elliptic',
  'secp256k1',
  'jsencrypt',
  'tweetnacl',
]);

const DRAFT_PQC_PACKAGES = new Set([
  'crystals-kyber',
  'crystals-kyber-js',
  'kyber-crystals',
  'pqc-kyber',
  'dilithium-crystals',
  'sphincs-legacy',
]);

const CLASSICAL_JWT_ALGS = new Set([
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES256K',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
  'EdDSA',
]);

const WEBCRYPTO_VULN_ALGS = new Map<string, 'pke' | 'signature' | 'key-agree'>([
  ['RSA-OAEP', 'pke'],
  ['RSASSA-PKCS1-V1_5', 'signature'],
  ['RSA-PSS', 'signature'],
  ['ECDSA', 'signature'],
  ['ECDH', 'key-agree'],
]);

const NODE_KEYGEN_ALGS = new Map<string, 'pke' | 'signature' | 'key-agree'>([
  ['rsa', 'pke'],
  ['rsa-pss', 'signature'],
  ['ec', 'signature'],
  ['dsa', 'signature'],
  ['dh', 'key-agree'],
  ['x25519', 'key-agree'],
  ['ed25519', 'signature'],
]);

const SECURITY_IDENTIFIER_REGEX =
  /(?:(?<=^|[^A-Za-z0-9])(?:[Tt]oken|[Ss]ecret|[Kk]ey|[Nn]once|[Oo]tp|[Ss]alt|[Ii]v|[Ss]ession|[Aa]uth|[Ll]icense|[Cc]oupon|[Vv]oucher|[Pp]assword|[Ii]d)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=^|[^A-Za-z0-9])(?:TOKEN|SECRET|KEY|NONCE|OTP|SALT|IV|SESSION|AUTH|LICENSE|COUPON|VOUCHER|PASSWORD|ID)(?=$|[^A-Za-z0-9])|(?<=[a-z0-9])(?:Token|Secret|Key|Nonce|Otp|Salt|Iv|Session|Auth|License|Coupon|Voucher|Password|Id)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=[a-z0-9])(?:TOKEN|SECRET|KEY|NONCE|OTP|SALT|IV|SESSION|AUTH|LICENSE|COUPON|VOUCHER|PASSWORD|ID)(?=$|[^A-Za-z0-9]))/;

const PASSWORD_IDENTIFIER_REGEX =
  /(?:(?<=^|[^A-Za-z0-9])(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Pp]assphrase|[Pp]in|[Cc]redential)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=^|[^A-Za-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL)(?=$|[^A-Za-z0-9])|(?<=[a-z0-9])(?:Password|Passwd|Pwd|Passphrase|Pin|Credential)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=[a-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL)(?=$|[^A-Za-z0-9]))/;

const PEM_PRIVATE_KEY_REGEX =
  /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|)?PRIVATE\s+KEY-----/;

const PUBLIC_SECRET_ENV_REGEX =
  /\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SIGNING_KEY|MASTER_KEY|WEBHOOK_KEY)[A-Z0-9_]*\b/;

/**
 * Comment-proof, alias-aware TypeScript / JavaScript AST cryptographic analyzer.
 *
 * Eliminates false positives in comments and prose strings while catching aliased imports
 * (`import { generateKeyPairSync as gen } from 'node:crypto'; gen('rsa')`), namespace calls
 * (`new jose.SignJWT(...).setProtectedHeader({ alg: 'RS256' })`), and WebCrypto object parameters.
 */
export function analyzeTypeScriptWithAst(
  sourceText: string,
  virtualFilePath: string,
  tsOverride?: TypeScriptCompilerLike
): RawAstMatch[] | null {
  const ts = tsOverride ?? registeredTsCompiler;
  if (!ts) {
    return null;
  }

  const lines = sourceText.split(/\r?\n/);
  const isTsx = virtualFilePath.endsWith('.tsx') || virtualFilePath.endsWith('.jsx');
  const sf = ts.createSourceFile(
    virtualFilePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    isTsx ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  );

  const matches: RawAstMatch[] = [];
  const dedup = new Set<string>();

  // Track local alias -> canonical target ("module::exportName" or "module::*")
  const symbolTable = new Map<string, { mod: string; exported: string }>();

  function record(
    rule: AuditRule,
    node: tsTypes.Node,
    primitiveOverride?: AuditRule['primitive']
  ): void {
    const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    const lineNum = pos.line + 1;
    const colNum = pos.character + 1;
    const rawLine = lines[pos.line] ?? '';
    if (/(?:\/\/|#|\/\*)\s*pqc-audit-ignore-line\b/.test(rawLine)) {
      return;
    }
    const key = `${rule.id}:${lineNum}:${colNum}`;
    if (dedup.has(key)) {
      return;
    }
    dedup.add(key);
    matches.push({
      rule,
      line: lineNum,
      column: colNum,
      matchedSnippet: '[source redacted]',
      ...(primitiveOverride !== undefined ? { primitiveOverride } : {}),
    });
  }

  // Only resolve preceding, block-local const strings. Never execute source.
  const literals = new WeakMap<tsTypes.Node, Map<string, string | null>>();
  function getStringLiteralValue(node: tsTypes.Node | undefined): string | null {
    if (!node) return null;
    if (ts!.isIdentifier(node)) {
      for (let scope: tsTypes.Node | undefined = node.parent; scope; scope = scope.parent) {
        const table = literals.get(scope);
        if (table?.has(node.text)) return table.get(node.text) ?? null;
      }
    }
    if (ts!.isParenthesizedExpression(node) || ts!.isAsExpression(node)) return getStringLiteralValue(node.expression);
    if (ts!.isStringLiteral(node) || ts!.isNoSubstitutionTemplateLiteral(node)) {
      return node.text;
    }
    return null;
  }

  function inspectModuleSpecifier(modName: string, node: tsTypes.Node): void {
    const cleanMod = modName.replace(/^node:/, '');
    if (DRAFT_PQC_PACKAGES.has(cleanMod)) {
      record(getRule('PQC-HIGH-005'), node, 'kem');
    } else if (LEGACY_ASYM_PACKAGES.has(cleanMod)) {
      const prim = cleanMod === 'tweetnacl' ? 'key-agree' : 'pke';
      record(getRule('PQC-HIGH-003'), node, prim);
    } else if (cleanMod === 'pqc-for-vibe' || cleanMod.startsWith('@noble/post-quantum')) {
      // Safe imports tracked at symbol usage below
    }
  }

  function inspectAlgPropertyObject(obj: tsTypes.ObjectLiteralExpression): void {
    for (const prop of obj.properties) {
      if (ts!.isShorthandPropertyAssignment(prop) && ['alg', 'algorithm'].includes(prop.name.text)) {
        const value = getStringLiteralValue(prop.name);
        if (value?.toLowerCase() === 'none') record(getRule('PQC-CRIT-004'), prop);
        else if (value && CLASSICAL_JWT_ALGS.has(value)) record(getRule('PQC-HIGH-002'), prop);
      }
      if (!ts!.isPropertyAssignment(prop)) continue;
      const propName =
        ts!.isIdentifier(prop.name) || ts!.isStringLiteral(prop.name) ? prop.name.text : '';

      if (propName === 'alg' || propName === 'algorithm') {
        const val = getStringLiteralValue(prop.initializer);
        if (!val) continue;
        if (val.toLowerCase() === 'none') {
          record(getRule('PQC-CRIT-004'), prop);
        } else if (CLASSICAL_JWT_ALGS.has(val)) {
          record(getRule('PQC-HIGH-002'), prop, 'signature');
        }
      } else if (propName === 'algorithms' && ts!.isArrayLiteralExpression(prop.initializer)) {
        for (const elem of prop.initializer.elements) {
          const val = getStringLiteralValue(elem);
          if (!val) continue;
          if (val.toLowerCase() === 'none') {
            record(getRule('PQC-CRIT-004'), elem);
          } else if (CLASSICAL_JWT_ALGS.has(val)) {
            record(getRule('PQC-HIGH-002'), elem, 'signature');
          }
        }
      } else if (propName === 'name') {
        const val = getStringLiteralValue(prop.initializer);
        if (!val) continue;
        const upper = val.toUpperCase();
        if (upper === 'AES-GCM' || upper === 'CHACHA20-POLY1305') {
          record(getRule('PQC-SAFE-004'), prop);
        } else if (WEBCRYPTO_VULN_ALGS.has(upper)) {
          record(getRule('PQC-HIGH-001'), prop, WEBCRYPTO_VULN_ALGS.get(upper));
        }
      }
    }
  }

  function enclosingSecurityContext(node: tsTypes.Node): string {
    let cur: tsTypes.Node | undefined = node.parent;
    let depth = 0;
    const names: string[] = [];
    while (cur && depth < 5) {
      if (ts!.isVariableDeclaration(cur) && ts!.isIdentifier(cur.name)) {
        names.push(cur.name.text);
      } else if (ts!.isFunctionDeclaration(cur) && cur.name) {
        names.push(cur.name.text);
      } else if (ts!.isPropertyAssignment(cur) && ts!.isIdentifier(cur.name)) {
        names.push(cur.name.text);
      } else if (ts!.isParameter(cur) && ts!.isIdentifier(cur.name)) {
        names.push(cur.name.text);
      }
      cur = cur.parent;
      depth += 1;
    }
    return names.join(' ');
  }

  function isStaticIvArgument(arg: tsTypes.Expression | undefined): boolean {
    if (!arg) return false;
    if (getStringLiteralValue(arg) !== null) {
      return true;
    }
    if (
      ts!.isCallExpression(arg) &&
      ts!.isPropertyAccessExpression(arg.expression) &&
      ts!.isIdentifier(arg.expression.expression) &&
      arg.expression.expression.text === 'Buffer' &&
      (arg.expression.name.text === 'from' || arg.expression.name.text === 'alloc')
    ) {
      const first = arg.arguments[0];
      if (getStringLiteralValue(first) !== null || (first && ts!.isNumericLiteral(first))) {
        return true;
      }
    }
    if (
      ts!.isNewExpression(arg) &&
      ts!.isIdentifier(arg.expression) &&
      arg.expression.text === 'Uint8Array' &&
      arg.arguments?.[0] &&
      (ts!.isNumericLiteral(arg.arguments[0]) || ts!.isArrayLiteralExpression(arg.arguments[0]))
    ) {
      return true;
    }
    return false;
  }

  function visit(node: tsTypes.Node): void {
    if (ts!.isVariableDeclaration(node) && ts!.isIdentifier(node.name)) {
      const scope = node.parent.parent?.parent ?? sf;
      const table = literals.get(scope) ?? new Map<string, string | null>();
      const value = node.parent.flags & ts!.NodeFlags.Const ? getStringLiteralValue(node.initializer) : null;
      table.set(node.name.text, value);
      literals.set(scope, table);
    }
    // 1. Track ES Imports & Aliases
    if (ts!.isImportDeclaration(node)) {
      const modName = getStringLiteralValue(node.moduleSpecifier);
      if (modName) {
        inspectModuleSpecifier(modName, node);
        const cleanMod = modName.replace(/^node:/, '');
        const clause = node.importClause;
        if (clause?.name) {
          symbolTable.set(clause.name.text, { mod: cleanMod, exported: 'default' });
        }
        if (clause?.namedBindings) {
          if (ts!.isNamespaceImport(clause.namedBindings)) {
            symbolTable.set(clause.namedBindings.name.text, { mod: cleanMod, exported: '*' });
          } else if (ts!.isNamedImports(clause.namedBindings)) {
            for (const el of clause.namedBindings.elements) {
              const exported = el.propertyName ? el.propertyName.text : el.name.text;
              symbolTable.set(el.name.text, { mod: cleanMod, exported });
              if (
                exported === 'pqcVault' ||
                exported === 'pqcStream' ||
                exported.startsWith('ml_kem')
              ) {
                record(getRule('PQC-SAFE-001'), el);
              } else if (
                exported === 'pqcSign' ||
                exported === 'pqcToken' ||
                exported === 'pqcWebhook' ||
                exported === 'pqcLicense' ||
                exported.startsWith('ml_dsa')
              ) {
                record(getRule('PQC-SAFE-002'), el);
              } else if (
                exported === 'pqcArchivalSign' ||
                exported.startsWith('slh_dsa')
              ) {
                record(getRule('PQC-SAFE-003'), el);
              } else if (
                exported === 'pqcPassphraseVault' ||
                exported.startsWith('argon2id')
              ) {
                record(getRule('PQC-SAFE-005'), el);
              }
            }
          }
        }
      }
    }

    // 2. Track CommonJS require() & Dynamic import()
    if (ts!.isCallExpression(node)) {
      const expr = node.expression;
      const isRequire = ts!.isIdentifier(expr) && expr.text === 'require';
      const isDynamicImport = expr.kind === ts!.SyntaxKind.ImportKeyword;
      if ((isRequire || isDynamicImport) && node.arguments.length === 1) {
        const modName = getStringLiteralValue(node.arguments[0]);
        if (modName) {
          inspectModuleSpecifier(modName, node);
          const cleanMod = modName.replace(/^node:/, '');
          if (ts!.isVariableDeclaration(node.parent) && ts!.isIdentifier(node.parent.name)) {
            symbolTable.set(node.parent.name.text, { mod: cleanMod, exported: '*' });
          }
        }
      }
    }

    // 3. Hardcoded PEM Private Keys in String / Template Literals
    if (
      ts!.isStringLiteral(node) ||
      ts!.isNoSubstitutionTemplateLiteral(node) ||
      ts!.isTemplateExpression(node)
    ) {
      const rawText = node.getText(sf);
      if (PEM_PRIVATE_KEY_REGEX.test(rawText)) {
        record(getRule('PQC-CRIT-001'), node);
      }
    }

    // 4. Client-Exposed NEXT_PUBLIC_ / VITE_ / EXPO_PUBLIC_ Secret Env Vars
    if (ts!.isIdentifier(node) && PUBLIC_SECRET_ENV_REGEX.test(node.text)) {
      record(getRule('PQC-CRIT-002'), node);
    }

    // 5. Object Literals (JWT alg: 'none', RS256/ES256, WebCrypto algorithm objects)
    if (ts!.isObjectLiteralExpression(node)) {
      inspectAlgPropertyObject(node);
    }

    if (ts!.isCallExpression(node) || ts!.isNewExpression(node)) {
      const expr = node.expression;
      const base = ts!.isCallExpression(node) && ts!.isPropertyAccessExpression(expr)
        ? expr.expression : expr;
      const alias = ts!.isIdentifier(base) ? symbolTable.get(base.text) : undefined;
      if ((alias?.mod === 'ethers' && alias.exported === 'Wallet') ||
          /^(?:ethers\.)?Wallet$/.test(base.getText(sf)) &&
          (ts!.isNewExpression(node) || /\.(?:createRandom|fromPhrase|fromEncryptedJson)$/.test(expr.getText(sf)))) {
        record(getRule('PQC-HIGH-006'), node, 'signature');
      }
    }

    // 6. New Expressions (e.g., new NodeRSA(), new jose.SignJWT())
    if (ts!.isNewExpression(node)) {
      if (ts!.isIdentifier(node.expression)) {
        const sym = symbolTable.get(node.expression.text);
        if (node.expression.text === 'NodeRSA' || sym?.mod === 'node-rsa') {
          record(getRule('PQC-HIGH-003'), node, 'pke');
        }
      }
    }

    // 7. Call Expressions (aliased crypto calls, Math.random, WebCrypto subtle, TweetNaCl, Safe PQC)
    if (ts!.isCallExpression(node)) {
      const callee = node.expression;
      let resolvedFnName = '';
      let resolvedReceiver = '';
      let resolvedModule = '';

      if (ts!.isIdentifier(callee)) {
        const sym = symbolTable.get(callee.text);
        resolvedFnName = sym ? sym.exported : callee.text;
        resolvedModule = sym?.mod ?? '';
      } else if (ts!.isPropertyAccessExpression(callee)) {
        resolvedFnName = callee.name.text;
        if (ts!.isIdentifier(callee.expression)) {
          const sym = symbolTable.get(callee.expression.text);
          resolvedReceiver = callee.expression.text;
          resolvedModule = sym?.mod ?? '';
        } else if (ts!.isPropertyAccessExpression(callee.expression)) {
          resolvedReceiver = callee.expression.name.text;
        }
      }

      // 7a. Math.random() near security-sensitive variable/function context
      if (resolvedReceiver === 'Math' && resolvedFnName === 'random') {
        const ctxNames = enclosingSecurityContext(node);
        const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        const windowLines = lines
          .slice(Math.max(0, pos.line - 2), Math.min(lines.length, pos.line + 3))
          .join(' ');
        if (
          SECURITY_IDENTIFIER_REGEX.test(ctxNames) ||
          SECURITY_IDENTIFIER_REGEX.test(windowLines)
        ) {
          record(getRule('PQC-CRIT-003'), node);
        }
      }

      if (resolvedFnName === 'createECDH') record(getRule('PQC-HIGH-001'), node, 'key-agree');

      // 7b. Node crypto.generateKeyPair / generateKeyPairSync (including aliased imports!)
      if (
        resolvedFnName === 'generateKeyPair' ||
        resolvedFnName === 'generateKeyPairSync'
      ) {
        const algLit = getStringLiteralValue(node.arguments[0])?.toLowerCase();
        if (algLit && NODE_KEYGEN_ALGS.has(algLit)) {
          record(getRule('PQC-HIGH-001'), node, NODE_KEYGEN_ALGS.get(algLit));
        }
      }

      // 7c. WebCrypto subtle.generateKey({ name: 'RSA-OAEP' | 'ECDSA' | 'ECDH' })
      if (
        (resolvedReceiver === 'subtle' || resolvedModule === 'crypto') &&
        resolvedFnName === 'generateKey'
      ) {
        const firstArg = node.arguments[0];
        const strName = getStringLiteralValue(firstArg)?.toUpperCase();
        if (strName && WEBCRYPTO_VULN_ALGS.has(strName)) {
          record(getRule('PQC-HIGH-001'), node, WEBCRYPTO_VULN_ALGS.get(strName));
        }
      }

      // 7d. createCipheriv -> AES-ECB & Static IV detection + Safe AES-256-GCM detection
      if (resolvedFnName === 'createCipheriv' || resolvedFnName === 'createDecipheriv') {
        const cipherAlg = getStringLiteralValue(node.arguments[0])?.toLowerCase() ?? '';
        if (cipherAlg.includes('-ecb')) {
          record(getRule('PQC-CRIT-005'), node);
        } else if (cipherAlg === 'aes-256-gcm' || cipherAlg === 'chacha20-poly1305') {
          record(getRule('PQC-SAFE-004'), node);
        }
        if (resolvedFnName === 'createCipheriv' && isStaticIvArgument(node.arguments[2])) {
          record(getRule('PQC-CRIT-006'), node);
        }
      }

      // 7e. Broken MD5 / SHA-1 password hashing
      if (resolvedFnName === 'createHash') {
        const hashAlg = getStringLiteralValue(node.arguments[0])?.toLowerCase();
        if (hashAlg === 'md5' || hashAlg === 'sha1') {
          const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
          const windowLines = lines
            .slice(Math.max(0, pos.line - 2), Math.min(lines.length, pos.line + 3))
            .join(' ');
          if (
            PASSWORD_IDENTIFIER_REGEX.test(enclosingSecurityContext(node)) ||
            PASSWORD_IDENTIFIER_REGEX.test(windowLines)
          ) {
            record(getRule('PQC-CRIT-007'), node);
          }
        }
      }

      // 7f. TweetNaCl standalone box/sign
      if (
        (resolvedReceiver === 'tweetnacl' ||
          resolvedReceiver === 'nacl' ||
          resolvedModule === 'tweetnacl') &&
        (resolvedFnName === 'box' || resolvedFnName === 'sign')
      ) {
        record(
          getRule('PQC-HIGH-003'),
          node,
          resolvedFnName === 'box' ? 'key-agree' : 'signature'
        );
      }

      // 7g. Safe Standardized PQC & Symmetric Assets for CycloneDX CBOM Inventory
      if (
        resolvedReceiver === 'pqcVault' ||
        resolvedReceiver === 'pqcStream' ||
        resolvedReceiver === 'ml_kem768_x25519' ||
        resolvedReceiver === 'ml_kem768' ||
        resolvedReceiver === 'coreKem' ||
        resolvedFnName === 'encryptVault' ||
        resolvedFnName === 'generateEncryptionKeyPair'
      ) {
        record(getRule('PQC-SAFE-001'), node);
      } else if (
        resolvedReceiver === 'pqcSign' ||
        resolvedReceiver === 'pqcToken' ||
        resolvedReceiver === 'pqcWebhook' ||
        resolvedReceiver === 'pqcLicense' ||
        resolvedReceiver === 'ml_dsa65' ||
        resolvedReceiver === 'coreDsa' ||
        resolvedFnName === 'hybridSign' ||
        resolvedFnName === 'issueToken'
      ) {
        record(getRule('PQC-SAFE-002'), node);
      } else if (
        resolvedReceiver === 'pqcArchivalSign' ||
        resolvedReceiver === 'slh_dsa_sha2_128s' ||
        resolvedReceiver === 'coreSlhDsa' ||
        resolvedFnName === 'signArchivalDocument'
      ) {
        record(getRule('PQC-SAFE-003'), node);
      } else if (
        resolvedReceiver === 'pqcPassphraseVault' ||
        resolvedFnName === 'argon2id' ||
        resolvedFnName === 'argon2idAsync'
      ) {
        record(getRule('PQC-SAFE-005'), node);
      }
    }

    ts!.forEachChild(node, visit);
  }

  visit(sf);
  return matches;
}
