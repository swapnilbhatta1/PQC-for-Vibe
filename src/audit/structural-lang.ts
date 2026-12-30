import { AUDIT_RULES, type AuditRule } from './rules.js';

export interface StructuralLangMatch {
  rule: AuditRule;
  line: number;
  column: number;
  matchedSnippet: string;
  primitiveOverride?: AuditRule['primitive'];
}

const RULE_BY_ID = new Map<string, AuditRule>(AUDIT_RULES.map((r) => [r.id, r]));
const getRule = (id: string): AuditRule => RULE_BY_ID.get(id)!;

/**
 * Strips single-line (`//`, `#`) and multi-line (`/* ... *\/`, Python `"""..."""` docstrings)
 * comments while preserving exact line numbers and column offsets so line reporting stays 100% accurate.
 */
export function stripCommentsPreservingLines(
  sourceText: string,
  language: 'python' | 'c-family'
): string[] {
  const outChars: string[] = [];
  const len = sourceText.length;
  let i = 0;

  while (i < len) {
    const ch = sourceText[i]!;
    const next = sourceText[i + 1];
    const next2 = sourceText[i + 2];

    // Preserve string literals so comment markers inside quotes (e.g. URLs) are not stripped
    if (ch === '"' || ch === "'") {
      // Check Python triple-quoted docstrings (`"""..."""` or `'''...'''`)
      if (language === 'python' && next === ch && next2 === ch) {
        // Only strip standalone docstring statements (preceded on current line by whitespace);
        // keep assigned triple-quoted strings (`key = """-----BEGIN PRIVATE KEY-----..."""`) intact!
        let lineStart = i - 1;
        while (lineStart >= 0 && sourceText[lineStart] !== '\n') {
          lineStart -= 1;
        }
        const prefixOnLine = sourceText.slice(lineStart + 1, i).trim();
        const isStandaloneDocstring = prefixOnLine.length === 0;

        const quoteChar = ch;
        if (isStandaloneDocstring) {
          outChars.push(' ', ' ', ' ');
          i += 3;
          while (
            i < len &&
            !(
              sourceText[i] === quoteChar &&
              sourceText[i + 1] === quoteChar &&
              sourceText[i + 2] === quoteChar
            )
          ) {
            outChars.push(sourceText[i] === '\n' ? '\n' : ' ');
            i += 1;
          }
          if (i < len) {
            outChars.push(' ', ' ', ' ');
            i += 3;
          }
          continue;
        }
      }

      const quote = ch;
      outChars.push(ch);
      i += 1;
      while (i < len && sourceText[i] !== quote && sourceText[i] !== '\n') {
        if (sourceText[i] === '\\' && i + 1 < len) {
          outChars.push(sourceText[i]!, sourceText[i + 1]!);
          i += 2;
        } else {
          outChars.push(sourceText[i]!);
          i += 1;
        }
      }
      if (i < len) {
        outChars.push(sourceText[i]!);
        i += 1;
      }
      continue;
    }

    // Python `#` line comments
    if (language === 'python' && ch === '#') {
      while (i < len && sourceText[i] !== '\n') {
        outChars.push(' ');
        i += 1;
      }
      continue;
    }

    // C-family (`Go`, `Rust`, `Java`, `Kotlin`, `PHP`, `Dart`, `JS/TS`) `//` and `/* ... */` comments
    if (language === 'c-family' && ch === '/' && next === '/') {
      while (i < len && sourceText[i] !== '\n') {
        outChars.push(' ');
        i += 1;
      }
      continue;
    }

    if (language === 'c-family' && ch === '/' && next === '*') {
      outChars.push(' ', ' ');
      i += 2;
      while (i < len && !(sourceText[i] === '*' && sourceText[i + 1] === '/')) {
        outChars.push(sourceText[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      if (i < len) {
        outChars.push(' ', ' ');
        i += 2;
      }
      continue;
    }

    outChars.push(ch);
    i += 1;
  }

  return outChars.join('').split(/\r?\n/);
}

interface ImportAliasEntry {
  canonicalModule: string;
  symbol: string;
}

/**
 * Comment-immune, import-alias-aware structural analyzer for Python, Go, Rust, Java, Kotlin, PHP, and Dart.
 */
export function analyzeMultiLanguageStructural(
  sourceText: string,
  virtualFilePath: string
): StructuralLangMatch[] {
  const lowerPath = virtualFilePath.toLowerCase();
  const isPython = lowerPath.endsWith('.py');
  const rawLines = sourceText.split(/\r?\n/);
  const cleanLines = stripCommentsPreservingLines(
    sourceText,
    isPython ? 'python' : 'c-family'
  );

  const matches: StructuralLangMatch[] = [];
  const dedup = new Set<string>();
  const aliases = new Map<string, ImportAliasEntry>();

  function emit(
    ruleId: string,
    lineIdx: number,
    colIdx: number,
    primitiveOverride?: AuditRule['primitive']
  ): void {
    const rawLine = rawLines[lineIdx] ?? '';
    if (/(?:\/\/|#|\/\*)\s*pqc-audit-ignore-line\b/.test(rawLine)) {
      return;
    }
    const key = `${ruleId}:${lineIdx + 1}`;
    if (dedup.has(key)) {
      return;
    }
    dedup.add(key);
    matches.push({
      rule: getRule(ruleId),
      line: lineIdx + 1,
      column: Math.max(1, colIdx + 1),
      matchedSnippet: '[source redacted]',
      ...(primitiveOverride !== undefined ? { primitiveOverride } : {}),
    });
  }

  // Pass 1: Collect import declarations & local symbol aliases
  for (let i = 0; i < cleanLines.length; i++) {
    const line = cleanLines[i]!;
    const trimmed = line.trim();
    if (!trimmed) continue;

    if (isPython) {
      // e.g. `from cryptography.hazmat.primitives.asymmetric import rsa as py_rsa, ec`
      const fromMatch = /^from\s+([A-Za-z0-9_.]+)\s+import\s+(.+)$/.exec(trimmed);
      if (fromMatch) {
        const mod = fromMatch[1]!;
        const importedList = fromMatch[2]!.split(',');
        for (const item of importedList) {
          const parts = item.trim().split(/\s+as\s+/);
          const sym = parts[0]?.trim() ?? '';
          const local = (parts[1] ?? parts[0])?.trim() ?? '';
          if (local) {
            aliases.set(local, { canonicalModule: mod, symbol: sym });
          }
        }
      }
      // e.g. `import rsa as legacy_rsa`
      const impMatch = /^import\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z0-9_]+))?$/.exec(trimmed);
      if (impMatch) {
        const mod = impMatch[1]!;
        const local = impMatch[2] ?? mod;
        aliases.set(local, { canonicalModule: mod, symbol: '*' });
      }
    } else if (lowerPath.endsWith('.go')) {
      // Go import `"crypto/rsa"` or `myrsa "crypto/rsa"`
      const goImp = /^(?:([A-Za-z0-9_]+)\s+)?["'](crypto\/(?:rsa|ecdsa|ecdh|dsa))["']$/.exec(
        trimmed
      );
      if (goImp) {
        const mod = goImp[2]!;
        const defaultName = mod.split('/')[1]!;
        const local = goImp[1] ?? defaultName;
        aliases.set(local, { canonicalModule: mod, symbol: '*' });
        const prim =
          mod === 'crypto/rsa' ? 'pke' : mod === 'crypto/ecdh' ? 'key-agree' : 'signature';
        emit('PQC-HIGH-004', i, line.indexOf(mod), prim);
      }
    } else if (lowerPath.endsWith('.rs')) {
      // Rust `use rsa::RsaPrivateKey;` / `use p256::ecdsa::SigningKey;` / `use ed25519_dalek::...;`
      const rustUse =
        /\buse\s+(rsa|p256|k256|ed25519_dalek|x25519_dalek|ring::signature)(?:::[A-Za-z0-9_{},\s*]+)?/.exec(
          line
        );
      if (rustUse) {
        const crate = rustUse[1]!;
        const prim =
          crate === 'rsa'
            ? 'pke'
            : crate === 'x25519_dalek'
              ? 'key-agree'
              : 'signature';
        emit('PQC-HIGH-004', i, rustUse.index, prim);
      }
    }
  }

  // Pass 2: Structural usage analysis on comment-stripped lines
  for (let i = 0; i < cleanLines.length; i++) {
    const line = cleanLines[i]!;
    if (!line.trim()) continue;

    // Universal checks across all languages (PEM keys, exposed client env secrets, ECB mode, Classical JWT algs)
    const pemMatch =
      /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|)?PRIVATE\s+KEY-----/.exec(
        line
      );
    if (pemMatch) {
      emit('PQC-CRIT-001', i, pemMatch.index);
    }

    const envMatch =
      /\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SIGNING_KEY|MASTER_KEY|WEBHOOK_KEY)[A-Z0-9_]*\b/.exec(
        line
      );
    if (envMatch) {
      emit('PQC-CRIT-002', i, envMatch.index);
    }

    const algNoneMatch =
      /(?:\balg\b|["']alg["']|\balgorithm\b|\balgorithms\b)\s*[:=]\s*(?:\[\s*)?["']none["']/i.exec(
        line
      );
    if (algNoneMatch) {
      emit('PQC-CRIT-004', i, algNoneMatch.index);
    }

    const ecbMatch =
      /\b(?:AES\/ECB\/|MODE_ECB|modes\.ECB\s*\(|NewECBEncrypter|aes-(?:128|192|256)-ecb)\b/i.exec(
        line
      );
    if (ecbMatch) {
      emit('PQC-CRIT-005', i, ecbMatch.index);
    }

    const jwtMatch =
      /(?:["'](?:RS256|RS384|RS512|ES256|ES256K|ES384|ES512|PS256|PS384|PS512|EdDSA)["']|SigningMethod(?:RS|ES|PS)(?:256|384|512)|SignatureAlgorithm\.(?:RS|ES|PS)(?:256|384|512))/.exec(
        line
      );
    if (jwtMatch) {
      emit('PQC-HIGH-002', i, jwtMatch.index, 'signature');
    }

    // Alias-aware Python checks
    if (isPython) {
      for (const [localName, info] of aliases.entries()) {
        if (!line.includes(localName)) continue;
        if (
          info.canonicalModule.includes('asymmetric') &&
          (info.symbol === 'rsa' || info.canonicalModule.endsWith('.rsa'))
        ) {
          if (new RegExp(`\\b${localName}\\.generate_private_key\\b`).test(line)) {
            emit('PQC-HIGH-004', i, line.indexOf(localName), 'pke');
          }
        }
        if (
          info.canonicalModule.includes('asymmetric') &&
          (info.symbol === 'ec' || info.canonicalModule.endsWith('.ec'))
        ) {
          if (new RegExp(`\\b${localName}\\.(?:generate_private_key|SECP|ECDH)`).test(line)) {
            const prim = line.includes('ECDH') ? 'key-agree' : 'signature';
            emit('PQC-HIGH-004', i, line.indexOf(localName), prim);
          }
        }
        if (info.canonicalModule === 'rsa' || info.canonicalModule === 'Crypto.PublicKey.RSA') {
          if (new RegExp(`\\b${localName}\\.(?:newkeys|generate)\\b`).test(line)) {
            emit('PQC-HIGH-004', i, line.indexOf(localName), 'pke');
          }
        }
      }

      const directPyAsym =
        /\b(?:rsa\.generate_private_key|rsa\.newkeys|Crypto\.PublicKey\.RSA|ec\.SECP(?:256R1|256K1|384R1)|X25519PrivateKey\.generate)\b/.exec(
          line
        );
      if (directPyAsym && !line.includes('ML-KEM')) {
        const prim =
          directPyAsym[0].includes('X25519') || directPyAsym[0].includes('rsa')
            ? 'pke'
            : 'signature';
        emit('PQC-HIGH-004', i, directPyAsym.index, prim);
      }

      const oqsSafe = /\boqs\.(?:KeyEncapsulation|Signature)\s*\(\s*["']ML-(?:KEM|DSA)/i.exec(
        line
      );
      if (oqsSafe) {
        emit(
          oqsSafe[0].toUpperCase().includes('ML-KEM') ? 'PQC-SAFE-001' : 'PQC-SAFE-002',
          i,
          oqsSafe.index
        );
      }
    }

    // Go / Rust / Java / PHP / Dart direct & aliased calls
    if (!isPython) {
      for (const [localName, info] of aliases.entries()) {
        if (
          info.canonicalModule.startsWith('crypto/') &&
          new RegExp(`\\b${localName}\\.(?:GenerateKey|P256|P384|X25519)\\b`).test(line)
        ) {
          const prim =
            info.canonicalModule === 'crypto/rsa'
              ? 'pke'
              : info.canonicalModule === 'crypto/ecdh'
                ? 'key-agree'
                : 'signature';
          emit('PQC-HIGH-004', i, line.indexOf(localName), prim);
        }
      }

      if (lowerPath.endsWith('.cs') || lowerPath.endsWith('.swift')) {
        const native = /\b(?:RSA|ECDsa|ECDiffieHellman)\.Create\s*\(|\b(?:RSA|ECDsa)CryptoServiceProvider\b|\b(?:P256|P384|P521|Curve25519)\.(?:Signing|KeyAgreement)\.PrivateKey\b|\bkSecAttrKeyType(?:RSA|ECSECPrimeRandom)\b/.exec(line);
        if (native) emit('PQC-HIGH-004', i, native.index,
          /DiffieHellman|KeyAgreement/.test(native[0]) ? 'key-agree' : /RSA/.test(native[0]) ? 'pke' : 'signature');
      }
      const crossAsym =
        /\b(?:rsa\.GenerateKey|ecdsa\.GenerateKey|elliptic\.P(?:224|256|384|521)|RsaPrivateKey::new|KeyPairGenerator\.getInstance\s*\(\s*["'](?:RSA|EC|DSA|DH)["']|KeyAgreement\.getInstance\s*\(\s*["'](?:ECDH|DH)["']|OPENSSL_KEYTYPE_(?:RSA|EC|DSA|DH)\b|RSAPrivateKey\b|ECPrivateKey\b)/.exec(
          line
        );
      if (crossAsym) {
        const txt = crossAsym[0];
        const prim =
          txt.includes('ECDH') || txt.includes('"DH"')
            ? 'key-agree'
            : txt.toLowerCase().includes('rsa')
              ? 'pke'
              : 'signature';
        emit('PQC-HIGH-004', i, crossAsym.index, prim);
      }
    }

    // Broken MD5 / SHA-1 password hashing across Python / Java / PHP
    const md5Sha1 =
      /(?:hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)|\b(?:md5|sha1)\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*)/i.exec(
        line
      );
    if (md5Sha1) {
      const windowText = cleanLines
        .slice(Math.max(0, i - 2), Math.min(cleanLines.length, i + 3))
        .join(' ');
      if (
        /(?:(?<=^|[^A-Za-z0-9])(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Pp]assphrase|[Pp]in|[Cc]redential)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=^|[^A-Za-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL)(?=$|[^A-Za-z0-9])|(?<=[a-z0-9])(?:Password|Passwd|Pwd|Passphrase|Pin|Credential)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=[a-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL)(?=$|[^A-Za-z0-9]))/.test(
          windowText
        )
      ) {
        emit('PQC-CRIT-007', i, md5Sha1.index);
      }
    }

    // Safe symmetric AEAD detection
    const safeAead = /\b(?:AESGCM|ChaCha20Poly1305|AES\/GCM\/NoPadding)\b/.exec(line);
    if (safeAead) {
      emit('PQC-SAFE-004', i, safeAead.index);
    }
  }

  return matches;
}
