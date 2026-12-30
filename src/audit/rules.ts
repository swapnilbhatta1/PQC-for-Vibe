/**
 * Multi-Language Quantum-Vulnerability & Vibe-Coding Crypto Ruleset.
 *
 * Covers TypeScript, JavaScript, Python, Go, Rust, Java, PHP, Dart, and .env / config files.
 * Grounded in NIST IR 8547 (Transition to Post-Quantum Cryptography Standards) and FIPS 203/204/205.
 */

export type AuditSeverity = 'critical' | 'high' | 'safe';

export type CryptoPrimitiveType =
  | 'kem'
  | 'signature'
  | 'pke'
  | 'key-agree'
  | 'ae'
  | 'block-cipher'
  | 'hash'
  | 'kdf'
  | 'rng'
  | 'secret-material';

export type MigrationStatus =
  | 'immediate-remediation-required'
  | 'migrate-by-2030-nist-ir-8547'
  | 'deprecated-pre-standard-pqc'
  | 'quantum-safe-hybrid'
  | 'quantum-safe-symmetric';

export interface AuditRule {
  id: string;
  title: string;
  severity: AuditSeverity;
  algorithmFamily: string;
  primitive: CryptoPrimitiveType;
  classicalSecurityBits: number;
  /** NIST Post-Quantum Security Category: 0 = broken by Shor's / vulnerable, 1..5 = FIPS quantum category */
  nistQuantumSecurityCategory: 0 | 1 | 2 | 3 | 5;
  migrationStatus: MigrationStatus;
  oid?: string;
  /** File extensions this rule applies to (`'*'` for all scannable text files) */
  extensions: readonly string[] | '*';
  /** Primary line/multi-token regex pattern */
  pattern: RegExp;
  /** Optional secondary nearby-window regex (checked across +-2 surrounding lines) */
  nearbyWindowPattern?: RegExp;
  description: string;
  replacementSnippet: string;
}

const CODE_EXTENSIONS = [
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
] as const;

const JS_TS_EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'] as const;

const SECURITY_CONTEXT_SUBWORD_REGEX =
  /(?:(?<=^|[^A-Za-z0-9])(?:[Tt]oken|[Ss]ecret|[Kk]ey|[Nn]once|[Oo]tp|[Ss]alt|[Ii]v|[Ss]ession|[Aa]uth|[Ll]icense|[Cc]oupon|[Vv]oucher|[Pp]assword|[Ii]d)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=^|[^A-Za-z0-9])(?:TOKEN|SECRET|KEY|NONCE|OTP|SALT|IV|SESSION|AUTH|LICENSE|COUPON|VOUCHER|PASSWORD|ID)(?=$|[^A-Za-z0-9])|(?<=[a-z0-9])(?:Token|Secret|Key|Nonce|Otp|Salt|Iv|Session|Auth|License|Coupon|Voucher|Password|Id)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=[a-z0-9])(?:TOKEN|SECRET|KEY|NONCE|OTP|SALT|IV|SESSION|AUTH|LICENSE|COUPON|VOUCHER|PASSWORD|ID)(?=$|[^A-Za-z0-9]))/;

const PASSWORD_CONTEXT_SUBWORD_REGEX =
  /(?:(?<=^|[^A-Za-z0-9])(?:[Pp]assword|[Pp]asswd|[Pp]wd|[Pp]assphrase|[Pp]in|[Cc]redential|[Aa]uth)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=^|[^A-Za-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL|AUTH)(?=$|[^A-Za-z0-9])|(?<=[a-z0-9])(?:Password|Passwd|Pwd|Passphrase|Pin|Credential|Auth)(?=$|[^A-Za-z0-9]|[A-Z])|(?<=[a-z0-9])(?:PASSWORD|PASSWD|PWD|PASSPHRASE|PIN|CREDENTIAL|AUTH)(?=$|[^A-Za-z0-9]))/;

export const AUDIT_RULES: readonly AuditRule[] = [
  // =========================================================================
  // CRITICAL: Immediate Vibe-Coding Exploits & Secret Leaks
  // =========================================================================
  {
    id: 'PQC-CRIT-001',
    title: 'Hardcoded PEM Private Key in Source Code',
    severity: 'critical',
    algorithmFamily: 'Hardcoded-Private-Key',
    primitive: 'secret-material',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: '*',
    pattern: /-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+|)?PRIVATE\s+KEY-----/,
    description:
      'Raw PEM private key embedded directly in source or config file. Immediate full compromise risk.',
    replacementSnippet: `// Generate hybrid keys outside source control via CLI:
// For a new project only, use npx --no-install pqc-for-vibe keygen --type sign
const secretKey = process.env.PQC_SIGNING_SECRET_KEY!;`,
  },
  {
    id: 'PQC-CRIT-002',
    title: 'Client-Bundled Public Env Prefix Exposing Secret/Private Key',
    severity: 'critical',
    algorithmFamily: 'Exposed-Client-Secret',
    primitive: 'secret-material',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: '*',
    pattern:
      /\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:SECRET|PRIVATE|SIGNING_KEY|MASTER_KEY|WEBHOOK_KEY)[A-Z0-9_]*\b/,
    description:
      'Frontend-exposed environment variable prefix (NEXT_PUBLIC_ / VITE_ / EXPO_PUBLIC_) leaks server secret keys directly into browser bundles.',
    replacementSnippet: `// Server-only secret (NEVER prefix with NEXT_PUBLIC_ or VITE_):
// PQC_VAULT_SECRET_KEY=...
// Only the 1,216B or 1,984B public key may be exposed to clients:
// NEXT_PUBLIC_PQC_VAULT_PUBLIC_KEY=...`,
  },
  {
    id: 'PQC-CRIT-003',
    title: 'Insecure Math.random() Used Near Security Token / Key / Nonce',
    severity: 'critical',
    algorithmFamily: 'Predictable-PRNG',
    primitive: 'rng',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: JS_TS_EXTENSIONS,
    pattern: /\bMath\.random\s*\(\s*\)/,
    nearbyWindowPattern: SECURITY_CONTEXT_SUBWORD_REGEX,
    description:
      'Math.random() is a non-cryptographic PRNG (XorShift128+) whose internal state can be recovered from a few outputs.',
    replacementSnippet: `import { randomBytes, toBase64Url } from 'pqc-for-vibe';
const secureNonce = toBase64Url(randomBytes(32));`,
  },
  {
    id: 'PQC-CRIT-004',
    title: 'JWT "alg: none" Signature Bypass Acceptance',
    severity: 'critical',
    algorithmFamily: 'JWT-Alg-None',
    primitive: 'signature',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: CODE_EXTENSIONS,
    pattern: /(?:\balg\b|["']alg["']|\balgorithms\b)\s*[:=]\s*(?:\[\s*)?["']none["']/i,
    description:
      'Accepting "alg": "none" allows attackers to forge arbitrary admin session tokens without any signature.',
    replacementSnippet: `import { pqcToken } from 'pqc-for-vibe';
const token = pqcToken.issue({ sub: userId, role: 'user' }, signingKeys.secretKeyHandle);
const claims = pqcToken.verify(token, process.env.PQC_SIGNING_PUBLIC_KEY!);`,
  },
  {
    id: 'PQC-CRIT-005',
    title: 'Unauthenticated ECB Block Cipher Mode',
    severity: 'critical',
    algorithmFamily: 'AES-ECB',
    primitive: 'block-cipher',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: CODE_EXTENSIONS,
    pattern:
      /\b(?:aes-(?:128|192|256)-ecb|AES\/ECB\/|MODE_ECB|modes\.ECB\s*\(|NewECBEncrypter)\b/i,
    description:
      'ECB mode encrypts identical 16-byte plaintext blocks to identical ciphertext blocks and provides zero tamper authentication.',
    replacementSnippet: `import { pqcVault } from 'pqc-for-vibe';
const sealed = await pqcVault.encrypt(plaintext, recipientPublicKey, {
  aadContext: 'table:users|col:nid|id:42',
});`,
  },
  {
    id: 'PQC-CRIT-006',
    title: 'Static / Hardcoded Initialization Vector (IV)',
    severity: 'critical',
    algorithmFamily: 'Static-IV',
    primitive: 'ae',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: CODE_EXTENSIONS,
    pattern:
      /(?:createCipheriv\s*\([^,]+,[^,]+,\s*(?:Buffer\.from\s*\(\s*["'][^"']+["']|["'][^"']+["']|new\s+Uint8Array\s*\(\s*\d+\s*\))|IvParameterSpec\s*\(\s*["'][^"']+["']|\biv\s*[:=]\s*b?["'][0-9a-zA-Z]{8,32}["'])/,
    description:
      'Reusing a static IV in AES-GCM or AES-CTR catastrophically leaks keystream XORs and allows authentication key recovery (forbidden attack).',
    replacementSnippet: `import { pqcVault } from 'pqc-for-vibe';
// pqcVault automatically generates fresh 12-byte CSPRNG IVs & 32-byte ephemeral DEKs per call:
const envelope = await pqcVault.encrypt(data, process.env.PQC_VAULT_PUBLIC_KEY!);`,
  },
  {
    id: 'PQC-CRIT-007',
    title: 'Broken MD5 / SHA-1 Password or Secret Hashing',
    severity: 'critical',
    algorithmFamily: 'MD5-SHA1-Password-Hash',
    primitive: 'kdf',
    classicalSecurityBits: 0,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'immediate-remediation-required',
    extensions: CODE_EXTENSIONS,
    pattern:
      /(?:createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)|\b(?:md5|sha1)\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*)/i,
    nearbyWindowPattern: PASSWORD_CONTEXT_SUBWORD_REGEX,
    description:
      'MD5 and SHA-1 are broken fast hashes vulnerable to multi-billion-hash/sec GPU cracking and collision attacks.',
    replacementSnippet: `import { pqcPassphraseVault } from 'pqc-for-vibe';
// Memory-hard Argon2id (64 MiB, 3 passes) + HKDF-SHA512:
const derived = await pqcPassphraseVault.deriveKeys(userPassphrase);`,
  },

  // =========================================================================
  // HIGH: Quantum-Vulnerable Asymmetric Cryptography (Deprecating per NIST IR 8547)
  // =========================================================================
  {
    id: 'PQC-HIGH-001',
    title: 'Quantum-Vulnerable Node/WebCrypto Asymmetric Key Generation (RSA/ECC/DSA/DH)',
    severity: 'high',
    algorithmFamily: 'RSA-ECC-KeyGen',
    primitive: 'pke',
    classicalSecurityBits: 112,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'migrate-by-2030-nist-ir-8547',
    oid: '1.2.840.113549.1.1.1',
    extensions: JS_TS_EXTENSIONS,
    pattern:
      /\bcreateECDH\s*\(|\b(?:generateKeyPair|generateKeyPairSync)\s*\(\s*["'](?:rsa|rsa-pss|ec|dsa|dh)["']|subtle\.generateKey\s*\(\s*\{\s*name\s*:\s*["'](?:RSA-OAEP|RSASSA-PKCS1-v1_5|RSA-PSS|ECDSA|ECDH)["']/,
    description:
      'Classical RSA, ECDSA, ECDH, DSA, and DH rely on integer factorization or discrete logarithms, which are broken in polynomial time by Shor’s quantum algorithm (deprecated after 2030 under NIST IR 8547).',
    replacementSnippet: `import { pqcVault, pqcSign } from 'pqc-for-vibe';
const encryptionKeys = pqcVault.generateKeyPair(); // X-Wing (ML-KEM-768 + X25519)
const signingKeys = pqcSign.generateKeyPair();     // Hybrid Ed25519 + ML-DSA-65`,
  },
  {
    id: 'PQC-HIGH-002',
    title: 'Quantum-Vulnerable Classical JWT / JOSE Signature Algorithm (RS*/ES*/PS*)',
    severity: 'high',
    algorithmFamily: 'Classical-JWS',
    primitive: 'signature',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'migrate-by-2030-nist-ir-8547',
    extensions: CODE_EXTENSIONS,
    pattern:
      /\b(?:RS256|RS384|RS512|ES256|ES256K|ES384|ES512|PS256|PS384|PS512|EdDSA)\b|SigningMethod(?:RS|ES|PS)(?:256|384|512)/,
    description:
      'RS256/ES256/PS256 JWTs use classical RSA or P-256 ECDSA signatures vulnerable to quantum forgery on long-lived tokens, OAuth OIDC roots, and license keys.',
    replacementSnippet: `import { pqcToken } from 'pqc-for-vibe';
const token = pqcToken.issue({ sub: user.id, tier: 'pro' }, signingKeys.secretKeyHandle, {
  expiresIn: '1h',
  issuer: 'https://api.example.com',
});`,
  },
  {
    id: 'PQC-HIGH-003',
    title: 'Standalone Classical Asymmetric Library Without PQC Hybridization',
    severity: 'high',
    algorithmFamily: 'Standalone-ECC-RSA-Package',
    primitive: 'key-agree',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'migrate-by-2030-nist-ir-8547',
    extensions: CODE_EXTENSIONS,
    pattern:
      /(?:from\s+["'](?:node-rsa|elliptic|secp256k1|jsencrypt|tweetnacl)["']|require\s*\(\s*["'](?:node-rsa|elliptic|secp256k1|jsencrypt|tweetnacl)["']\s*\)|\btweetnacl\.box\b|\bnacl\.box\b|\bnew\s+NodeRSA\s*\()/,
    description:
      'Standalone RSA, secp256k1, elliptic, or NaCl Curve25519 box lacks ML-KEM-768 / ML-DSA-65 post-quantum protection against Harvest-Now, Decrypt-Later (HNDL) attacks.',
    replacementSnippet: `import { pqcVault, pqcSign } from 'pqc-for-vibe';
// Upgrade to X-Wing (ML-KEM-768 + X25519) envelope encryption:
const cipher = await pqcVault.encrypt(secretPayload, recipientPublicKey);`,
  },
  {
    id: 'PQC-HIGH-004',
    title: 'Quantum-Vulnerable Cross-language RSA or ECC primitive',
    severity: 'high',
    algorithmFamily: 'Cross-Lang-RSA-ECC',
    primitive: 'pke',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'migrate-by-2030-nist-ir-8547',
    extensions: ['.py', '.go', '.rs', '.java', '.kt', '.php', '.dart', '.cs', '.swift'],
    pattern:
      /\b(?:rsa\.generate_private_key|rsa\.newkeys|Crypto\.PublicKey\.RSA|ec\.SECP(?:256R1|256K1|384R1)|rsa\.GenerateKey|ecdsa\.GenerateKey|elliptic\.P(?:224|256|384|521)|RsaPrivateKey::new|p256::ecdsa|k256::ecdsa|KeyPairGenerator\.getInstance\s*\(\s*["'](?:RSA|EC|DSA|DH)["']|KeyAgreement\.getInstance\s*\(\s*["'](?:ECDH|DH)["']|OPENSSL_KEYTYPE_(?:RSA|EC|DSA|DH)\b|RSAPrivateKey\b|ECPrivateKey\b)/,
    description:
      'Review RSA or elliptic-curve code for standalone use. Confirm the surrounding protocol before migrating.',
    replacementSnippet: `# See references/python-recipes.md for tested X-Wing and signature examples using cryptography.`,
  },
  {
    id: 'PQC-HIGH-006',
    title: 'Classical Ethereum wallet signature',
    severity: 'high',
    algorithmFamily: 'secp256k1',
    primitive: 'signature',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'migrate-by-2030-nist-ir-8547',
    extensions: JS_TS_EXTENSIONS,
    pattern: /\b(?:new\s+(?:ethers\.)?Wallet\s*\(|Wallet\.(?:createRandom|fromPhrase|fromEncryptedJson)\s*\()/,
    description: 'Wallet signing is constrained by the chain protocol. Check support before planning migration.',
    replacementSnippet: 'Inventory wallet lifetime and the chain migration plan. Preserve protocol compatibility.',
  },
  {
    id: 'PQC-HIGH-005',
    title: 'Deprecated Pre-Standard Kyber / Dilithium Draft Package',
    severity: 'high',
    algorithmFamily: 'Pre-Standard-Kyber-Draft',
    primitive: 'kem',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 0,
    migrationStatus: 'deprecated-pre-standard-pqc',
    extensions: '*',
    pattern:
      /\b(?:crystals-kyber|crystals-kyber-js|kyber-crystals|pqc-kyber|dilithium-crystals|sphincs-legacy)\b/,
    description:
      'Pre-standard Round 3 Kyber/Dilithium draft libraries are wire-incompatible with finalized NIST FIPS 203/204, often lack Fujisaki-Okamoto implicit-rejection timing fixes, and suffer from KyberSlash division side-channels.',
    replacementSnippet: `import { pqcVault, pqcSign } from 'pqc-for-vibe';
// Built on @noble/post-quantum finalized NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65)`,
  },

  // =========================================================================
  // SAFE / COMPLIANT: Quantum-Safe Primitives Inventoried for CycloneDX CBOM
  // =========================================================================
  {
    id: 'PQC-SAFE-001',
    title: 'X-Wing hybrid KEM (ML-KEM-768 + X25519)',
    severity: 'safe',
    algorithmFamily: 'X-Wing (ML-KEM-768 + X25519)',
    primitive: 'kem',
    classicalSecurityBits: 192,
    nistQuantumSecurityCategory: 3,
    migrationStatus: 'quantum-safe-hybrid',
    oid: '2.16.840.1.101.3.4.4.2',
    extensions: CODE_EXTENSIONS,
    pattern: /\b(?:ml_kem768_x25519|ml_kem768|ML-KEM-768|pqcVault|pqcStream)\b/,
    description: 'NIST FIPS 203 Category 3 post-quantum key encapsulation in hybrid mode.',
    replacementSnippet: '',
  },
  {
    id: 'PQC-SAFE-002',
    title: 'Hybrid digital signature (Ed25519 + ML-DSA-65)',
    severity: 'safe',
    algorithmFamily: 'Ed25519 + ML-DSA-65',
    primitive: 'signature',
    classicalSecurityBits: 192,
    nistQuantumSecurityCategory: 3,
    migrationStatus: 'quantum-safe-hybrid',
    oid: '2.16.840.1.101.3.4.3.18',
    extensions: CODE_EXTENSIONS,
    pattern: /\b(?:ml_dsa65|ML-DSA-65|pqcSign|pqcToken|pqcWebhook|pqcLicense)\b/,
    description: 'NIST FIPS 204 Category 3 lattice signature paired with Ed25519.',
    replacementSnippet: '',
  },
  {
    id: 'PQC-SAFE-003',
    title: 'NIST FIPS 205 Stateless Hash-Based Archival Signature (SLH-DSA-SHA2-128s)',
    severity: 'safe',
    algorithmFamily: 'Ed25519 + SLH-DSA-SHA2-128s',
    primitive: 'signature',
    classicalSecurityBits: 128,
    nistQuantumSecurityCategory: 1,
    migrationStatus: 'quantum-safe-hybrid',
    oid: '2.16.840.1.101.3.4.3.20',
    extensions: CODE_EXTENSIONS,
    pattern: /\b(?:slh_dsa_sha2_128s|SLH-DSA-SHA2-128s|pqcArchivalSign)\b/,
    description: 'NIST FIPS 205 conservative hash-based archival dual signature.',
    replacementSnippet: '',
  },
  {
    id: 'PQC-SAFE-004',
    title: 'Quantum-Resistant Authenticated Symmetric Encryption (AES-256-GCM / ChaCha20-Poly1305)',
    severity: 'safe',
    algorithmFamily: 'AES-256-GCM / ChaCha20-Poly1305',
    primitive: 'ae',
    classicalSecurityBits: 256,
    nistQuantumSecurityCategory: 5,
    migrationStatus: 'quantum-safe-symmetric',
    oid: '2.16.840.1.101.3.4.1.46',
    extensions: CODE_EXTENSIONS,
    pattern: /\b(?:AES-GCM|aes-256-gcm|AESGCM|chacha20-poly1305|ChaCha20Poly1305)\b/,
    description:
      '256-bit AEAD symmetric encryption retains >= 128-bit security against Grover’s quantum search algorithm.',
    replacementSnippet: '',
  },
  {
    id: 'PQC-SAFE-005',
    title: 'Memory-Hard Argon2id Key Derivation (RFC 9106)',
    severity: 'safe',
    algorithmFamily: 'Argon2id',
    primitive: 'kdf',
    classicalSecurityBits: 256,
    nistQuantumSecurityCategory: 5,
    migrationStatus: 'quantum-safe-symmetric',
    oid: '1.3.6.1.4.1.11591.15.1',
    extensions: CODE_EXTENSIONS,
    pattern: /\b(?:argon2id|argon2idAsync|pqcPassphraseVault)\b/,
    description: 'Memory-hard Argon2id resists both GPU/ASIC and Grover-accelerated password cracking.',
    replacementSnippet: '',
  },
] as const;
