# PQC-for-Vibe

**Open-Source Post-Quantum Security Skill, Hybrid FIPS 203/204/205 SDK, CycloneDX CBOM Auditor & MCP Server for Vibe Coding**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![NIST Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-success)](./references/algorithm-specs.md)
[![Hybrid Mode](https://img.shields.io/badge/Defense--in--Depth-Mandatory%20Hybrid-purple)](./SECURITY.md)
[![CycloneDX CBOM](https://img.shields.io/badge/CBOM-CycloneDX%20v1.6-orange)](./src/audit/cbom.ts)

Whenever a developer or vibe coder builds an application with AI coding agents (**Cursor, Claude Code, Windsurf, Gemini CLI, GitHub Copilot, Bolt, Lovable, and Antigravity**), LLMs default to quantum-vulnerable legacy public-key cryptography (`RSA-2048`, `ECDSA`, `ECDH`, `RS256`/`ES256` JWTs, or broken pre-standard `crystals-kyber` drafts)—all scheduled for deprecation by **2030** under **NIST IR 8547** and immediately exposed to **Harvest-Now, Decrypt-Later (HNDL)** interception.

**`PQC-for-Vibe`** (`pqc-for-vibe`) eliminates that vulnerability across every modern AI coding environment by pairing:

1. **Universal AI Agent Skill & IDE Rules** ([SKILL.md](./SKILL.md), [.cursor/rules/pqc-security.mdc](./.cursor/rules/pqc-security.mdc), [CLAUDE.md](./CLAUDE.md), [GEMINI.md](./GEMINI.md))
2. **Zero-Misuse Hybrid TypeScript/Edge/Browser/Node SDK** built strictly on audited `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, and WebCrypto `AES-256-GCM` (plus [Python `liboqs` recipes](./references/python-recipes.md))
3. **Multi-Language Quantum Vulnerability & Vibe-Crypto Scanner (`pqc-audit`)** with **CycloneDX v1.6 CBOM** export
4. **Live Model Context Protocol (MCP) Server** (`keygen`, `audit_codebase`, `test_sign`, `lookup_recipe`)

---

## One-Command Installation Modes

### 1. As an AI Agent Skill & IDE Ruleset

```bash
# Via Skills CLI directly from GitHub:
npx skills add swapnilbhatta1/PQC-for-Vibe

# Or auto-detect & install .cursor/rules/, .claude/skills/, CLAUDE.md, and GEMINI.md in any repo:
npx pqc-for-vibe init
```

### 2. As a Drop-In Hybrid PQC SDK (Node.js 20+, Edge, Bun, Deno, Browser)

```bash
npm install pqc-for-vibe
npx pqc-for-vibe keygen --type all
```

### 3. As an Instant Security & Quantum-Readiness Auditor (Zero Config)

```bash
npx pqc-for-vibe audit ./ --cbom cbom.json
```

### 4. As a Live MCP Server (Claude Desktop / Cursor / Windsurf / Antigravity)

Add this 6-line snippet inside your MCP config (`claude_desktop_config.json` or `.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "pqc-for-vibe": {
      "command": "npx",
      "args": ["-y", "pqc-for-vibe", "mcp"]
    }
  }
}
```

---

## Hybrid Cryptographic Architecture

Every asymmetric operation executes in **Mandatory Hybrid Mode** (Classical + NIST Post-Quantum combined) with strict domain separation and zero custom primitives:

```mermaid
flowchart LR
  A["Plaintext Data / File"] --> B["Random 32B DEK + 12B IV"]
  B --> C["AES-256-GCM Encrypt (with AAD)"]
  D["Recipient Hybrid PubKey (1216B)"] --> E["X-Wing Hybrid KEM (ML-KEM-768 + X25519)"]
  E --> F["HKDF-SHA256 -> 32B KEK"]
  B --> G["AES-256-GCM Wrap DEK"]
  F --> G
  C --> H["Versioned PQC Wire Envelope (PQV1)"]
  G --> H
```

---

## Universal Vibe Coding Application Matrix

| Vibe Coding Domain | Vulnerable Default Written by AI | What `PQC-for-Vibe` Implements Instead | Core SDK Modules |
| :--- | :--- | :--- | :--- |
| **E-Commerce & Marketplaces** | Plaintext DB columns for phone/address/NID; unsigned or weak HMAC order callbacks; forgeable coupons | Field-level hybrid encrypted PII columns with row-bound AAD; quantum-signed payment & courier webhooks; unforgeable QR digital warranty invoices | `pqcVault`, `pqcWebhook`, `pqcLicense` |
| **SaaS, Micro-SaaS & Desktop Apps** | `RS256` / `ES256` JWTs; crackable regex license keys; static API secrets | Hybrid-signed stateless `PQT1` session/entitlement tokens; offline-verifiable `.pqlic` license keys (`PREFIX-Payload.Signature`) | `pqcToken`, `pqcLicense` |
| **Fintech, MFS & Billing Systems** | RSA-wrapped transaction payloads; mutable audit rows; vulnerable KYC storage | Hybrid envelope encryption for KYC PDFs/IDs; append-only hash-chained + `ML-DSA-65` signed ledger receipts; replay-protected payout webhooks | `pqcVault`, `pqcSign`, `pqcWebhook` |
| **AI Apps, RAG & Agent Workflows** | Plaintext prompts, chat histories, and vector DB metadata; unverified agent tool calls | Zero-knowledge encrypted chat memory & RAG vector chunks; signed MCP/agent tool invocation tokens | `pqcVault`, `pqcToken` |
| **Chat, Collaboration & Telemedicine** | Server-readable messages; basic TLS-only file uploads without at-rest E2EE | End-to-end encrypted (E2EE) direct messaging & 64 KiB STREAM-AEAD multi-megabyte file streaming | `pqcVault`, `pqcStream` |
| **LegalTech, GovTech & Archival** | Short-lived RSA signatures on contracts, deeds, NDAs, or diplomas that break post-2030 | Dual `Ed25519 + SLH-DSA-SHA2-128s` (FIPS 205 stateless hash) 30-year archival signatures over SHA-512 manifests | `pqcArchivalSign` |
| **Browser Extensions, Mobile & IoT** | Raw secrets in `localStorage` / `AsyncStorage`; unverified firmware/config updates | Passphrase-derived (`Argon2id` 64 MiB + `HKDF-SHA512`) quantum-safe local storage vault; signed OTA release manifests | `pqcPassphraseVault`, `pqcArchivalSign` |

---

## 60-Second SDK Quickstart

### 1. Hybrid Envelope Encryption for Database PII & Files (`pqcVault`)

Combines **X-Wing (`ML-KEM-768 + X25519`)** + **`HKDF-SHA256`** + **WebCrypto `AES-256-GCM`** with a 53-byte canonical `PQV1` header, 8-byte `kid` key-rotation routing, and row-bound contextual AAD:

```typescript
import { pqcVault } from 'pqc-for-vibe';

const keys = pqcVault.generateKeyPair(); // 1,216B publicKey, 32B secretKey, 8B kid

// Encrypt column bound to exact table + column + row ID (blocks DB copy-paste attacks!)
const sealed = await pqcVault.encrypt('+8801711000000', keys.publicKeyBase64Url, {
  aadContext: 'table:users|col:phone|user_id:42',
});
// Store `sealed.serialized` ("pqv1$<base64url>") directly in PostgreSQL / Supabase TEXT

// Decrypt seamlessly (pass a single secretKey or an array of keys for zero-downtime key rotation)
const phone = await pqcVault.decryptString(sealed.serialized, [keys.secretKeyBase64Url], {
  aadContext: 'table:users|col:phone|user_id:42',
});
```

### 2. Stateless Post-Quantum Auth Tokens (`pqcToken`)

Issues `pqt1.<payload>.<hybrid_sig>` tokens signed with **`Ed25519 + ML-DSA-65`** (FIPS 204 context `"pqc-vibe:token:v1"`), enforcing **Strict AND-Verification** and structurally eliminating JWT `"alg": "none"` attacks:

```typescript
import { pqcSign, pqcToken } from 'pqc-for-vibe';

const signingKeys = pqcSign.generateKeyPair();

const token = pqcToken.issue(
  { role: 'pro_member', orgId: 'org_99' },
  signingKeys.seedBase64Url,
  { subject: 'usr_42', expiresIn: '1h', issuer: 'https://api.example.com' }
);

const claims = pqcToken.verify(token, signingKeys.publicKeyBase64Url, {
  issuer: 'https://api.example.com',
});
if (!claims) {
  throw new Error('Unauthorized');
}
```

### 3. Replay-Protected Payment & Order Webhooks (`pqcWebhook`)

```typescript
import { pqcWebhook } from 'pqc-for-vibe';

const rawBody = JSON.stringify({ event: 'order.paid', amountCents: 4900 });
const signed = pqcWebhook.signPayload(rawBody, signingKeys.seedBase64Url);

const isAuthentic = pqcWebhook.verifyPayload(
  rawBody,
  signed.headers,
  signingKeys.publicKeyBase64Url,
  { toleranceSeconds: 300, seenNonces: new Set() }
);
```

### 4. Offline SaaS License Keys & QR Digital Warranties (`pqcLicense`)

```typescript
import { pqcLicense } from 'pqc-for-vibe';

const bundle = pqcLicense.generate(
  {
    productId: 'vibe-studio-pro',
    customerId: 'cust_108',
    tier: 'enterprise',
    expiresAt: '2028-12-31T23:59:59Z',
    maxActivations: 5,
  },
  signingKeys.seedBase64Url
);

// Verify `bundle.licenseKey`, `bundle.certificatePem` (.pqlic), or `bundle.qrPayload` 100% offline:
const verified = pqcLicense.verify(bundle.certificatePem, signingKeys.publicKeyBase64Url, {
  expectedProductId: 'vibe-studio-pro',
});
```

### 5. 30-Year Legal & OTA Archival Dual Signatures (`pqcArchivalSign`)

Combines **`Ed25519` + `SLH-DSA-SHA2-128s`** (NIST FIPS 205 stateless hash-based signature whose security depends solely on SHA-256 preimage/collision resistance—zero lattice assumptions):

```typescript
import { pqcArchivalSign } from 'pqc-for-vibe';

const archivalKeys = pqcArchivalSign.generateKeyPair();
const signedDeed = pqcArchivalSign.signDocument(pdfBytes, archivalKeys.secretKey, {
  filename: 'property-deed-2026.pdf',
  mimeType: 'application/pdf',
});

const isAuthentic30YearsLater = pqcArchivalSign.verifyDocument(
  signedDeed,
  pdfBytes,
  archivalKeys.publicKey
);
```

### 6. Zero-Knowledge Argon2id Passphrase Vault (`pqcPassphraseVault`)

```typescript
import { pqcPassphraseVault } from 'pqc-for-vibe';

const locked = await pqcPassphraseVault.seal('12-word-recovery-phrase', 'correct-horse-battery-staple', {
  aadContext: 'extension:wallet-v1',
});

const unlocked = await pqcPassphraseVault.unsealString(locked.serialized, 'correct-horse-battery-staple', {
  aadContext: 'extension:wallet-v1',
});
```

---

## Automated Quantum-Readiness Scanner & CycloneDX CBOM

`npx pqc-for-vibe audit ./ --cbom cbom.json` scans **TypeScript, JavaScript, Python, Go, Rust, Java, PHP, Dart, and `.env` configs** for:

- **Critical Vibe-Coding Bugs**: Hardcoded PEM private keys, `NEXT_PUBLIC_` / `VITE_` / `EXPO_PUBLIC_` leaked secrets, `Math.random()` near tokens/nonces, JWT `alg: 'none'`, `AES-ECB` mode, static hardcoded IVs, and `MD5`/`SHA-1` password hashes.
- **High Quantum-Vulnerable Asymmetric Crypto (NIST IR 8547 2030 Deprecation)**: `RSA`, `ECDSA`, `ECDH`, `RS256`/`ES256`/`PS256` JWTs, `node-rsa`, `secp256k1`, `elliptic`, standalone `tweetnacl.box`, Python/Go/Rust/Java/PHP/Dart RSA/ECC, and deprecated pre-standard `crystals-kyber` drafts.
- **CycloneDX v1.6 CBOM (`cbom.json`)**: Inventories every detected cryptographic asset, primitive family, OID, NIST Quantum Security Category (`0–5`), and migration status for enterprise and fintech compliance reports.

---

## Deep-Dive Reference Documentation

- [SKILL.md](./SKILL.md) — Universal AI coding agent routing brain & hard prohibitions
- [references/algorithm-specs.md](./references/algorithm-specs.md) — Byte-level wire layouts, domain separation labels, HTTP header/cookie/MTU notes
- [references/ecommerce-and-fintech-patterns.md](./references/ecommerce-and-fintech-patterns.md) — Next.js, Supabase PII encryption, payment webhooks, and hash-chained signed ledgers
- [references/saas-ai-and-chat-patterns.md](./references/saas-ai-and-chat-patterns.md) — `PQT1` tokens, offline `.pqlic` licenses, RAG vector encryption, and E2EE file streaming
- [references/python-recipes.md](./references/python-recipes.md) — Wire-compatible Python / FastAPI hybrid implementations (`liboqs-python` + `cryptography`)
- [SECURITY.md](./SECURITY.md) — Threat model, Fujisaki-Okamoto implicit rejection, JS/JIT side-channel disclosures & responsible reporting

---

## Development & Verification

```bash
git clone https://github.com/swapnilbhatta1/PQC-for-Vibe.git
cd PQC-for-Vibe
npm install
npm run typecheck
npm test
npm run build
```

## License

MIT © [Swapnil Bhatta](https://github.com/swapnilbhatta1)
