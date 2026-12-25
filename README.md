# PQC-for-Vibe (v1.3)

**Open-Source Post-Quantum Security Skill, Multi-Level Hybrid FIPS 203/204/205 SDK, AST/HNDL CBOM Auditor & Zero-Leak MCP Server for Vibe Coding**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Version](https://img.shields.io/badge/version-1.3.0-brightgreen.svg)](./package.json)
[![NIST Standards](https://img.shields.io/badge/NIST-FIPS%20203%20%7C%20204%20%7C%20205-success)](./references/algorithm-specs.md)
[![Edge & Browser Portable](https://img.shields.io/badge/Runtime-Node%20%7C%20Bun%20%7C%20Deno%20%7C%20Edge%20%7C%20Browser-purple)](./src/index.ts)
[![CycloneDX CBOM](https://img.shields.io/badge/CBOM-CycloneDX%20v1.6-orange)](./src/audit/cbom.ts)

When developers build applications with AI coding agents (**Cursor, Claude Code, Windsurf, Gemini CLI, GitHub Copilot, Bolt, Lovable, and Antigravity**), LLMs default to legacy public-key cryptography (`RSA-2048`, `ECDSA`, `ECDH`, `RS256`/`ES256` JWTs, or pre-standard `crystals-kyber` drafts)—scheduled for deprecation by **2030** under **NIST IR 8547** and exposed to **Harvest-Now, Decrypt-Later (HNDL)** traffic and database capture.

**`PQC-for-Vibe`** (`pqc-for-vibe`) unites two capabilities that rarely coexist:

1. **Reference-Grade Post-Quantum Cryptographic Rigor Underneath**: Finalized NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), and FIPS 205 (`SLH-DSA`) primitives across NIST Levels 1–5, standardized hybrid constructions (`X-Wing`, `ML-KEM + P-256/P-384`, `Ed25519/ECDSA-P256 + ML-DSA/SLH-DSA`), FIPS 203 §7.2 modulus checks, downgrade-resistant `CryptoPolicy`, ACVP KAT & Wycheproof testing (`npm run test:lab`), and honest threat-model disclosures.
2. **Zero-Friction Vibe-Coding & AI Agent Guardrails on Top**: Zero-bloat TypeScript/ESM APIs portable across Node.js, Bun, Deno, Cloudflare Workers, Vercel Edge, and Browsers—paired with [SKILL.md](./SKILL.md), [.cursor/rules/pqc-security.mdc](./.cursor/rules/pqc-security.mdc), a **Zero-Private-Key-Leak MCP Server**, and an **AST + Mosca HNDL + TLS/OpenSSH Auditor (`pqc-audit`)**.

---

## One-Command Installation Modes

### 1. As an AI Agent Skill & IDE Ruleset

```bash
# Via Skills CLI directly from GitHub:
npx skills add swapnilbhatta1/PQC-for-Vibe

# Or auto-detect & install .cursor/rules/, .claude/skills/, CLAUDE.md, and GEMINI.md in any repo:
npx pqc-for-vibe init
```

### 2. As a Drop-In Hybrid PQC SDK (Node.js 20.19+, Bun, Deno, Cloudflare Workers, Vercel Edge, Browser)

```bash
npm install pqc-for-vibe

# Provisions 0600 .env.pqc + updates .gitignore without leaking private keys to terminal stdout:
npx pqc-for-vibe keygen --type all
```

### 3. As an AST, HNDL & Protocol Readiness Auditor

```bash
npx pqc-for-vibe audit ./ --cbom cbom.json
npx pqc-for-vibe audit --protocol ./nginx.conf
npx pqc-for-vibe standards --query FIPS-203
```

### 4. As a Hardened Zero-Private-Key-Leak MCP Server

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

Exposes the **4 core Vibe-Coding MCP workflows** (`keygen`, `audit_codebase`, `test_sign`, `lookup_recipe`) plus **3 enterprise v1.3 hardening tools** (`rotate_key`, `lookup_pqc_standard`, `validate_protocol_config`)—saving generated secret keys directly to `0600` `.env.pqc` without leaking private keys into LLM context windows.

---

## Honest Feature & Algorithm Status Matrix (v1.3)

| Capability / Algorithm Suite | Status in `pqc-for-vibe` | Entry Point / Location | Notes & Verification |
| :--- | :---: | :--- | :--- |
| **Hybrid KEM Vaults (`PQV1` `0x01..0x05`)**: `x-wing` (L3 default), `ml-kem-512-x25519` (L1), `ml-kem-768-p256` (L3), `ml-kem-1024-x25519` (L5), `ml-kem-1024-p384` (L5) | **Implemented & KAT-Verified** | `pqc-for-vibe` (`pqcVault`, `pqcStream`) | FIPS 203 §7.2 modulus checks, implicit-rejection oracle uniformity, 2-tier DEK/KEK `AES-256-GCM` |
| **Hybrid Signatures (`sig:0x01..0x04`)**: `ed25519-ml-dsa-65` (L3 default), `ed25519-ml-dsa-44` (L2), `p256-ml-dsa-65` (L3), `ed25519-ml-dsa-87` (L5) | **Implemented & KAT-Verified** | `pqc-for-vibe` (`pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`) | Strict AND-Verification, mandatory FIPS 204 `context` domain separation across both halves |
| **Archival Hash Dual Signatures (`arch:0x01..0x0C`)**: `Ed25519` + all 12 FIPS 205 `SLH-DSA` SHA2/SHAKE sets | **Implemented & KAT-Verified** | `pqc-for-vibe` (`pqcArchivalSign`) | Non-lattice hash-only post-quantum security over canonical SHA-512 manifests |
| **Passphrase Vault (`PQP1`)**: `Argon2id` (64 MiB) + `HKDF-SHA512` + `AES-256-GCM` | **Implemented & Verified** | `pqc-for-vibe` (`pqcPassphraseVault`) | Deterministic X-Wing keypair + local symmetric master key |
| **Downgrade-Resistant `CryptoPolicy`, `SecretKeyHandle` & `InMemoryKeyRingProvider`** | **Implemented & Verified** | `pqc-for-vibe` | Blocks suite downgrades & `revokedKeyIds`; auto-redacts keys in `console.log`/`JSON.stringify` |
| **Zero-Leak `FileKeyRingProvider` (`0600` `.env.pqc` & Argon2id Keyrings)** | **Implemented & Verified** | `pqc-for-vibe/node` | Node-isolated so root `pqc-for-vibe` imports zero `node:fs` / `node:path` modules |
| **AST + Structural Scanner, Mosca HNDL Planner, Nginx/OpenSSH Config Validator & CycloneDX v1.6 CBOM** | **Implemented & Verified** | `pqc-for-vibe` & `pqc-for-vibe/node` / CLI / MCP | Comment-immune, alias-aware TS/JS AST + Python, Go, Rust, Java, PHP & Dart discovery |
| **Direct Pure-PQC Primitives**: `ML-KEM-{512,768,1024}`, `ML-DSA-{44,65,87}`, `SLH-DSA-*` | **Opt-In Pure PQC** | `pqc-for-vibe/core` | For pure-PQC CNSA 2.0 profiles & ACVP KAT testing (no classical hybrid layer) |
| **AWS KMS, Google Cloud KMS, HashiCorp Vault Transit & PKCS#11 HSM KeyProviders** | **External Adapter Recipe** | [`references/kms-and-hsm-adapters.md`](./references/kms-and-hsm-adapters.md) | Copy-paste TypeScript `KeyProvider` adapters (0 KB cloud SDK bloat in `package.json`) |
| **Python (`liboqs` + `cryptography`) Backend Interop** | **External Reference Recipe + Golden Vectors** | [`references/python-recipes.md`](./references/python-recipes.md) & [`golden-envelopes-v1.json`](./tests/lab/vectors/golden-envelopes-v1.json) | Wire-compatible FastAPI recipes + deterministic cross-language test vectors |
| **FN-DSA (`Falcon-512` / `Falcon-1024`, Draft FIPS 206)** | **Intentionally Excluded** | Guarded by `PqcUnsupportedAlgorithmError` | Draft NIST standard + IEEE-754 floating-point Gaussian sampling side-channel hazards in JS |

---

## Hybrid Cryptographic Architecture

```mermaid
flowchart LR
  A["Plaintext Data / File"] --> B["Random 32B DEK + 12B IV"]
  B --> C["AES-256-GCM Encrypt (with AAD)"]
  D["Recipient Hybrid PubKey (algId 0x01..0x05)"] --> E["FIPS 203 §7.2 Check + Hybrid KEM (ML-KEM + X25519/P-256/P-384)"]
  E --> F["HKDF-SHA256 -> 32B KEK"]
  B --> G["AES-256-GCM Wrap DEK"]
  F --> G
  C --> H["Versioned PQV1 Wire Envelope"]
  G --> H
```

---

## SDK Quickstart

### 1. Multi-Level Hybrid Envelope Encryption + `CryptoPolicy` & `SecretKeyHandle`

```typescript
import { CNSA_2_0_CRYPTO_POLICY, pqcVault } from 'pqc-for-vibe';

// Default Level 3 X-Wing ('x-wing'), or opt into Level 1 ('ml-kem-512-x25519') / Level 5 ('ml-kem-1024-p384')
const keys = pqcVault.generateKeyPair({ suite: 'ml-kem-1024-p384' });

// `keys.secretKeyHandle` auto-redacts in console.log() / JSON.stringify()!
console.log(keys.secretKeyHandle.toString()); // "[REDACTED PQC SECRET KEY kid=...]"

const sealed = await pqcVault.encrypt('+8801711000000', keys.prefixedPublicKey, {
  aadContext: 'table:users|col:phone|user_id:42',
  policy: CNSA_2_0_CRYPTO_POLICY,
});

const phone = await pqcVault.decryptString(sealed.serialized, keys.secretKeyHandle, {
  aadContext: 'table:users|col:phone|user_id:42',
  policy: CNSA_2_0_CRYPTO_POLICY, // Rejects downgraded Level 1/3 envelopes & revokedKeyIds!
});

// Wipe key material from backing buffer when session/worker terminates
keys.secretKeyHandle.zeroize();
```

### 2. Zero-Downtime Key Rotation via `InMemoryKeyRingProvider` or `FileKeyRingProvider`

```typescript
import { pqcToken, pqcVault } from 'pqc-for-vibe';
import { FileKeyRingProvider } from 'pqc-for-vibe/node';

// Loads active + rotated keys from 0600 .env.pqc (or Argon2id-encrypted keyring file)
const keyRing = await FileKeyRingProvider.fromEnvFile('.env.pqc');

const cipher = await pqcVault.encrypt('kyc-document-payload', keyRing, {
  aadContext: 'bucket:kyc|doc:991',
});
const plain = await pqcVault.decryptString(cipher.serialized, keyRing, {
  aadContext: 'bucket:kyc|doc:991',
});

const token = await pqcToken.issueWithProvider({ role: 'admin' }, keyRing, { expiresIn: '1h' });
const claims = await pqcToken.verifyWithProvider(token, keyRing);
```

### 3. Stateless `PQT1` Tokens, Replay-Protected Webhooks, Offline `.pqlic` Licenses & 30-Year Archival Signatures

```typescript
import { pqcArchivalSign, pqcLicense, pqcSign, pqcToken, pqcWebhook } from 'pqc-for-vibe';

const signKeys = pqcSign.generateKeyPair({ suite: 'ed25519-ml-dsa-65' });

// 1. PQT1 Token (returns verified claims or literal `false` — never a truthy `{ valid: false }` object)
const token = pqcToken.issue({ orgId: 'org_99' }, signKeys.secretKeyHandle, { expiresIn: '15m' });
const verifiedClaims = pqcToken.verify(token, signKeys.publicKey);

// 2. Replay-protected Webhook (300s freshness window + CSPRNG nonce cache)
const signedHook = pqcWebhook.signPayload(rawJsonBody, signKeys.secretKeyHandle);
const hookOk = pqcWebhook.verifyPayload(rawJsonBody, signedHook.headers, signKeys.publicKey, {
  seenNonces: new Set(),
});

// 3. Offline SaaS License & QR Warranty
const lic = pqcLicense.generate(
  { productId: 'studio-pro', customerId: 'cust_1', tier: 'team', expiresAt: null },
  signKeys.secretKeyHandle
);
const licClaims = pqcLicense.verify(lic.certificatePem, signKeys.publicKey);

// 4. FIPS 205 Stateless Hash-Based 30-Year Archival Signature (all 12 SHA2/SHAKE sets supported)
const archKeys = pqcArchivalSign.generateKeyPair({ suite: 'ed25519-slh-dsa-sha2-128s' });
const signedDeed = pqcArchivalSign.signDocument(pdfBytes, archKeys.secretKeyHandle, {
  filename: 'deed-2026.pdf',
});
const deedOk = pqcArchivalSign.verifyDocument(signedDeed, pdfBytes, archKeys.publicKey);
```

### 4. Querying the Offline PQC Standards Intelligence Registry

```typescript
import { pqcStandards } from 'pqc-for-vibe';

const fips203 = pqcStandards.get('FIPS-203');
const rsaSchedule = pqcStandards.getDeprecationTimeline('RSA-2048');
// -> { deprecatedYear: 2030, disallowedYear: 2035, hndlRisk: 'critical_for_encryption', ... }
```

---

## Reference Documentation

- [SKILL.md](./SKILL.md) — Universal AI coding agent routing rules, suite selection & HNDL migration order
- [SECURITY.md](./SECURITY.md) — Cryptographic Assurance & Limitations Matrix (FIPS 203/204/205 vs CMVP FIPS 140-3, JS/V8 JIT timing realities, GC memory model)
- [references/algorithm-specs.md](./references/algorithm-specs.md) — Multi-level byte tables, binary wire headers, Cookie/Header/MTU notes
- [references/kms-and-hsm-adapters.md](./references/kms-and-hsm-adapters.md) — AWS KMS, GCP KMS, HashiCorp Vault Transit, and PKCS#11 HSM `KeyProvider` adapters
- [references/ecommerce-and-fintech-patterns.md](./references/ecommerce-and-fintech-patterns.md) — Supabase row-bound PII encryption, payment webhooks, and signed fintech ledgers
- [references/saas-ai-and-chat-patterns.md](./references/saas-ai-and-chat-patterns.md) — `PQT1` tokens, offline `.pqlic` licenses, RAG vector encryption, and 64 KiB E2EE file streaming
- [references/python-recipes.md](./references/python-recipes.md) — Wire-compatible Python / FastAPI hybrid recipes (`liboqs-python` + `cryptography`)
- [tests/lab/vectors/README.md](./tests/lab/vectors/README.md) — NIST ACVP KAT provenance & cross-language golden wire vectors

---

## Verification & Testing Lab

```bash
npm install
npm run typecheck      # Strict TypeScript check (0 errors)
npm test               # Full regression, policy, zero-leak MCP, AST/HNDL & Lab suite
npm run test:lab       # Official NIST ACVP KATs, Wycheproof modulus/tamper & fast-check fuzzing
npm run build          # ESM + CJS + .d.ts (root, ./core, ./node) + executable CLI
npm run audit:self     # Self-audit codebase with strict AST + HNDL scanner
```

## License

MIT © [Swapnil Bhatta](https://github.com/swapnilbhatta1)
