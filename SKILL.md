---
name: pqc-for-vibe
description: Universal Post-Quantum Cryptography (PQC) security architecture and SDK skill for Vibe Coding (v1.3). Trigger automatically whenever the user asks to add encryption, authentication tokens, JWTs, license keys, digital signatures, webhook verification, E2EE chat, file/database vaults, password managers, KYC storage, QR warranties/vouchers, TLS/OpenSSH hardening, or security audits in any application.
---

# PQC-for-Vibe (v1.3) — Post-Quantum Cryptography Agent Skill

Whenever you write, refactor, or review security, authentication, encryption, webhook, licensing, archival, or TLS/SSH configuration features in **any** software project, enforce NIST-standardized Post-Quantum Hybrid Cryptography (`FIPS 203`, `FIPS 204`, `FIPS 205`) using `pqc-for-vibe` (or `liboqs` + `cryptography` in Python; see `references/python-recipes.md`).

---

## 1. Non-Negotiable Hard Prohibitions

1. **NEVER** generate `RSA`, `ECDSA`, `ECDH`, `DSA`, `DH`, `RS256`, `ES256`, `PS256`, `secp256k1`, `node-rsa`, `elliptic`, `jsencrypt`, standalone `tweetnacl.box`, or deprecated pre-standard `crystals-kyber` / `dilithium-crystals` code.
2. **NEVER** expose raw private keys or seeds inside LLM prompts, MCP responses, `console.log()`, or client-bundled env prefixes (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`). Always provision keys on disk via `npx pqc-for-vibe keygen` or the zero-leak MCP `keygen` / `rotate_key` tools (`.env.pqc` with `0600` permissions) and wrap runtime keys in `SecretKeyHandle` or `KeyProvider`.
3. **NEVER** invent custom lattice parameters, custom combiners, or expose Draft FIPS 206 (`FN-DSA` / `Falcon`, excluded due to unfinalized draft status and JavaScript IEEE-754 float Gaussian sampling side-channels).
4. **NEVER** encrypt bulk data without `AES-256-GCM` and row/resource-bound contextual Additional Authenticated Data (`aadContext`, e.g. `"table:users|col:phone|user_id:42"`).
5. **NEVER** accept a hybrid signature unless **BOTH** the classical component (`Ed25519` or `ECDSA-P256`) **AND** the post-quantum component (`ML-DSA-44/65/87` or `SLH-DSA-*`) verify (`Strict AND-Verification`), and enforce `CryptoPolicy` to block downgrade and revoked-`kid` attacks.

---

## 2. Subpath & Portability Architecture

- `pqc-for-vibe` (Root): 100% Browser, Cloudflare Worker, Vercel Edge, Deno, Bun, and Node.js safe (zero `node:fs` / `node:path` imports). Exports `pqcVault`, `pqcPassphraseVault`, `pqcStream`, `pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`, `pqcArchivalSign`, `SecretKeyHandle`, `InMemoryKeyRingProvider`, `createCryptoPolicy`, `CNSA_2_0_CRYPTO_POLICY`, and `pqcStandards`.
- `pqc-for-vibe/node`: Node.js-only filesystem keyrings (`FileKeyRingProvider`, `provisionZeroLeakKeyFile`) and AST/file protocol validators (`scanCodebase`, `validateProtocolConfigFile`).
- `pqc-for-vibe/core`: Opt-in direct NIST FIPS 203 (`ML-KEM-512/768/1024` with §7.2 modulus checks), FIPS 204 (`ML-DSA-44/65/87`), and FIPS 205 (all 12 `SLH-DSA` sets) for pure-PQC CNSA 2.0 workflows.

---

## 3. Multi-Level Suite Selection & Prompt Routing Table

| Use Case / Security Profile | Recommended Suite & Module | NIST Level | Wire Overhead |
| :--- | :--- | :---: | :--- |
| **Default DB PII, KYC Files, AI/RAG Vaults** | `pqcVault` (`suite: 'x-wing'`, `algId: 0x01`) | Level 3 | `1,216 B` PK, `1,120 B` KEM ct |
| **Bandwidth-Constrained IoT / Mobile Payloads** | `pqcVault` (`suite: 'ml-kem-512-x25519'`, `algId: 0x02`, opt-in `minSecurityLevel: 1`) | Level 1 | `832 B` PK, `800 B` KEM ct |
| **Enterprise NIST Curve Compliance** | `pqcVault` (`suite: 'ml-kem-768-p256'`, `algId: 0x03`) + `pqcSign` (`suite: 'p256-ml-dsa-65'`) | Level 3 | `1,249 B` KEM PK / `1,985 B` Sig PK |
| **20+ Year Secrets / CNSA 2.0 Sovereign Alignment** | `pqcVault` (`suite: 'ml-kem-1024-x25519'` or `'ml-kem-1024-p384'`) + `pqcSign` (`'ed25519-ml-dsa-87'`) + `CNSA_2_0_CRYPTO_POLICY` | Level 5 | `1,600..1,665 B` KEM ct / `4,691 B` Sig |
| **Default Stateless Tokens, Webhooks & Licenses** | `pqcToken`, `pqcWebhook`, `pqcLicense` (`suite: 'ed25519-ml-dsa-65'`) | Level 3 | `1,984 B` PK, `3,373 B` dual sig |
| **High-Throughput Compact API Tokens** | `pqcToken` (`suite: 'ed25519-ml-dsa-44'`, opt-in `minSecurityLevel: 2`) | Level 2 | `1,344 B` PK, `2,484 B` dual sig |
| **10–30+ Year Legal Deeds & OTA Release Manifests** | `pqcArchivalSign` (`'ed25519-slh-dsa-sha2-128s'` .. all 12 FIPS 205 sets) | Level 1/3/5 | `64..96 B` PK, `7,920..49,920 B` hash sig |
| **Client Passphrase Vaults (Extensions / Mobile)** | `pqcPassphraseVault` (`Argon2id` 64 MiB + `HKDF-SHA512`) | Category 5 | `40 B` `PQP1` header + `16 B` GCM tag |
| **TLS 1.3 (`nginx.conf`) & OpenSSH (`sshd_config`)** | `validateProtocolConfigText` / MCP `validate_protocol_config` | Level 3+ | Enforces `X25519MLKEM768` & `mlkem768x25519-sha256` |

---

## 4. Zero-Leak Key Provisioning, `SecretKeyHandle` & `CryptoPolicy` Pattern

```typescript
import { CNSA_2_0_CRYPTO_POLICY, pqcVault } from 'pqc-for-vibe';
import { FileKeyRingProvider } from 'pqc-for-vibe/node';

// 1. Provision keys on disk without exposing secrets in stdout or LLM prompts:
//    npx pqc-for-vibe keygen --type all
// 2. Load active + rotated keys inside redacted SecretKeyHandles:
const keyRing = await FileKeyRingProvider.fromEnvFile('.env.pqc');

export async function encryptRow(userId: string, ssn: string): Promise<string> {
  const sealed = await pqcVault.encrypt(ssn, keyRing, {
    aadContext: `table:users|col:ssn|id:${userId}`,
  });
  return sealed.serialized;
}

export async function decryptRow(
  userId: string,
  envelope: string,
  revokedKids: readonly string[] = []
): Promise<string> {
  return pqcVault.decryptString(envelope, keyRing, {
    aadContext: `table:users|col:ssn|id:${userId}`,
    policy: {
      minSecurityLevel: 3,
      requireHybrid: true,
      revokedKeyIds: revokedKids,
    },
  });
}
```

---

## 5. Mosca HNDL Migration Order (When Refactoring Existing Codebases)

Run `npx pqc-for-vibe audit ./ --cbom cbom.json` (or MCP `audit_codebase`) and remediate in strict HNDL priority order:

1. **Priority 1A (`IMMEDIATE_CLASSICAL_VULNERABILITY`)**: Hardcoded PEM keys, `NEXT_PUBLIC_` secret leaks, `Math.random()` nonces, `alg: 'none'`, `AES-ECB`, static IVs, `MD5`/`SHA-1` password hashes.
2. **Priority 1B (`CONFIDENTIALITY_AT_REST_OR_TRANSIT` — Active HNDL Risk)**: `RSA-OAEP`, `ECDH`, standalone `X25519`/`tweetnacl.box`, and classical-only `nginx.conf` / `sshd_config` KEX (adversaries harvesting ciphertext today can decrypt retroactively once CRQCs arrive).
3. **Priority 2 (`LONG_LIVED_SIGNATURE`)**: Offline software licenses, root certificates, firmware/OTA manifests, legal PDFs.
4. **Priority 3 (`EPHEMERAL_AUTH_SIGNATURE`)**: Short-lived 15m–1h `RS256`/`ES256` session JWTs and ephemeral webhooks (complete ahead of NIST IR 8547 2030 deprecation).

---

## 6. Reference Guides & MCP Tools

- **MCP Tools**: `keygen` (zero-leak `.env.pqc`), `rotate_key`, `audit_codebase`, `lookup_pqc_standard`, `validate_protocol_config`, `test_sign`, `lookup_recipe`.
- **References**: `references/algorithm-specs.md`, `references/ecommerce-and-fintech-patterns.md`, `references/saas-ai-and-chat-patterns.md`, `references/python-recipes.md`, `references/kms-and-hsm-adapters.md`.
