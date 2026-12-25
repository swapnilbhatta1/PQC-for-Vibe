# GEMINI.md — PQC-for-Vibe (v1.3) Context for Gemini CLI & Code Assist

## Overview
`PQC-for-Vibe` (`pqc-for-vibe` v1.3.0) provides standardized NIST FIPS 203/204/205 hybrid cryptography, downgrade-resistant `CryptoPolicy`, zero-private-key-leak MCP & CLI tooling, an offline PQC standards registry, and an AST + Mosca HNDL + TLS/OpenSSH protocol auditor.

## Subpath Exports
- `pqc-for-vibe` (`src/index.ts`): Browser / Edge / Worker / Node universal SDK (`pqcVault`, `pqcPassphraseVault`, `pqcStream`, `pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`, `pqcArchivalSign`, `SecretKeyHandle`, `InMemoryKeyRingProvider`, `createCryptoPolicy`, `CNSA_2_0_CRYPTO_POLICY`, `pqcStandards`, `evaluateMoscaTheorem`, `validateProtocolConfigText`).
- `pqc-for-vibe/core` (`src/core/index.ts`): Opt-in pure NIST FIPS 203 (`coreKem`), FIPS 204 (`coreDsa`), and FIPS 205 (`coreSlhDsa` — all 12 parameter sets).
- `pqc-for-vibe/node` (`src/node.ts`): Node-only `FileKeyRingProvider` (`0600` `.env.pqc` & Argon2id encrypted keyrings), `provisionZeroLeakKeyFile`, `scanCodebase`, and `validateProtocolConfigFile`.

## Security Rules for Code Generation
Follow [SKILL.md](./SKILL.md):
- Never emit RSA, ECDSA, ECDH, RS256/ES256 JWTs, `crystals-kyber`, or Draft FIPS 206 `Falcon`.
- Never leak secret keys into prompts, logs, or `NEXT_PUBLIC_`/`VITE_` env vars; provision via `npx pqc-for-vibe keygen` (`.env.pqc`, mode `0600`) and wrap keys in `SecretKeyHandle` / `KeyProvider`.
- Prioritize HNDL confidentiality migrations (`CONFIDENTIALITY_AT_REST_OR_TRANSIT`, Priority 1) ahead of short-lived session token signatures (`EPHEMERAL_AUTH_SIGNATURE`, Priority 3).
