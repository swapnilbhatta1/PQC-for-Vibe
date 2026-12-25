# GEMINI.md — PQC-for-Vibe Context for Gemini CLI & Code Assist

## Overview
`PQC-for-Vibe` eliminates quantum-vulnerable default cryptography in AI-generated applications by pairing `SKILL.md` architectural routing rules with a zero-misuse TypeScript SDK (`pqc-for-vibe`), a multi-language CycloneDX v1.6 CBOM scanner (`pqc-audit`), and a live stdio MCP server.

## Key Modules
- `src/vault/hybrid-vault.ts` (`pqcVault`): Flow 1 X-Wing (`ML-KEM-768 + X25519`) + `HKDF-SHA256` + `AES-256-GCM` 2-tier DEK/KEK envelope (`PQV1` binary / `pqv1$<base64url>` string).
- `src/vault/passphrase-vault.ts` (`pqcPassphraseVault`): Flow 4 `Argon2id` (64 MiB) + `HKDF-SHA512` zero-knowledge passphrase key hierarchy & local `PQP1` vault.
- `src/vault/stream-vault.ts` (`pqcStream`): Chunked 64 KiB STREAM-AEAD hybrid file encryption (`PQS1`).
- `src/sign/hybrid-sign.ts` (`pqcSign`): Flow 2 `Ed25519 + ML-DSA-65` dual-signature engine with FIPS 204 `context` domain separation and Strict AND-Verification.
- `src/sign/token.ts` (`pqcToken`): Stateless `pqt1.<payload>.<hybrid_sig>` session & entitlement tokens (forbids `alg: none`).
- `src/sign/webhook.ts` (`pqcWebhook`): Replay-protected (`timestamp` + 16-byte CSPRNG `nonce`) webhook signing & verification.
- `src/sign/license.ts` (`pqcLicense`): Offline-verifiable SaaS license keys (`.pqlic`) & QR warranty vouchers (`pqc-lic://v1/...`).
- `src/sign/archival.ts` (`pqcArchivalSign`): Flow 3 `Ed25519 + SLH-DSA-SHA2-128s` 30-year document signing over SHA-512 JSON manifests.
- `src/audit/*`: Multi-language static vulnerability scanner & CycloneDX v1.6 CBOM generator.
- `src/mcp/server.ts` & `src/cli/index.ts`: MCP server (`keygen`, `audit_codebase`, `test_sign`, `lookup_recipe`) and CLI (`init`, `keygen`, `audit`, `verify`, `mcp`).

## Rules When Generating Application Code
Follow [SKILL.md](./SKILL.md) strictly:
- Never emit RSA, ECDSA, ECDH, RS256/ES256 JWTs, or pre-standard `crystals-kyber`.
- Never expose `*_SECRET_KEY` env variables through `NEXT_PUBLIC_`, `VITE_`, or `EXPO_PUBLIC_`.
- Always bind database table, column, and row primary key into `aadContext` when calling `pqcVault.encrypt` / `pqcVault.decryptString`.
