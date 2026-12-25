# CLAUDE.md — PQC-for-Vibe Project Memory & Cryptographic Guidelines

## Mission
`PQC-for-Vibe` (`pqc-for-vibe`) is the open-source Post-Quantum Cryptography Agent Skill, Hybrid FIPS 203/204/205 SDK, CycloneDX CBOM Auditor, and MCP Server for Vibe Coding.

## Architecture & Commands
- `npm install` — Install dependencies (`@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, `@modelcontextprotocol/sdk`, `zod`).
- `npm run typecheck` — Strict TypeScript verification (`tsc --noEmit`).
- `npm test` — Run full Vitest unit, bit-flip tamper, partial-forgery, cross-context replay, and scanner test suites.
- `npm run bench` — Run Vitest cryptographic throughput benchmarks.
- `npm run build` — Bundle ESM (`dist/index.js`), CJS (`dist/index.cjs`), `.d.ts` declarations, and executable CLI (`dist/cli.js`) via `tsup`.
- `node ./dist/cli.js audit ./src --strict` — Self-audit the codebase for quantum readiness.

## Cryptographic Invariants (Never Violate)
1. **Zero Custom Primitives**: Use only `@noble/post-quantum` (`ml_kem768_x25519`, `ml_dsa65`, `slh_dsa_sha2_128s`), `@noble/curves` (`ed25519`, `x25519`), `@noble/hashes` (`sha256`, `sha512`, `hkdf`, `argon2idAsync`), and WebCrypto `crypto.subtle` (`AES-GCM` 256-bit).
2. **Mandatory Hybrid Mode**:
   - Flow 1 (`src/vault/hybrid-vault.ts`): X-Wing (`ML-KEM-768 + X25519`) + `HKDF-SHA256` (`pqc-vibe:envelope:kek:v1`) + `AES-256-GCM` 2-tier DEK/KEK envelope with 53-byte `PQV1` header and `SHA256(header || aadContext)` AAD binding.
   - Flow 2 (`src/sign/*`): `Ed25519 (64B) || ML-DSA-65 (3,309B)` = 3,373B dual signature with mandatory FIPS 204 `context` (`<= 255B`) bound across both Ed25519 and ML-DSA-65 transcripts, and **Strict AND-Verification**.
   - Flow 3 (`src/sign/archival.ts`): `Ed25519 (64B) || SLH-DSA-SHA2-128s (7,856B)` = 7,920B dual signature over canonical SHA-512 document manifest (`pqc-vibe:archival:v1`).
   - Flow 4 (`src/vault/passphrase-vault.ts`): `Argon2id` (64 MiB, 3 passes, 1 lane, 64B output) -> `HKDF-SHA512` split into `hybridKemSeed` (32B) and `localMasterKey` (32B).
3. **Uniform Oracle-Free Errors & Zeroization**:
   - Always `zeroize()` ephemeral `DEK`, `KEK`, `sharedSecret`, and seed buffers inside `finally` blocks.
   - All envelope decryption/authentication failures must throw `PqcAuthenticationError("Envelope authentication failed")`.
   - `pqcToken.verify` and `pqcLicense.verify` return verified claims or literal `false` (never a truthy `{ valid: false }` object).
