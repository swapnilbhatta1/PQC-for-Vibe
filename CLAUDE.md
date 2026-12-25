# CLAUDE.md — PQC-for-Vibe (v1.3) Project Memory & Architecture Guide

## Identity & Scope Guardrails
`PQC-for-Vibe` (`pqc-for-vibe` v1.3.0) unites reference-grade NIST FIPS 203/204/205 hybrid cryptography with zero-friction Vibe-Coding guardrails across Node.js, Bun, Deno, Cloudflare Workers, Vercel Edge, and Browsers.

- **100% v1.0.0 Backward Compatibility**: Frozen v1.0.0 wire formats (`PQV1` `algId=0x01`, `PQP1`, `PQS1`, `pqt1`, `PQLIC-` / `.pqlic`) are locked permanently by `tests/backward-compat-v1.0.test.ts`.
- **Strict Runtime Portability**: `src/index.ts` (`dist/index.js`) and `src/core/index.ts` (`dist/core.js`) must contain **zero** `node:fs`, `node:path`, or `node:child_process` imports (enforced in CI). Node filesystem keyrings and file scanners live under `src/node.ts` (`pqc-for-vibe/node`), `src/cli/*`, and `src/mcp/*`.
- **Zero Cloud/Native Dependency Bloat**: Only `@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, `@modelcontextprotocol/sdk`, and `zod` in runtime `dependencies`; `fast-check`, `typescript`, `vitest`, and `tsup` in `devDependencies`.

## Commands
- `npm run typecheck` — Strict TypeScript compiler check (`tsc --noEmit`).
- `npm test` — Full Vitest suite (v1.0 backward-compat, vault/sign/scanner, policy/keys/zero-leak MCP, AST/HNDL/protocol configs, and PQC Testing Lab).
- `npm run test:lab` — Dedicated NIST ACVP KATs, Wycheproof modulus/oracle/split-tamper matrix, and `fast-check` property fuzzing (`tests/lab/*`).
- `npm run bench` — Multi-level (NIST Level 1/2/3/5) throughput benchmarks.
- `npm run build` — Bundles `.`, `./core`, `./node` (ESM + CJS + `.d.ts`) and `./dist/cli.js`.
- `npm run audit:self` — Strict AST + HNDL self-audit (`node ./dist/cli.js audit ./src --strict`).

## Core Architectural Invariants
1. **FIPS 203 §7.2 Modulus Validation**: Every pure and hybrid ML-KEM encapsulation checks all 12-bit polynomial coefficients `< q (3329)` before lattice math.
2. **Draft FIPS 206 Exclusion**: `FN-DSA` / `Falcon` is intentionally excluded from production suites due to draft status and IEEE-754 floating-point Gaussian sampling side-channel risks in JS.
3. **Zero-Private-Key-Leak Tooling**: MCP `keygen`/`rotate_key` and default CLI `keygen` save secrets directly to `.env.pqc` (`0o600`) + update `.gitignore`, never emitting secret keys into LLM prompt outputs or stdout. Runtime keys wrap in `SecretKeyHandle` (auto-redacted `inspect`/`toJSON` + `.zeroize()`).
4. **Downgrade-Resistant `CryptoPolicy`**: Enforces `minSecurityLevel`, `requireHybrid`, `allowed*Suites`, `allowedKeyIds`, and `revokedKeyIds` before expensive lattice verification/decapsulation.
