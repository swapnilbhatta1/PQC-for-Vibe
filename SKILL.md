---
name: pqc-for-vibe
description: Use when implementing or reviewing hybrid post-quantum encryption, signatures, webhook verification, licenses, local key rotation or cryptographic migration in a JS or TypeScript project using PQC-for-Vibe.
---

# PQC-for-Vibe 2

## Before editing

1. Identify the data, retention period, trust boundaries, existing key store and protocol requirements. Keep interoperability with third-party JWT, TLS, wallet and payment systems. Ask before changing wire formats.
2. Check the local SDK with `npm ls pqc-for-vibe` and `npx --no-install pqc-for-vibe --version`. This skill contains instructions. It cannot install or start a server by itself. Use an approved v2 package or build a reviewed checkout with `npm ci`, `npm run build` and `npm pack`, then install that tarball in the application. Do not fetch an unverified package by name.
3. Never read, print, paste, commit or request private keys, seed strings, passphrases, entire keypair objects or real environment files. Keep keys outside the model context and client bundles. Use synthetic test data and a disposable workspace. Never rotate, replace or revoke existing keys without explicit authorization and a tested recovery plan.
4. For a new workspace only, provision the requested family with `npx --no-install pqc-for-vibe keygen --type vault` or `--type sign`. The local env file is plaintext. Protect the directory and check Git exclusion. The MCP tools `keygen` and `rotate_key` return public metadata. Keep the MCP root restricted to the intended project.

## Choose an API

| Goal | Start here |
|---|---|
| Encrypt application data | `pqcVault` with default X-Wing. Bind trusted tenant, resource and field identifiers in `aadContext`. Preserve the exact context for decryption. |
| Large files | `pqcStream`. Write to a temporary destination. Publish only after complete successful decryption. |
| Tokens, licenses and detached signatures | `pqcToken`, `pqcLicense` and `pqcSign` default to Ed25519 + ML-DSA-65. Use a scoped purpose, pin verification keys and check issuer, audience and expiry. Use certificate files for offline delivery. |
| Webhooks | Verify the exact raw body before parsing. `verifyPayload` has a bounded process-local cache. For replicas or restarts use `verifyWithStore` with atomic insert-if-absent and TTL. Commit each verified business event at most once. |
| Archival documents | `pqcArchivalSign` combines Ed25519 and SLH-DSA. Plan timestamping, retention and renewal separately. |
| Passphrase vault | `pqcPassphraseVault` uses Argon2id. Choose a high-entropy passphrase and protect recovery data. |
| Key management | `FileKeyRingProvider` from `pqc-for-vibe/node` on trusted Node servers. Load active and historical keys, dispose handles after use. For managed systems review [adapter sketches](references/kms-and-hsm-adapters.md). |

Use `secretKeyHandle`, a provider or a suite-bearing signing object. Untagged signing seeds and ambiguous 4,064-byte keys require their original `suite`. Reject key mismatches. Specify `policy` on encryption, decryption and verification when required, including approved suites, minimum category and revoked key IDs. Policy is opt-in. Keep both signature checks. Use published primitives through maintained libraries. Avoid project-specific experimental KEM variants for new deployments.

## Verification

- Test the intended round trip, incorrect AAD, duplicate webhook, expired token, wrong verification key, reload after rotation and recovery of existing records where applicable.
- Use `npx --no-install pqc-for-vibe audit ./src --strict` or MCP `audit_codebase`. Check skipped inputs, analysis engine and protocol findings. Prioritize exposed secrets and long-lived confidential data. A heuristic score cannot establish compliance.
- MCP also supports `lookup_recipe`, `lookup_pqc_standard`, `validate_protocol_config` and `test_sign`. Verify current standards before making regulatory claims.
- Document remaining gaps. This project has no independent security audit or NIST validation.

See [algorithm and wire sizes](references/algorithm-specs.md), [payments](references/ecommerce-and-fintech-patterns.md), [SaaS and files](references/saas-ai-and-chat-patterns.md) and [Python integration notes](references/python-recipes.md).
