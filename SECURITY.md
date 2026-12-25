# Security Policy, Cryptographic Assurance & Limitations Matrix

## 1. Cryptographic Grounding & Standards Alignment

`PQC-for-Vibe` (`pqc-for-vibe` v1.3.0) enforces a strict **Zero Custom Primitives** policy. Every asymmetric and symmetric operation composes well-established, transparent upstream implementations of finalized NIST and IETF standards:

| Layer | Standard | Algorithms Implemented | Upstream Implementation & Audit Posture |
| :--- | :--- | :--- | :--- |
| Post-Quantum KEM | NIST FIPS 203 | `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (+ §7.2 modulus checks) | `@noble/post-quantum` *(author self-audited v0.6.1; NIST ACVP, Wycheproof & daily differential fuzzing)* |
| Classical KEM / ECDH | RFC 7748 / FIPS 186-5 | `X25519`, `P-256`, `P-384` | `@noble/curves` *(independently third-party audited)* |
| Hybrid KEM Combiners | IETF CFRG X-Wing / SP 800-227 | `ml_kem768_x25519`, `ml_kem512_x25519`, `ml_kem768_p256`, `ml_kem1024_x25519`, `ml_kem1024_p384` | `@noble/post-quantum/hybrid.js` |
| Post-Quantum Signatures | NIST FIPS 204 | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (+ hedged randomness & `context`) | `@noble/post-quantum` *(author self-audited v0.6.1; NIST ACVP & Wycheproof verified)* |
| Archival PQ Signatures | NIST FIPS 205 | All 12 `SLH-DSA` SHA2 & SHAKE parameter sets | `@noble/post-quantum` *(author self-audited v0.6.1; NIST ACVP verified)* |
| Classical Signatures | RFC 8032 / FIPS 186-5 | `Ed25519` (`zip215: false`), `ECDSA-P256-SHA256` (`lowS: true`) | `@noble/curves` *(independently third-party audited)* |
| Authenticated AEAD | NIST SP 800-38D | `AES-256-GCM` (96-bit CSPRNG IV, 128-bit authentication tag) | Native WebCrypto (`crypto.subtle` — host C/C++/Rust engine) |
| KDF & Memory-Hard Hashing | RFC 5869 / RFC 9106 | `HKDF-SHA256`, `HKDF-SHA512`, `SHA-512`, `Argon2id` | `@noble/hashes` *(independently third-party audited)* |

---

## 2. Explicit Cryptographic Assurance & Limitations Matrix

We believe serious security engineering requires complete honesty about what a JavaScript/TypeScript library can and cannot guarantee:

| Security Property | What `pqc-for-vibe` Guarantees | Honest Limitation & Operational Boundary |
| :--- | :--- | :--- |
| **NIST FIPS 203 / 204 / 205 Compliance & Audit Status** | Mathematically compliant with finalized FIPS 203, FIPS 204, and FIPS 205 specifications, continuously verified against deterministic ACVP KAT vectors (`npm run test:lab`), Wycheproof modulus/tamper matrices, and `fast-check` fuzzing. | **Independent Audit & CMVP Status:** While `@noble/curves` and `@noble/hashes` have undergone independent third-party audits, upstream `@noble/post-quantum` (`0.8.1`) is currently author self-audited (`v0.6.1`) with ACVP reproducibility & differential fuzzing, and `pqc-for-vibe` itself has not yet undergone an independent third-party audit (a key roadmap goal). Furthermore, pure JS/TS packages are **not CMVP FIPS 140-3 validated hardware/firmware modules**; regulated federal workloads requiring a FIPS 140-3 certificate number must delegate to a certified HSM (`references/kms-and-hsm-adapters.md`). |
| **Hybrid Defense-in-Depth** | Mandatory Classical + Post-Quantum hybrid mode by default across `pqcVault`, `pqcStream`, `pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`, and `pqcArchivalSign`. An attacker must break **both** classical ECC and NIST PQC simultaneously. | Pure-PQC primitives in `pqc-for-vibe/core` remove the classical safety net and should only be used when explicitly required by pure-PQC CNSA 2.0 profiles or protocol testing. |
| **Chosen-Ciphertext (CCA2) & Downgrade Protection** | FIPS 203 §7.2 encapsulation-key modulus checks (`coeff < 3329`), Fujisaki-Okamoto implicit rejection, uniform `PqcAuthenticationError("Envelope authentication failed")` oracle resistance, and `CryptoPolicy` suite/level/`revokedKeyIds` enforcement before lattice math. | Application developers must still supply row-unique `aadContext` strings (e.g. `table:users\|col:ssn\|id:42`) so attackers with database write access cannot swap valid ciphertexts across rows. |
| **Constant-Time Execution & Timing Side-Channels** | Native WebCrypto `AES-256-GCM` utilizes hardware AES-NI / ARMv8 CE instructions, `constantTimeEqual` avoids early byte-comparison branches, `@noble/*` avoids secret-dependent table lookups, and Draft FIPS 206 (`Falcon` / `FN-DSA`) is **intentionally excluded** due to IEEE-754 float Gaussian sampling leaks. | **JavaScript JIT Compilers Cannot Guarantee Hardware Constant-Time Execution.** V8, SpiderMonkey, and JavaScriptCore dynamically recompile hot bytecode and may introduce microarchitectural timing variations observable by co-resident L1-cache / Prime+Probe / Spectre attackers sharing the same physical CPU core. Isolate high-value private keys inside dedicated VMs, native constant-time C enclaves (`liboqs`), or FIPS 140-3 Level 3+ HSMs. |
| **Memory Zeroization & AI Prompt Leak Prevention** | `SecretKeyHandle` hides key bytes inside private fields (`#secretBytes`), auto-redacts `console.log` / `util.inspect` / `JSON.stringify`, and `.zeroize()` overwrites `Uint8Array` backing buffers with zeros. MCP `keygen`/`rotate_key` tools save secrets directly to `0600` `.env.pqc` files and **never** emit secret keys into LLM prompt windows. | **Moving Garbage Collectors.** While `Uint8Array` backing stores (`ArrayBuffer`) are allocated outside V8's moving pointer heap in modern runtimes, intermediate JS strings (such as Base64URL env variables or UTF-8 passphrases) are immutable and managed by the GC until reclaimed. Prefer binary `Uint8Array` + `SecretKeyHandle` lifecycles over long-lived JS strings. |

---

## 3. Supply-Chain Provenance

Official releases of `pqc-for-vibe` are published via GitHub Actions OIDC Trusted Publishing with Sigstore provenance attestations (`npm publish --provenance --access public`). Consumers can verify package provenance via:

```bash
npm audit signatures
```

---

## 4. Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.3.x` | Yes (Active support, Lab KAT verification & security patches) |
| `1.0.x` | Wire-format backward compatible with `1.3.x`; upgrade to `>=1.3.0` recommended for Zero-Leak MCP & `CryptoPolicy` |

---

## 5. Reporting a Vulnerability

**Please do not open public GitHub issues for suspected cryptographic or security vulnerabilities.**

Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/swapnilbhatta1/PQC-for-Vibe/security/advisories/new). Include:

- Affected module and version (`src/core/*`, `src/vault/*`, `src/sign/*`, `src/policy/*`, `src/keys/*`, `src/audit/*`, `src/mcp/*`).
- Minimal reproduction script or malformed wire vector demonstrating the issue.
- Impact assessment (confidentiality, signature forgery, policy downgrade, prompt secret leak, or DoS).

We acknowledge valid reports within **48 hours** and coordinate patched releases and advisories with full credit to reporters.
