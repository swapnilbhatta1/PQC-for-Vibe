# Security Policy & Cryptographic Threat Model

## Cryptographic Grounding & Standards Compliance

`PQC-for-Vibe` (`pqc-for-vibe`) enforces a strict **Zero Custom Primitives** policy. Every cryptographic construction composes audited, peer-reviewed upstream implementations of finalized NIST and IETF standards:

| Layer | Standard | Algorithm | Upstream Implementation |
| :--- | :--- | :--- | :--- |
| Post-Quantum KEM | NIST FIPS 203 | `ML-KEM-768` (Category 3) | `@noble/post-quantum` |
| Classical KEM | IETF RFC 7748 | `X25519` | `@noble/curves` |
| Hybrid KEM Combiner | IETF CFRG X-Wing | `ml_kem768_x25519` (`SHA3-256`) | `@noble/post-quantum/hybrid.js` |
| Post-Quantum Signature | NIST FIPS 204 | `ML-DSA-65` (Category 3) | `@noble/post-quantum` |
| Archival PQ Signature | NIST FIPS 205 | `SLH-DSA-SHA2-128s` (Stateless Hash) | `@noble/post-quantum` |
| Classical Signature | IETF RFC 8032 | `Ed25519` (Strict non-malleable `zip215: false`) | `@noble/curves` |
| Authenticated Symmetric AEAD | NIST SP 800-38D | `AES-256-GCM` (96-bit IV, 128-bit tag) | Native WebCrypto (`crypto.subtle`) |
| Key Derivation & Hashing | RFC 5869 / FIPS 180-4 / RFC 9106 | `HKDF-SHA256`, `HKDF-SHA512`, `SHA-512`, `Argon2id` | `@noble/hashes` |

---

## Hybrid Defense-in-Depth Guarantee

All asymmetric operations in `pqc-for-vibe` execute in **Mandatory Hybrid Mode**:

- **Confidentiality (`pqcVault`, `pqcStream`)**: An adversary must break **both** `ML-KEM-768` (Module Learning With Errors) **and** `X25519` (Elliptic Curve Diffie-Hellman) to recover the 32-byte Key Encryption Key (`KEK`). If a Cryptographically Relevant Quantum Computer (CRQC) breaks `X25519` via Shor's algorithm, `ML-KEM-768` protects the envelope against Harvest-Now, Decrypt-Later (HNDL) attacks. Conversely, if an unforeseen algebraic weakness were ever discovered in lattice KEMs, `X25519` maintains full classical confidentiality.
- **Integrity & Authenticity (`pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`, `pqcArchivalSign`)**: Verification enforces a **Strict AND Rule** (`edValid && pqValid`) with length-prefixed domain-separation contexts across both halves. Forging a token, license, or webhook requires breaking **both** `Ed25519` **and** `ML-DSA-65` (or `SLH-DSA-SHA2-128s`) simultaneously under the exact target domain context.

---

## Side-Channel & Runtime Environment Disclosures

In alignment with upstream `@noble/post-quantum` security disclosures, engineering teams should evaluate the following runtime characteristics against their threat model:

1. **Fujisaki-Okamoto Implicit Rejection & Oracle Safety**:
   `ML-KEM-768` uses implicit rejection during decapsulation: corrupted KEM ciphertexts do not throw early errors, instead producing a deterministic pseudorandom secret that causes WebCrypto `AES-256-GCM` key-unwrapping to fail authentication. `decryptVault()`, `decryptStream()`, and `unsealWithPassphrase()` catch all structural and AEAD errors and emit one uniform `PqcAuthenticationError("Envelope authentication failed")` message to prevent chosen-ciphertext (CCA2) format/padding oracles.
2. **JavaScript / V8 JIT Timing Considerations**:
   While `@noble/*` avoids secret-dependent branches and table lookups wherever possible in JavaScript, high-level JIT-compiled runtimes (V8, JavaScriptCore, SpiderMonkey) and garbage collectors do not provide formal machine-code constant-time guarantees against co-located microarchitectural side-channel attackers (e.g., Prime+Probe or Spectre variants inside shared hostile multi-tenant CPU cores), and JavaScript `Uint8Array.fill(0)` zeroization cannot wipe copies made internally by a moving GC prior to zeroization.
3. **Hardware AES-NI Acceleration**:
   Bulk symmetric encryption (`AES-256-GCM`) delegates directly to the host platform's native C/C++/Rust WebCrypto (`globalThis.crypto.subtle`), utilizing hardware AES-NI / ARMv8 Crypto Extensions for constant-time, high-throughput authenticated encryption.
4. **High-Assurance / National-Security Hardware Threat Models**:
   For workloads defending against physical power/EM fault injection (hedged randomness is enabled by default on all signatures) or hostile co-tenant CPU cache attacks in national-security or root-CA environments, isolate signing/decapsulation inside dedicated hardware/VMs, native constant-time C libraries (`liboqs` / BoringSSL; see [references/python-recipes.md](./references/python-recipes.md)), or FIPS 140-3 Level 3+ Hardware Security Modules (HSMs).

---

## Supply-Chain Provenance

Official releases of `pqc-for-vibe` are published via GitHub Actions OIDC Trusted Publishing with Sigstore provenance attestations (`npm publish --provenance --access public`). Consumers can verify package provenance via:

```bash
npm audit signatures
```

---

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes (Active support & security patches) |

## Reporting a Vulnerability

**Please do not open public GitHub issues for suspected cryptographic or security vulnerabilities.**

Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/swapnilbhatta1/PQC-for-Vibe/security/advisories/new). Include:

- Affected module and version (`src/vault/*`, `src/sign/*`, `src/audit/*`, `src/mcp/*`).
- Minimal reproduction script or malformed wire vector demonstrating the issue.
- Impact assessment (confidentiality, signature forgery, domain-separation bypass, or DoS).

We acknowledge all valid reports within **48 hours** and coordinate patched releases and CVE advisories with full credit to reporters.
