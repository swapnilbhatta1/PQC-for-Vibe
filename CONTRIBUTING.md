# Contributing to PQC-for-Vibe

Thank you for helping make post-quantum cryptography effortless and misuse-resistant for developers and AI coding agents.

## Strict Cryptographic Grounding Principles

Every contribution to `PQC-for-Vibe` is governed by four non-negotiable rules:

1. **Never Roll Your Own Primitives**: We do not accept custom lattice math, custom hash functions, custom elliptic curves, or unstandardized draft algorithms. All asymmetric primitives must come from audited, NIST-standardized implementations (`@noble/post-quantum`, `@noble/curves`, `@noble/hashes`, WebCrypto `crypto.subtle`, or `liboqs` in Python reference recipes).
2. **Mandatory Hybrid Defense-in-Depth**: Every public-key flow must combine a battle-tested classical primitive (`X25519` or `Ed25519`) with a NIST FIPS post-quantum standard (`ML-KEM-768` [FIPS 203], `ML-DSA-65` [FIPS 204], or `SLH-DSA-SHA2-128s` [FIPS 205]). Never add flags that allow single-algorithm downgrade during verification or decapsulation.
3. **Domain Separation & Contextual AAD**: Every signature scheme must bind an explicit domain-separation context string (`<= 255` bytes) across both classical and post-quantum transcripts. Every AEAD envelope must cryptographically bind the canonical binary header and caller-supplied `aadContext`.
4. **Uniform Error Semantics**: Decryption and verification failures must never leak timing or padding/decapsulation oracles. Always zeroize ephemeral secret buffers (`DEK`, `KEK`, `sharedSecret`) in `finally` blocks and throw uniform constant-message errors (`PqcAuthenticationError`).

## Local Development Workflow

### Prerequisites

- Node.js `>= 20.0.0` (tested on Node 20, 22, and 24)
- npm `>= 10.0.0`

### Setup & Verification

```bash
git clone https://github.com/swapnilbhatta1/PQC-for-Vibe.git
cd PQC-for-Vibe
npm install
npm run typecheck
npm test
npm run build
```

### Running Benchmarks & Examples

```bash
# Run cryptographic throughput benchmarks
npm run bench

# Run end-to-end runnable domain examples
npx tsx examples/ecommerce-pii-and-warranty.ts
npx tsx examples/saas-license-and-token.ts
npx tsx examples/fintech-webhook-signing.ts
```

## Testing Requirements for Pull Requests

Any PR touching `src/vault/`, `src/sign/`, or `src/utils/` must include:

- Positive round-trip tests (binary + prefixed string serialization).
- Bit-flip tamper tests across every wire segment (header, `kid`, salt, IVs, KEM ciphertext, wrapped DEK, payload ciphertext, and `aadContext`).
- Partial-forgery tests proving that corrupting **either** the classical half **or** the post-quantum half of a hybrid signature causes verification to fail.
- Cross-domain replay tests proving a signature from one module (`pqcWebhook`) cannot verify in another (`pqcToken` or `pqcLicense`).

## Adding Scanner Detection Rules (`pqc-audit`)

When adding detection patterns to `src/audit/rules.ts`:

- Classify immediate exploit risks (hardcoded keys, `alg: "none"`, `Math.random()` secrets, `ECB` mode, exposed `NEXT_PUBLIC_` secrets) as `critical`.
- Classify quantum-vulnerable asymmetric algorithms (`RSA`, `ECDSA`, `ECDH`, `RS256`, `ES256`, `secp256k1`, deprecated `crystals-kyber`) as `high`.
- Include a concrete replacement snippet showing the equivalent `pqc-for-vibe` API call and map the finding to a valid CycloneDX CBOM cryptographic asset descriptor.
- Add regression test fixtures in `tests/scanner.test.ts`.

## Reporting Security Vulnerabilities

Please **do not** open public GitHub issues for suspected security vulnerabilities. Follow the private disclosure instructions in [SECURITY.md](./SECURITY.md).
