# PQC Testing Lab — Cryptographic Test Vector Provenance & Interoperability Specification

This directory contains deterministic Known-Answer Test (KAT) vectors and cross-language wire interoperability fixtures verified by `npm run test:lab`.

---

## 1. `nist-acvp-kat.json` — Standardized NIST FIPS 203 / 204 / 205 KAT Fixtures

### Provenance & Standards Alignment

- **FIPS 203 (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`)**:
  - Specification: [NIST FIPS 203 (Final, August 13, 2024)](https://csrc.nist.gov/pubs/fips/203/final) — Algorithms 16 (`ML-KEM.KeyGen_internal(d, z)`), 17 (`ML-KEM.Encaps_internal(ek, m)`), and 18 (`ML-KEM.Decaps_internal(dk, c)`).
  - Upstream ACVP Reference: [usnistgov/ACVP-Server (`ML-KEM-keyGen-FIPS203` & `ML-KEM-encapDecap-FIPS203`, release v1.1.0.38+)](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).
  - Includes both valid decapsulation shared-secret checks and Fujisaki-Okamoto implicit-rejection checks (`corruptedCt0ImplicitRejectSecretHex`) verifying deterministic pseudorandom rejection output on modified ciphertexts.

- **FIPS 204 (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`)**:
  - Specification: [NIST FIPS 204 (Final, August 13, 2024)](https://csrc.nist.gov/pubs/fips/204/final) — Algorithm 1 (`ML-DSA.KeyGen`), Algorithm 2 (`ML-DSA.Sign` with domain-separation `ctx` in both deterministic `rnd = 0^32` and hedged `rnd` modes), and Algorithm 3 (`ML-DSA.Verify`).
  - Upstream ACVP Reference: [usnistgov/ACVP-Server (`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, release v1.1.0.38+)](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).

- **FIPS 205 (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128f`, `SLH-DSA-SHA2-256s`)**:
  - Specification: [NIST FIPS 205 (Final, August 13, 2024)](https://csrc.nist.gov/pubs/fips/205/final) — Algorithms 21, 22 (`addrnd = 0^n` deterministic pure FIPS 205 mode with `ctx`), and 24.
  - Upstream ACVP Reference: [usnistgov/ACVP-Server (`SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigGen-FIPS205`, `SLH-DSA-sigVer-FIPS205`, release v1.1.0.38+)](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files).

> **Important Disclosure**: Validation against NIST ACVP algorithm test vectors verifies mathematical compliance with FIPS 203, FIPS 204, and FIPS 205 specifications. It does **not** constitute a NIST/CMVP FIPS 140-3 cryptographic module certification. See [`SECURITY.md`](../../../SECURITY.md) for the complete Cryptographic Assurance & Limitations Matrix.

---

## 2. `golden-envelopes-v1.json` — Cross-Language Wire Interoperability Vectors

Provides deterministic end-to-end wire payloads for polyglot backends (Python `liboqs-python` + `cryptography`, Go `cloudflare/circl`, Rust `ml-kem` / `ml-dsa` + `aes-gcm`) covering:

- **All 5 `PQV1` Hybrid KEM Envelope Suites (`algId = 0x01..0x05`)**:
  - `0x01`: `x-wing` (`ML-KEM-768 + X25519`, Level 3)
  - `0x02`: `ml-kem-512-x25519` (`ML-KEM-512 + X25519`, Level 1)
  - `0x03`: `ml-kem-768-p256` (`ML-KEM-768 + P-256`, Level 3)
  - `0x04`: `ml-kem-1024-x25519` (`ML-KEM-1024 + X25519`, Level 5)
  - `0x05`: `ml-kem-1024-p384` (`ML-KEM-1024 + P-384`, Level 5)
- **All 4 Hybrid Signature Suites (`sig:0x01..0x04`)**:
  - `ed25519-ml-dsa-44` (Level 2), `ed25519-ml-dsa-65` (Level 3), `p256-ml-dsa-65` (Level 3), and `ed25519-ml-dsa-87` (Level 5) across `PQT1` tokens, `PQLIC` licenses, and `v1` signed webhook headers.
