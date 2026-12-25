# Post-Quantum Multi-Level Hybrid Algorithm & Wire Format Specifications (v1.3)

This reference documents exact byte sizes, wire `algId` assignments, FIPS 203 §7.2 validation rules, domain-separation labels, and transport sizing notes across `pqc-for-vibe` v1.0 → v1.3.

---

## 1. Multi-Level Hybrid Suite Matrix

### 1.1 Hybrid Key Encapsulation Suites (`pqcVault` / `PQV1` & `pqcStream` / `PQS1`)

All 5 Hybrid KEM suites use a 32-byte expandable root seed, validate every 12-bit ML-KEM polynomial coefficient `< q = 3329` per **NIST FIPS 203 §7.2** prior to encapsulation, and derive a 32-byte KEK via `HKDF-SHA256` (`info = "pqc-vibe:envelope:kek:v1"`) to wrap an ephemeral 32-byte `AES-256-GCM` DEK:

| Suite ID | `PQV1` `algId` | `PQS1` `algId` | Construction | NIST Level | Public Key | KEM Ciphertext | Intended Use Case |
| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :--- |
| **`x-wing`** *(Default)* | `0x01` | `0x02` | `ML-KEM-768 + X25519` (`SHA3-256` X-Wing) | Level 3 | **1,216 B** | **1,120 B** | v1.0.0 compatible DB PII, KYC files, E2EE vault |
| **`ml-kem-512-x25519`** | `0x02` | `0x12` | `ML-KEM-512 + X25519` (`SHA3-256` labeled) | Level 1 | **832 B** | **800 B** | Bandwidth-constrained IoT & mobile payloads |
| **`ml-kem-768-p256`** | `0x03` | `0x13` | `ML-KEM-768 + P-256` (`SHA3-256` labeled) | Level 3 | **1,249 B** | **1,153 B** | Enterprise NIST curve compliance environments |
| **`ml-kem-1024-x25519`** | `0x04` | `0x14` | `ML-KEM-1024 + X25519` (`SHA3-256` labeled) | Level 5 | **1,600 B** | **1,600 B** | High-security long-horizon secrets (20+ yr shelf life) |
| **`ml-kem-1024-p384`** | `0x05` | `0x15` | `ML-KEM-1024 + P-384` (`SHA3-256` labeled) | Level 5 | **1,665 B** | **1,665 B** | CNSA 2.0 / sovereign financial & defense alignment |

### 1.2 Hybrid Digital Signature Suites (`pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`)

All 4 Hybrid Signature suites have **mutually unique public key byte lengths** (`1,344`, `1,984`, `1,985`, `2,624` bytes), enabling zero-trust verifier suite resolution directly from the verifier's pinned public key without trusting attacker-controlled wire headers:

| Suite ID | `sigAlgId` | Construction | NIST Level | Public Key | Expanded SK (Seed) | Dual Signature | Intended Use Case |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| **`ed25519-ml-dsa-44`** | `0x01` | `Ed25519 + ML-DSA-44` | Level 2 | **1,344 B** | `2,592 B` (`64 B`) | **2,484 B** | Compact high-throughput API & session tokens |
| **`ed25519-ml-dsa-65`** *(Default)* | `0x02` | `Ed25519 + ML-DSA-65` | Level 3 | **1,984 B** | `4,064 B` (`64 B`) | **3,373 B** | v1.0.0 default tokens, webhooks, licenses |
| **`p256-ml-dsa-65`** | `0x03` | `ECDSA-P256-SHA256 + ML-DSA-65` | Level 3 | **1,985 B** | `4,064 B` (`64 B`) | **3,373 B** | Enterprise X.509/PKI-aligned dual signatures |
| **`ed25519-ml-dsa-87`** | `0x04` | `Ed25519 + ML-DSA-87` | Level 5 | **2,624 B** | `4,928 B` (`64 B`) | **4,691 B** | Root manifests, firmware signing, CNSA 2.0 ledgers |

### 1.3 Archival Hash-Based Dual Signature Suites (`pqcArchivalSign` — All 12 FIPS 205 Sets)

Pairs `Ed25519` (`32B` PK, `64B` sig) with all 12 finalized NIST FIPS 205 `SLH-DSA` SHA2 and SHAKE stateless hash-based parameter sets (`arch:0x01..0x0C`):

| Archival Suite ID | `archAlgId` | NIST Level | Combined PK | Combined SK | Dual Signature | Profile |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **`ed25519-slh-dsa-sha2-128s`** *(Default)* | `0x01` | Level 1 | **64 B** | `96 B` | **7,920 B** | Compact SHA-256 archival default |
| **`ed25519-slh-dsa-sha2-128f`** | `0x02` | Level 1 | **64 B** | `96 B` | **17,152 B** | Fast-signing SHA-256 |
| **`ed25519-slh-dsa-sha2-192s`** | `0x03` | Level 3 | **80 B** | `128 B` | **16,288 B** | Category 3 compact SHA-2 |
| **`ed25519-slh-dsa-sha2-192f`** | `0x04` | Level 3 | **80 B** | `128 B` | **35,728 B** | Category 3 fast SHA-2 |
| **`ed25519-slh-dsa-sha2-256s`** | `0x05` | Level 5 | **96 B** | `160 B` | **29,856 B** | Category 5 compact SHA-2 |
| **`ed25519-slh-dsa-sha2-256f`** | `0x06` | Level 5 | **96 B** | `160 B` | **49,920 B** | Category 5 fast SHA-2 |
| **`ed25519-slh-dsa-shake-128s`** | `0x07` | Level 1 | **64 B** | `96 B` | **7,920 B** | Compact SHAKE256 |
| **`ed25519-slh-dsa-shake-128f`** | `0x08` | Level 1 | **64 B** | `96 B` | **17,152 B** | Fast SHAKE256 |
| **`ed25519-slh-dsa-shake-192s`** | `0x09` | Level 3 | **80 B** | `128 B` | **16,288 B** | Category 3 compact SHAKE256 |
| **`ed25519-slh-dsa-shake-192f`** | `0x0A` | Level 3 | **80 B** | `128 B` | **35,728 B** | Category 3 fast SHAKE256 |
| **`ed25519-slh-dsa-shake-256s`** | `0x0B` | Level 5 | **96 B** | `160 B` | **29,856 B** | Category 5 compact SHAKE256 |
| **`ed25519-slh-dsa-shake-256f`** | `0x0C` | Level 5 | **96 B** | `160 B` | **49,920 B** | Category 5 fast SHAKE256 |

### 1.4 Intentionally Excluded: Draft FIPS 206 (`FN-DSA` / `Falcon`)

`FN-DSA` (`Falcon-512` / `Falcon-1024`) is **intentionally excluded** from production suites:
1. NIST FIPS 206 remains an unfinalized draft specification.
2. Falcon signature generation relies on 64-bit IEEE-754 floating-point discrete Gaussian sampling over FFT trees, introducing severe timing and rounding side-channel hazards in JIT-compiled JavaScript runtimes.

---

## 2. Binary Wire Layouts (`PQV1`, `PQS1`, `PQP1`)

### 2.1 `PQV1` Hybrid Envelope (`pqcVault`)

```text
Offset   Length        Field             Description
------   -----------   ---------------   -------------------------------------------------------------
0        4 B           magic             ASCII "PQV1" (0x50 0x51 0x56 0x31)
4        1 B           algId             0x01..0x05 (selects exact Hybrid KEM suite)
5        8 B           kid               SHA-256(recipientPublicKey)[0..8] for KeyProvider routing
13       16 B          hkdfSalt          CSPRNG salt for HKDF-SHA256 KEK derivation
29       12 B          wrapIv            CSPRNG 96-bit IV for AES-256-GCM DEK wrapping
41       12 B          payloadIv         CSPRNG 96-bit IV for AES-256-GCM bulk payload encryption
------   -----------   ---------------   --- End of 53-byte Canonical Header -------------------------
53       800..1665 B   kemCipherText     ML-KEM ct || Classical ephemeral public key
53+CT    48 B          wrappedDek        AES-256-GCM(key=KEK, iv=wrapIv, pt=DEK[32B], aad=header[53B])
101+CT   N+16 B        encryptedPayload  AES-256-GCM(key=DEK, iv=payloadIv, pt=data, aad=effectiveAAD)
```

- **Effective Payload AAD**: `SHA-256(header[53B] || UTF8(aadContext || ""))`
- **Database String Encoding**: `pqv1$<RFC4648-Base64URL-unpadded>`

---

## 3. Domain Separation Context Registry

| Module | FIPS 204 / 205 `context` | Classical Transcript Preamble |
| :--- | :--- | :--- |
| `pqcToken` | `"pqc-vibe:token:v1"` | `"PQC-VIBE-HYBRID-ED25519-CTX-V1:"` (or `...-ECDSA-P256-CTX-V1:`) + `uint8(len)` + `ctx` + `msg` |
| `pqcWebhook` | `"pqc-vibe:webhook:v1"` | Same length-prefixed transcript binding |
| `pqcLicense` | `"pqc-vibe:license:v1"` | Same length-prefixed transcript binding |
| `pqcSign` | `"pqc-vibe:sign:v1:<purpose>"` | Same length-prefixed transcript binding |
| `pqcArchivalSign` | `"pqc-vibe:archival:v1"` | `"PQC-VIBE-ARCHIVAL-ED25519-CTX-V1:"` + `uint8(len)` + `ctx` + `manifestJson` |

---

## 4. Transport, HTTP Header, Cookie & MTU Sizing Notes

- **HTTP `Authorization` & Webhook Headers**: Level 2 (`ed25519-ml-dsa-44`, ~3.5 KB Base64URL) and Level 3 (`ed25519-ml-dsa-65`, ~4.7 KB Base64URL) tokens fit comfortably inside `Authorization: Bearer pqt1...` headers under Node.js (`16 KB`) and Nginx/Cloudflare (`8 KB – 32 KB`) defaults. Level 5 (`ed25519-ml-dsa-87`, ~6.5 KB Base64URL) tokens also fit inside 8 KB+ headers.
- **Browser Cookies (`RFC 6265` 4,096 B Limit)**: Even compact Level 2 `pqt1` tokens (~3.5 KB) approach the 4,096-byte single-cookie ceiling once attributes are added. Prefer `Authorization: Bearer` headers, split across two chunked `HttpOnly; Secure` cookies, or store an opaque session ID in the cookie.
- **Ethernet MTU (`1,500 B`)**: Level 1 (`800 B`) and Level 3 (`1,120 B` / `1,153 B`) hybrid KEM ciphertexts fit inside a single 1,500-byte packet; Level 5 (`1,600 B` / `1,665 B`) spans two packets.
