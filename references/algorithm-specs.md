# Post-Quantum Hybrid Algorithm & Wire Format Specifications

This reference documents the exact byte sizes, wire layouts, domain-separation labels, throughput trade-offs, and HTTP/TLS/MTU transport considerations for `pqc-for-vibe`.

---

## 1. Asymmetric Parameter Matrix

| Construction | Standards | Public Key | Secret Key / Seed | Ciphertext / Signature | NIST PQ Category |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **X-Wing Hybrid KEM** (`pqcVault`, `pqcStream`) | FIPS 203 `ML-KEM-768` + RFC 7748 `X25519` + `SHA3-256` | **1,216 B** (`1,184B + 32B`) | **32 B** expandable seed | **1,120 B** (`1,088B + 32B`), `32B` shared secret | Category 3 (AES-192+) |
| **Hybrid Signature** (`pqcSign`, `pqcToken`, `pqcWebhook`, `pqcLicense`) | RFC 8032 `Ed25519` + FIPS 204 `ML-DSA-65` | **1,984 B** (`32B + 1,952B`) | **4,064 B** (`32B + 4,032B`) or **64 B** dual seed | **3,373 B** (`64B + 3,309B`) | Category 3 (AES-192+) |
| **Archival Dual Signature** (`pqcArchivalSign`) | RFC 8032 `Ed25519` + FIPS 205 `SLH-DSA-SHA2-128s` | **64 B** (`32B + 32B`) | **96 B** (`32B + 64B`) | **7,920 B** (`64B + 7,856B`) | Category 1 (SHA-256 hash-only) |
| **Passphrase Vault KDF** (`pqcPassphraseVault`) | RFC 9106 `Argon2id` + RFC 5869 `HKDF-SHA512` | Derives `1,216 B` X-Wing PK | `16 B` salt (`64 MiB`, `t=3`, `p=1`) | `40 B` `PQP1` header + `N + 16 B` AES-256-GCM | Category 5 symmetric |

---

## 2. Binary Wire Formats

### 2.1 Flow 1: `PQV1` Hybrid Envelope (`pqcVault`)

Total overhead per encrypted value: **1,237 bytes** (`53B header + 1,120B KEM ct + 48B wrapped DEK + 16B payload GCM tag`). Whether encrypting a 32-byte NID number or a 50 MB KYC PDF, the asymmetric KEM overhead remains fixed at 1,120 bytes.

```text
Offset   Length   Field             Description
------   ------   ---------------   -------------------------------------------------------------
0        4 B      magic             ASCII "PQV1" (0x50 0x51 0x56 0x31)
4        1 B      algId             0x01 = X-Wing + HKDF-SHA256 + AES-256-GCM
5        8 B      kid               SHA-256(recipientPublicKey)[0..8] for zero-downtime rotation
13       16 B     hkdfSalt          CSPRNG salt for HKDF-SHA256 KEK derivation
29       12 B     wrapIv            CSPRNG 96-bit IV for AES-256-GCM DEK wrapping
41       12 B     payloadIv         CSPRNG 96-bit IV for AES-256-GCM bulk payload encryption
------   ------   ---------------   --- End of 53-byte Canonical Header -------------------------
53       1120 B   kemCipherText     ML-KEM-768 ct (1,088B) || X25519 ephemeral pubkey (32B)
1173     48 B     wrappedDek        AES-256-GCM(key=KEK, iv=wrapIv, pt=DEK[32B], aad=header[53B])
1221     N+16 B   encryptedPayload  AES-256-GCM(key=DEK, iv=payloadIv, pt=data, aad=effectiveAAD)
```

- **KEK Derivation**: `HKDF-SHA256(ikm = xwingSharedSecret, salt = hkdfSalt, info = "pqc-vibe:envelope:kek:v1", len = 32)`
- **Effective Payload AAD**: `SHA-256(header[53B] || UTF8(aadContext || ""))`
- **Database String Encoding**: `pqv1$<RFC4648-Base64URL-unpadded>`

### 2.2 Streaming `PQS1` Chunked Envelope (`pqcStream`)

- **Preamble (`1,221 B`)**: `magic="PQS1"` (`4B`), `algId=0x02` (`1B`), `kid` (`8B`), `hkdfSalt` (`16B`), `wrapIv` (`12B`), `streamMeta = noncePrefix[8B] || uint32BE(chunkSize)[4B]` (`12B`), followed by `kemCipherText` (`1,120B`) and `wrappedDek` (`48B`).
- **Per-Chunk Frame**: `uint32BE(plainChunkLen)[4B] || isFinal[1B] || AES-256-GCM(key=DEK, iv=noncePrefix||uint32BE(chunkIdx), aad=SHA256(header||aadContext||uint32BE(chunkIdx)||isFinal))`.

### 2.3 Flow 4: `PQP1` Local Passphrase Vault (`pqcPassphraseVault`)

- **Header (`40 B`)**: `magic="PQP1"` (`4B`) || `algId=0x03` (`1B`) || `uint32BE(memoryKiB)` (`4B`) || `uint16BE(passes)` (`2B`) || `uint8(parallelism)` (`1B`) || `argonSalt` (`16B`) || `iv` (`12B`).
- **Ciphertext**: `AES-256-GCM(key=localMasterKey, iv=iv, pt=data, aad=SHA256(header[40B] || UTF8(aadContext || "")))`.
- **String Encoding**: `pqpw1$<Base64URL>`.

---

## 3. Domain Separation Context Registry

Every signature operation binds a strict domain-separation label into **both** the FIPS 204/205 `context` parameter and the length-prefixed Ed25519 signing transcript (`PREAMBLE || uint8(ctx.length) || ctx || message`), preventing cross-protocol signature replay:

| Module | Domain Separation Context String | Wire Format |
| :--- | :--- | :--- |
| `pqcToken` | `"pqc-vibe:token:v1"` | `pqt1.<base64url_claims>.<base64url_3373B_sig>` |
| `pqcWebhook` | `"pqc-vibe:webhook:v1"` | `v1,t=<unix>,n=<32hex>,kid=<16hex>,sig=<base64url_3373B_sig>` |
| `pqcLicense` | `"pqc-vibe:license:v1"` | `PREFIX-<base64url_claims>.<base64url_3373B_sig>` / `.pqlic` |
| `pqcSign` | `"pqc-vibe:sign:v1:<purpose>"` | Raw `3,373 B` `Uint8Array` or `4,498`-char Base64URL |
| `pqcArchivalSign` | `"pqc-vibe:archival:v1"` | Canonical JSON manifest + `7,920 B` signature |

---

## 4. Transport, HTTP Header, Cookie & MTU Sizing Notes

1. **HTTP `Authorization` & Webhook Headers**:
   A 3,373-byte `Ed25519 + ML-DSA-65` dual signature encodes to **4,498 Base64URL characters**. A typical `PQT1` token or `x-pqc-webhook-signature` header totals **~4.7 KB**, fitting comfortably under standard HTTP header limits (Node.js `maxHeaderSize = 16 KB`, Nginx/Cloudflare/Vercel `8 KB – 32 KB`). If running behind a legacy proxy capped at `4 KB` per header, bump `large_client_header_buffers 4 16k;` in Nginx.
2. **Browser Cookies (`RFC 6265` 4,096-Byte Limit)**:
   Browsers enforce a strict **4,096-byte** ceiling per individual cookie. Do **not** store a ~4.7 KB `PQT1` token in a single browser cookie—either send `PQT1` in `Authorization: Bearer <token>`, split across two chunked `HttpOnly; Secure; SameSite=Lax` cookies (`pqt1.0`, `pqt1.1`), or keep an opaque session ID in the cookie backed by server-side `PQT1` entitlements.
3. **QR Codes (`pqcLicense`)**:
   A ~4.8 KB `pqc-lic://v1/...` payload exceeds single standard QR Version 40 capacity (~2,953 binary bytes at Low ECC). For printed physical stickers, either encode an online/cached short lookup URL + `kid` or use a high-density Aztec/iQR/multi-QR layout; for digital PDF warranty invoices and mobile wallet passes, embed the full `.pqlic` / `licenseKey` payload directly in the pass/PDF metadata so offline verifier apps validate instantly without network access.
4. **UDP / QUIC / IoT Packet MTU (`1,500 B`)**:
   `X-Wing` ciphertexts (`1,120 B`) fit inside a single standard `1,500 B` Ethernet MTU packet! `ML-DSA-65` (`3,373 B`) and `SLH-DSA-SHA2-128s` (`7,920 B`) span 3–6 TCP segments, which is negligible over HTTP/2, HTTP/3, or OTA manifest downloads (~0.5–3 ms verification on modern CPUs).
