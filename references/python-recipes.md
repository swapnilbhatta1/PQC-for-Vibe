# Python Reference Recipes (FastAPI / Django / AI Backends)

When building polyglot systems (e.g., Next.js / TypeScript frontend + FastAPI / Django / Python AI backend), use **Open Quantum Safe (`liboqs-python`)** paired with Python's audited **`cryptography`** package.

The recipes below implement the **exact same wire-compatible `PQV1` X-Wing envelope** (`ML-KEM-768 + X25519 + SHA3-256 + HKDF-SHA256 + AES-256-GCM`) and **Strict AND-Verified `Ed25519 + ML-DSA-65` dual signatures** as `pqc-for-vibe` in TypeScript!

---

## 1. Installation

```bash
pip install liboqs-python cryptography fastapi pydantic
```

> **Note**: `liboqs-python` wraps the C `liboqs` library (NIST FIPS 203 `ML-KEM-768`, FIPS 204 `ML-DSA-65`, FIPS 205 `SLH-DSA-SHA2-128s`). Ensure `liboqs >= 0.12.0` is installed in your container/host.

---

## 2. Wire-Compatible Flow 1: X-Wing Hybrid Envelope (`PQV1`) in Python

Matches `pqcVault.encrypt` / `pqcVault.decrypt` byte-for-byte (`53B` `PQV1` header, X-Wing `SHA3-256` combiner with label `\.//^\`, `HKDF-SHA256` info `"pqc-vibe:envelope:kek:v1"`, and `AES-256-GCM` DEK/KEK wrapping):

```python
import base64
import hashlib
import hmac
import os
import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PQV1_MAGIC = b"PQV1"
ALG_ID_XWING = 0x01
XWING_LABEL = b"\\.//^\\"
KEK_INFO = b"pqc-vibe:envelope:kek:v1"


class PqcAuthenticationError(Exception):
    """Uniform constant-message error to prevent side-channel decryption oracles."""

    def __init__(self) -> None:
        super().__init__("Envelope authentication failed")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - (len(encoded) % 4)) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def generate_xwing_keypair(seed32: bytes | None = None) -> tuple[bytes, bytes, str]:
    """
    Produces a 1,216-byte X-Wing public key (1,184B ML-KEM-768 || 32B X25519)
    and 32-byte expandable X-Wing root seed compatible with @noble/post-quantum.
    """
    root_seed = seed32 if seed32 is not None else os.urandom(32)
    if len(root_seed) != 32:
        raise ValueError("X-Wing root seed must be 32 bytes")

    expanded = hashlib.shake_256(root_seed).digest(96)
    mlkem_seed = expanded[:64]
    x25519_seed = expanded[64:96]

    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        # Note: use deterministic keypair_from_seed if supported by your liboqs build,
        # or store expanded (mlkem_sk, x25519_sk) directly on Python-only backends:
        if hasattr(kem, "generate_keypair_seed"):
            pk_pq = kem.generate_keypair_seed(mlkem_seed)
            sk_pq = kem.export_secret_key()
        else:
            pk_pq = kem.generate_keypair()
            sk_pq = kem.export_secret_key()

    x_sk = X25519PrivateKey.from_private_bytes(x25519_seed)
    pk_cl = x_sk.public_key().public_bytes_raw()

    public_key = pk_pq + pk_cl  # 1,216 bytes
    expanded_secret = sk_pq + x25519_seed  # 2,400B + 32B = 2,432 bytes
    kid_hex = hashlib.sha256(public_key).digest()[:8].hex()
    return public_key, expanded_secret, kid_hex


def encrypt_pqv1(plaintext: bytes, recipient_public_key: bytes, aad_context: str = "") -> str:
    if len(recipient_public_key) != 1216:
        raise ValueError(f"Expected 1216-byte X-Wing public key, got {len(recipient_public_key)}")

    pk_pq = recipient_public_key[:1184]
    pk_cl = recipient_public_key[1184:1216]

    with oqs.KeyEncapsulation("ML-KEM-768") as kem:
        ct_pq, ss_pq = kem.encap_secret(pk_pq)  # 1,088B ct, 32B ss

    eph_x_sk = X25519PrivateKey.generate()
    epk_cl = eph_x_sk.public_key().public_bytes_raw()
    ss_cl = eph_x_sk.exchange(X25519PublicKey.from_public_bytes(pk_cl))

    # X-Wing combiner: SHA3-256(ss_pq || ss_cl || epk_cl || pk_cl || "\.//^\")
    shared_secret = hashlib.sha3_256(ss_pq + ss_cl + epk_cl + pk_cl + XWING_LABEL).digest()
    kem_ciphertext = ct_pq + epk_cl  # 1,120 bytes

    kid = hashlib.sha256(recipient_public_key).digest()[:8]
    hkdf_salt = os.urandom(16)
    wrap_iv = os.urandom(12)
    payload_iv = os.urandom(12)
    dek = os.urandom(32)

    kek = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=hkdf_salt,
        info=KEK_INFO,
    ).derive(shared_secret)

    header = PQV1_MAGIC + bytes([ALG_ID_XWING]) + kid + hkdf_salt + wrap_iv + payload_iv  # 53B
    effective_aad = hashlib.sha256(header + aad_context.encode("utf-8")).digest()

    wrapped_dek = AESGCM(kek).encrypt(wrap_iv, dek, header)  # 48B
    encrypted_payload = AESGCM(dek).encrypt(payload_iv, plaintext, effective_aad)

    envelope = header + kem_ciphertext + wrapped_dek + encrypted_payload
    return "pqv1$" + b64url_encode(envelope)


def decrypt_pqv1(
    serialized_envelope: str,
    recipient_public_key: bytes,
    expanded_secret_key: bytes,
    aad_context: str = "",
) -> bytes:
    try:
        if not serialized_envelope.startswith("pqv1$"):
            raise PqcAuthenticationError()
        raw = b64url_decode(serialized_envelope[5:])
        if len(raw) < 1237:
            raise PqcAuthenticationError()

        header = raw[:53]
        if not hmac.compare_digest(header[:4], PQV1_MAGIC) or header[4] != ALG_ID_XWING:
            raise PqcAuthenticationError()

        expected_kid = hashlib.sha256(recipient_public_key).digest()[:8]
        if not hmac.compare_digest(header[5:13], expected_kid):
            raise PqcAuthenticationError()

        hkdf_salt = header[13:29]
        wrap_iv = header[29:41]
        payload_iv = header[41:53]

        ct_pq = raw[53 : 53 + 1088]
        epk_cl = raw[53 + 1088 : 53 + 1120]
        wrapped_dek = raw[1173:1221]
        encrypted_payload = raw[1221:]

        sk_pq = expanded_secret_key[:2400]
        sk_cl = expanded_secret_key[2400:2432]
        pk_cl = recipient_public_key[1184:1216]

        with oqs.KeyEncapsulation("ML-KEM-768", secret_key=sk_pq) as kem:
            ss_pq = kem.decap_secret(ct_pq)

        x_sk = X25519PrivateKey.from_private_bytes(sk_cl)
        ss_cl = x_sk.exchange(X25519PublicKey.from_public_bytes(epk_cl))

        shared_secret = hashlib.sha3_256(ss_pq + ss_cl + epk_cl + pk_cl + XWING_LABEL).digest()
        kek = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=hkdf_salt,
            info=KEK_INFO,
        ).derive(shared_secret)

        dek = AESGCM(kek).decrypt(wrap_iv, wrapped_dek, header)
        effective_aad = hashlib.sha256(header + aad_context.encode("utf-8")).digest()
        return AESGCM(dek).decrypt(payload_iv, encrypted_payload, effective_aad)
    except Exception as exc:
        raise PqcAuthenticationError() from exc
```

---

## 3. Flow 2: Hybrid `Ed25519 + ML-DSA-65` Webhook Verification in FastAPI

Verifies webhooks signed by `pqcWebhook.signPayload` in TypeScript/Node.js with **Strict AND-Verification** and 300-second replay window enforcement:

```python
import hashlib
import time
import oqs
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI, Header, HTTPException, Request

app = FastAPI()

ED25519_PREAMBLE = b"PQC-VIBE-HYBRID-ED25519-CTX-V1:"
WEBHOOK_CTX = b"pqc-vibe:webhook:v1"


def verify_hybrid_signature(
    sig_bytes: bytes, message: bytes, public_key_1984: bytes, context: bytes
) -> bool:
    if len(public_key_1984) != 1984 or len(sig_bytes) != 3373 or not (1 <= len(context) <= 255):
        return False

    ed_pk = public_key_1984[:32]
    pq_pk = public_key_1984[32:1984]
    ed_sig = sig_bytes[:64]
    pq_sig = sig_bytes[64:3373]

    ed_transcript = ED25519_PREAMBLE + bytes([len(context)]) + context + message

    ed_valid = False
    pq_valid = False

    try:
        Ed25519PublicKey.from_public_bytes(ed_pk).verify(ed_sig, ed_transcript)
        ed_valid = True
    except InvalidSignature:
        ed_valid = False

    with oqs.Signature("ML-DSA-65") as verifier:
        # Pass FIPS 204 context string when supported by liboqs-python >= 0.12
        pq_valid = bool(verifier.verify_with_ctx_str(message, pq_sig, context, pq_pk))

    return bool(ed_valid and pq_valid)


@app.post("/webhooks/pqc-payment")
async def handle_payment_webhook(
    request: Request,
    x_pqc_webhook_timestamp: str = Header(...),
    x_pqc_webhook_nonce: str = Header(...),
    x_pqc_webhook_signature: str = Header(...),
):
    raw_body = await request.body()
    ts = int(x_pqc_webhook_timestamp)
    if abs(int(time.time()) - ts) > 300:
        raise HTTPException(status_code=401, detail="Stale webhook timestamp")

    # Extract sig=<b64url> from combined header "v1,t=...,n=...,kid=...,sig=..."
    parts = dict(item.split("=", 1) for item in x_pqc_webhook_signature.split(",")[1:])
    sig_bytes = b64url_decode(parts["sig"])
    pub_key = b64url_decode(os.environ["PQC_SIGNING_PUBLIC_KEY"])

    body_sha512 = hashlib.sha512(raw_body).hexdigest()
    transcript = f"v1:{ts}:{x_pqc_webhook_nonce.lower()}:{body_sha512}".encode("utf-8")

    if not verify_hybrid_signature(sig_bytes, transcript, pub_key, WEBHOOK_CTX):
        raise HTTPException(status_code=401, detail="Invalid hybrid PQC signature")

    return {"verified": True}
```
