"""Default PQC-for-Vibe wire interoperability examples for cryptography 50."""
import base64
import hashlib
import hmac
import os
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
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
    if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded):
        raise ValueError("Invalid Base64URL")
    decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    if b64url_encode(decoded) != encoded:
        raise ValueError("Noncanonical Base64URL")
    return decoded


def generate_xwing_keypair(seed32: bytes | None = None) -> tuple[bytes, bytes, str]:
    seed = seed32 if seed32 is not None else os.urandom(32)
    if len(seed) != 32:
        raise ValueError("Expected 32-byte X-Wing seed")
    expanded = hashlib.shake_256(seed).digest(96)
    kem = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
    curve = X25519PrivateKey.from_private_bytes(expanded[64:])
    public = kem.public_key().public_bytes_raw() + curve.public_key().public_bytes_raw()
    return public, seed, hashlib.sha256(public).digest()[:8].hex()


def encrypt_pqv1(plaintext: bytes, recipient_public_key: bytes, aad_context: str = "") -> str:
    if len(recipient_public_key) != 1216:
        raise ValueError(f"Expected 1216-byte X-Wing public key, got {len(recipient_public_key)}")

    pk_pq = recipient_public_key[:1184]
    pk_cl = recipient_public_key[1184:1216]

    ss_pq, ct_pq = MLKEM768PublicKey.from_public_bytes(pk_pq).encapsulate()

    eph_x_sk = X25519PrivateKey.generate()  # pqc-audit-ignore-line: X-Wing classical component combined with ML-KEM-768 below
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
    seed32: bytes,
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

        if len(seed32) != 32 or len(recipient_public_key) != 1216:
            raise PqcAuthenticationError()
        expanded = hashlib.shake_256(seed32).digest(96)
        ss_pq = MLKEM768PrivateKey.from_seed_bytes(expanded[:64]).decapsulate(ct_pq)
        x_sk = X25519PrivateKey.from_private_bytes(expanded[64:])
        pk_cl = recipient_public_key[1184:]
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


def verify_dual(signature: bytes, message: bytes, public_key: str, context: bytes) -> bool:
    """Default Ed25519/ML-DSA-65 signature only. Caller checks claims and replay."""
    try:
        pk = b64url_decode(public_key.removeprefix("pqpk1$"))
        if len(pk) != 1984 or len(signature) != 3373 or not 1 <= len(context) <= 255:
            return False
        transcript = b"PQC-VIBE-HYBRID-ED25519-CTX-V1:" + bytes([len(context)]) + context + message
        Ed25519PublicKey.from_public_bytes(pk[:32]).verify(signature[:64], transcript)
        MLDSA65PublicKey.from_public_bytes(pk[32:]).verify(signature[64:], message, context)
        return True
    except (InvalidSignature, ValueError):
        return False
