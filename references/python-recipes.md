# Python interoperability

The bundled [Python module](interop.py) uses `cryptography==50.0.2` with a backend that supports ML-KEM-768 and ML-DSA-65. The source repository includes `python scripts/check-interop.py` to compare the default X-Wing envelope, PQT1 signatures and webhook signatures against the frozen fixtures. These are illustrative wire helpers. They do not implement an authentication service.

Use `generate_xwing_keypair(seed32)` to reconstruct the public key from the same 32-byte X-Wing seed. No random fallback is used for seed-based import. Keep that seed private. `decrypt_pqv1` takes the original seed, the public key and the exact AAD string used to encrypt. `verify_dual` accepts raw Base64URL public keys and the CLI's `pqpk1$` prefix.

For webhooks, obtain the exact body bytes before parsing and use the signed timestamp and nonce from the combined header. Reject malformed or duplicate fields. Verify freshness, verify both signatures and atomically claim the nonce in a shared store before processing an event. Never rely on signature verification alone for replay protection. Check issuer, audience, expiry and other claims separately for tokens. The JavaScript SDK provides these higher-level workflows.
