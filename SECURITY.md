# Security and disclosure

Report sensitive issues through [GitHub private vulnerability reporting](https://github.com/swapnilbhatta1/PQC-for-Vibe/security/advisories/new). Provide the revision, platform, expected result and a minimal example using disposable keys. Never attach real secrets or customer records.

## Assurance boundary

This project has not undergone an independent security audit. It does not have CAVP or CMVP validation. Matching published sample results tests functionality for the covered inputs. It does not prove implementation security, regulatory compliance, constant timing or the absence of side channels. Consult the [NIST validation program](https://csrc.nist.gov/projects/cryptographic-algorithm-validation-program) for formal assurance requirements.

- Noble provides ML-KEM, ML-DSA, SLH-DSA, classical curves, hashes and Argon2id. The host provides WebCrypto AES-GCM. The SDK builds its own wire formats, context binding, hybrid signatures and key lifecycle. X-Wing is the default. The ML-KEM-512/X25519 and ML-KEM-1024/X25519 combinations are experimental project extensions. See the [CFRG document](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04).
- Both signature components must verify. Authenticate public keys independently. Encryption alone does not authenticate a sender. Pin expected recipient, issuer and purpose. Use stable, unambiguous application AAD. Do not expose decrypted stream output before the final frame succeeds.
- Policy enforcement requires explicit call options or a configured global policy. Supplied policies default to category 3. Per-call policies cannot relax configured global restrictions. The Level 5 preset describes allowed SDK suites and is not an accreditation.
- A signature timestamp in an archival manifest is supplied by the signer. Long-term validation needs separate trust, time and renewal arrangements.

## Key operations

Protect key files using operating system access controls and encrypted backups. Plaintext `.env.pqc` files retain previous vault seeds so old records remain readable. Signing history retains public verification material. Limit retention explicitly and migrate records before retiring keys. Test restores with isolated data. Keep encrypted keyrings and passphrases separate. Verify Git excludes every custom output path and check for already tracked files.

New files request POSIX mode 0600. Windows users must verify ACLs separately. Provision in a trusted directory without other writers. The creation lock coordinates SDK writers. It is not a filesystem sandbox. After a crash check for unfinished writes and confirm there is no active writer before handling stale locks. Do not run setup against an existing key file to recover a lost key.

Private material is excluded from ordinary enumeration of SDK hybrid keypairs. Explicit property access, raw exports, debuggers and other memory copies can still reveal it. Handle disposal clears the owned buffer only. JavaScript cannot guarantee complete memory erasure or constant-time execution. Review KMS and HSM integration independently.

## Services and tooling

Use a stable webhook tolerance and a synchronized clock. Local replay state expires with the loaded module. Across workers use an atomic, shared nonce claim with TTL, reject store errors and deduplicate by verified business event ID. Never mix local and distributed verification for the same endpoint.

MCP tools have the filesystem privileges of the server process. Launch them in an isolated project root. Never give an untrusted workspace access to production keys. Review write operations. Scanners return redacted source excerpts but paths and other metadata can be sensitive. The scanner is a set of heuristics. Unsupported or ignored files, dynamic code and parsing limitations affect coverage.

## Release status

Use a reviewed, reproducible local build until the intended release is available and verified. The existence of a release workflow is not evidence that a specific package was published. See [migration notes](README.md#key-lifecycle-and-v1-migration) before upgrading.
