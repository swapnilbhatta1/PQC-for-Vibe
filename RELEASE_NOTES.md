## What changed in 2.0.0

- Key setup refuses accidental replacement. Explicit rotation preserves historical decryption and verification keys.
- Audit reports redact source values. Scanner coverage, strict protocol checks and CycloneDX 1.6 exports have regression tests.
- Webhook verification tracks duplicates within one loaded module. Multi-instance applications can use `verifyWithStore` with a shared atomic nonce store.
- The lab includes 588 selected NIST ACVP-Server cases. All 646 tests passed locally on Node 20.19.0, 22.24.0 and 24.22.3.

## Upgrading from v1

Back up keys and test restoration first. Untagged signing seeds and ambiguous 4,064-byte signing secrets require an explicit `suite`. Prefer `secretKeyHandle` or a key provider. CLI secret printing has been removed. Read the [migration guide](https://github.com/swapnilbhatta1/PQC-for-Vibe/blob/v2.0.0/README.md#key-lifecycle-and-v1-migration).

## Install

Download the attached tarball and verify it against `SHA256SUMS`. In the application directory run `npm install ./pqc-for-vibe-2.0.0.tgz` and `npx --no-install pqc-for-vibe init`. The equivalent skill-only command from the npm registry is `npx pqc-for-vibe@2.0.0 init` once published.

The project has no independent security audit or NIST validation. See the [security guidance](https://github.com/swapnilbhatta1/PQC-for-Vibe/blob/v2.0.0/SECURITY.md) before deployment.
