# Test vector provenance

## Published ACVP cases

`acvp-588.json.gz` stores an offline JSON subset of [NIST ACVP-Server commit 3adf0837](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). The public inputs include test-only secret keys and seeds. Never deploy them.

| Family | KeyGen | Encapsulation | Decapsulation | External pure SigVer |
|---|---:|---:|---:|---:|
| ML-KEM | 75 | 75 | 30 | — |
| ML-DSA | 75 | — | — | 45 |
| SLH-DSA | 120 | — | — | 168 |

Every row stores the upstream group name, vsId, tgId, parameter set, operation and original test and expected answer objects with tcId. Both keys are compared for KeyGen. Verification compares the returned boolean against testPassed. This selection excludes SigGen, prehash, internal interfaces and the separate key-check groups. The upstream data does not validate the application protocols.

- `npm run test:lab` runs these 588 cases and other local tests without downloading any data.
- `npm run vectors:check` fetches the 12 pinned input and expected-result files, verifies SHA-256 against `acvp-source.json`, then compares the independently reconstructed JSON to the decompressed archive. Set `ACVP_INPUTS` to a local directory of the manifest-named files for offline reproduction.
- To reproduce the archive, run `node scripts/acvp.mjs --write`. Review all source hashes, selection criteria and counts before changing the pinned revision.

## Local tests

`local-regression.json` contains nine deterministic local cases retained from v1.3. Their seeds have no established ACVP provenance. `golden-envelopes-v1.json` has five envelope and four signature suites used to test the project's wire compatibility. These tests do not run other languages. The Wycheproof-style tests use synthetic malformed data and do not import the upstream Wycheproof corpus.
