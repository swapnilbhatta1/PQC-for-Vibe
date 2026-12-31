# PQC-for-Vibe

A coding-agent skill, TypeScript SDK and local MCP server for hybrid post-quantum encryption, signatures and migration planning. MIT licensed. **[Release v2.0.1](https://github.com/swapnilbhatta1/PQC-for-Vibe/releases/tag/v2.0.1)** · [Upgrade from v1](#key-lifecycle-and-v1-migration) · [Test vectors](tests/lab/vectors/README.md)

**Independent security review is pending.** Use test data first. The project has no NIST algorithm validation or FIPS 140-3 module certificate. Read [SECURITY.md](SECURITY.md) before evaluating a deployment.

## What changed in v2.0.1

This patch fixes Node 20 dependency warnings and checks engine compatibility in CI. It preserves the v2.0.0 API, key files and wire formats. Upgrading from v2.0.0 requires no key rotation. [View on npm](https://www.npmjs.com/package/pqc-for-vibe).

## Install the skill

Use Node.js 20.19+ and npm. Run this in your application directory to install project instructions from the versioned npm package.

```sh
npx pqc-for-vibe@2.0.1 init
```

Review the generated files and start a new agent session. The command installs Codex and Claude skills under `.agents/skills/pqc-for-vibe` and `.claude/skills/pqc-for-vibe` with their references, a Cursor rule, and guidance in `CLAUDE.md` and `GEMINI.md`. It does not generate keys, add an SDK dependency or start an MCP server.

### Install the SDK and local CLI

```sh
npm install --save-exact pqc-for-vibe@2.0.1
npx --no-install pqc-for-vibe --version
```

If the package is unavailable on npm, download [pqc-for-vibe-2.0.1.tgz](https://github.com/swapnilbhatta1/PQC-for-Vibe/releases/download/v2.0.1/pqc-for-vibe-2.0.1.tgz) from GitHub Releases, verify its SHA-256 against `SHA256SUMS`, then run the following from your app directory with the downloaded file.

```sh
npm install ./pqc-for-vibe-2.0.1.tgz
npx --no-install pqc-for-vibe init
```

To build the same version from source, check out `v2.0.1` and run `npm ci`, `npm test`, `npm run build` and `npm pack` in the repository. To install only the instructions from a reviewed checkout, use `npx skills add /path/to/PQC-for-Vibe -a codex`.

**বাংলা** — স্কিল ইনস্টল করতে প্রজেক্টের ফোল্ডারে `npx pqc-for-vibe@2.0.1 init` চালান। কোডে SDK ব্যবহার করলে প্যাকেজটিও dependency হিসেবে ইনস্টল করুন। পুরোনো প্রজেক্টে key বদলানোর আগে সুরক্ষিত ব্যাকআপ ও পুনরুদ্ধারের পরীক্ষা করুন। এজেন্টকে private key বা `.env.pqc` ফাইল দেবেন না।

## First run in a new project

After installing the local CLI, generate test keys only in a new workspace.

```sh
npx --no-install pqc-for-vibe keygen --type all
```

This creates **plaintext** `.env.pqc` and updates `.gitignore`. A repeated setup for an existing key fails. A multi-family setup writes only after all requested families pass validation. Use an access-controlled directory. On Windows verify the directory ACL. Git ignore rules cannot protect a tracked file, editor context, a backup or a log.

```js
import { pqcToken, pqcVault } from 'pqc-for-vibe';
import { FileKeyRingProvider } from 'pqc-for-vibe/node';

const keys = await FileKeyRingProvider.fromEnvFile('.env.pqc');
try {
  const options = {
    aadContext: 'tenant:demo|users:42|column:email',
    policy: { minSecurityLevel: 3, requireHybrid: true },
  };
  const sealed = await pqcVault.encrypt('demo@example.test', keys, options);
  const email = await pqcVault.decryptString(sealed.serialized, keys, options);
  const token = await pqcToken.issueWithProvider({ role: 'reader' }, keys, {
    expiresIn: '15m', issuer: 'demo', audience: 'app',
  });
  const verified = await pqcToken.verifyWithProvider(token, keys, {
    issuer: 'demo', audience: 'app', policy: options.policy,
  });
  if (!verified || email !== 'demo@example.test') throw Error('Verification failed');
} finally {
  keys.disposeAll();
}
```

Use an authenticated tenant and record identifier to reconstruct AAD. Treat tokens as readable signed data. PQT1 is a project-specific token format. Keep JWT/OIDC implementations where required by a protocol.

## Webhook delivery

```js
import { pqcSign, pqcWebhook } from 'pqc-for-vibe';

const sender = pqcSign.generateKeyPair();
const body = new TextEncoder().encode('{"eventId":"demo-42"}');
const { headers } = pqcWebhook.signPayload(body, sender.secretKeyHandle);
const first = pqcWebhook.verifyPayload(body, headers, sender.publicKey);
const duplicate = pqcWebhook.verifyPayload(body, headers, sender.publicKey);
if (!first || duplicate) throw Error('Unexpected replay result');
sender.secretKeyHandle.zeroize();
```

The synchronous verifier tracks verified nonces within a single loaded module instance. The default timestamp window is ±300 seconds. The cache holds up to 50,000 entries and rejects new deliveries at capacity. A restart clears it. Use one consistent tolerance and clock for each endpoint. For multiple processes, serverless or persistent replay protection, route **every** delivery through `verifyWithStore` using a shared atomic store. For example, with a connected node-redis client and a pinned gateway public key, use

```js
const accepted = await pqcWebhook.verifyWithStore(rawBytes, headers, trustedPublicKey,
  async (id, ttl) => (await redis.set('pqc:delivery:' + id, '1', { NX: true, EX: ttl })) === 'OK'
);
```

Reject duplicates and fail closed on store errors. Make business operations idempotent by verified event ID. A CLI invocation is a separate process.

## Key lifecycle and v1 migration

- Use `secretKeyHandle` or the keypair object. A 64-byte signing seed and a 4,064-byte expanded secret are ambiguous. v2 requires the original `suite` for untagged bytes or Base64URL values, including Ed25519/ML-DSA-65. For example, `pqcSign.sign(data, rawKey, { suite: 'p256-ml-dsa-65' })`. Never guess from a secret's length. Frozen v1 wire fixtures remain tested.
- New key files store suite and key ID. Legacy active pairs are checked against their public keys. A legacy previous vault seed with no metadata is interpreted as X-Wing. Recover other historical suites using trusted deployment records before migrating. Missing old keys cannot be reconstructed by this update.
- Back up and verify restoration before explicit `keygen --type vault --rotate` or `keygen --type sign --rotate`. Reload providers after rotation. Retained vault seeds decrypt historical records. Only the signing public keys are retained for prior signatures. Rotation does not revoke a compromised key. Use a revocation policy and a separate retention plan.
- Use `keygen --out new.json --json` only for a new private export. It contains secrets. Printing secrets through the CLI is disabled. A stale `.lock` after a crash requires manual review before removal.
- Policy is opt-in. A supplied policy defaults to minimum level 3. Call options can tighten a global policy. `CNSA_2_0_CRYPTO_POLICY` is a restrictive example preset and does not establish regulatory compliance.
- Distribute licenses and warranties as `certificatePem` files. The legacy `qrPayload` URI alias exceeds a single standard QR symbol in byte mode. For an online QR, encode a short application-controlled reference and verify the retrieved certificate.

## Audit and local MCP

```sh
npx --no-install pqc-for-vibe audit ./src --strict --cbom cbom.json
npx --no-install pqc-for-vibe audit --protocol ./nginx.conf --strict
npx --no-install pqc-for-vibe standards --query NIST-IR-8547
```

Choose a fresh JSON path for each report. The scanner uses the TypeScript AST for JS/TS when available. Python, Go, Rust, Java, Kotlin, PHP, Dart, C# and Swift use structural patterns with differing coverage. A score describes matched rules only. Unsupported files, suppressed findings and dynamic code can hide uses. No recognized evidence gives N/A. The skipped counts include line directives. The Python recipe marks the X25519 operation inside the X-Wing construction explicitly so it is not reported as standalone ECDH. Strict mode fails for no scanned files, unreadable or oversized inputs, flagged code or failed protocol checks. `--fail-under` also fails for an unavailable score. The HNDL model uses configurable assumptions, not a forecast. CBOM exports are tested against the [CycloneDX 1.6 schema](https://github.com/CycloneDX/specification/tree/1.6/schema).

For an MCP client, replace both absolute paths below with trusted local paths. Restrict access to the project folder. Review all write requests.

```json
{
  "mcpServers": {
    "pqc-for-vibe": {
      "command": "node",
      "args": ["/path/to/app/node_modules/pqc-for-vibe/dist/cli.js", "mcp"],
      "env": { "PQC_WORKSPACE_ROOT": "/path/to/app" }
    }
  }
}
```

The default root is the server working directory. Tools include `keygen`, `rotate_key`, `audit_codebase`, `lookup_recipe`, `lookup_pqc_standard`, `validate_protocol_config` and `test_sign`. Audit snippets are redacted. Paths and algorithm names still appear in reports.

## What is implemented

| Entry point | Scope |
|---|---|
| `pqc-for-vibe` | Vault, stream, passphrase vault, signatures, tokens, webhooks, licenses, archival signatures, policy, registry, portable scan helpers |
| `pqc-for-vibe/node` | Node filesystem providers, full directory scans and protocol file checks |
| `pqc-for-vibe/core` | Direct ML-KEM, ML-DSA and SLH-DSA operations using Noble |

The [NIST standards](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) cover the PQ primitives. X-Wing is the default hybrid KEM. The 768/P-256 and 1024/P-384 combinations also appear in the [CFRG draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04). The 512/X25519 and 1024/X25519 combinations are project-specific experimental extensions. Dual signatures and application wire formats are project-specific. The archival API supplies signatures, with no trusted timestamp or guarantee of validity for a fixed number of years.

[NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) describes deprecation after 2030 and disallowance after 2035 under NIST guidance, with earlier targets for some US federal systems. Prioritize long-lived confidentiality separately from short-lived signatures.

## Verification and references

The [CI workflow](https://github.com/swapnilbhatta1/PQC-for-Vibe/actions/workflows/ci.yml) runs 646 tests on each of Node 20, 22 and 24. These include 588 selected [NIST ACVP-Server cases](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). The cases check primitive outputs. They do not certify the SDK, hybrid protocols or application security.

`npm run test:lab` runs 588 selected published ACVP cases offline alongside local regression, malformed-input and property tests. `npm run vectors:check` independently checks the upstream inputs and extraction. See [provenance and exact coverage](tests/lab/vectors/README.md). `npm run typecheck`, `npm test`, `npm run build` and `npm run audit:self` cover the local release checks. An esbuild browser build is a portability check. Test any actual deployment runtime separately.

[Agent skill](SKILL.md) · [Wire sizes](references/algorithm-specs.md) · [Payments](references/ecommerce-and-fintech-patterns.md) · [SaaS and streaming](references/saas-ai-and-chat-patterns.md) · [Python](references/python-recipes.md) · [KMS and HSM integration sketches](references/kms-and-hsm-adapters.md) · [MIT license](LICENSE)
