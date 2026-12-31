<h1 align="center"><img src="./docs/banner.svg" width="100%" alt="PQC-for-Vibe — Hybrid post-quantum cryptography for coding agents and TypeScript apps"></h1>

<p align="center">
  <a href="https://www.npmjs.com/package/pqc-for-vibe"><img alt="npm version" src="https://img.shields.io/npm/v/pqc-for-vibe?logo=npm&amp;logoColor=white&amp;labelColor=26354a&amp;color=147d76"></a>
  <a href="https://github.com/swapnilbhatta1/PQC-for-Vibe/actions/workflows/ci.yml"><img alt="GitHub Actions CI" src="https://img.shields.io/github/actions/workflow/status/swapnilbhatta1/PQC-for-Vibe/ci.yml?branch=main&amp;logo=githubactions&amp;logoColor=white&amp;label=CI&amp;labelColor=26354a"></a>
  <a href="./package.json"><img alt="Node.js 20.19 or later" src="https://img.shields.io/badge/Node.js-20.19%2B-337755?logo=nodedotjs&amp;logoColor=white&amp;labelColor=26354a"></a>
  <a href="./src/index.ts"><img alt="TypeScript SDK" src="https://img.shields.io/badge/TypeScript-SDK-3467aa?logo=typescript&amp;logoColor=white&amp;labelColor=26354a"></a>
  <a href="./LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/License-MIT-7161b1?logo=opensourceinitiative&amp;logoColor=white&amp;labelColor=26354a"></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#examples">Examples</a> ·
  <a href="#audit-and-local-mcp">Audit &amp; MCP</a> ·
  <a href="#project-tree">Project tree</a> ·
  <a href="./SECURITY.md">Security</a>
</p>

Give your coding agent project-specific instructions for post-quantum cryptography. Use the TypeScript SDK to encrypt records, sign tokens and verify webhooks, or scan an existing codebase to plan a migration.

## Quickstart

From your project directory, run this command with **Node.js 20.19+** and npm.

```sh
npx pqc-for-vibe@2.0.1 init
```

Review the generated files, then start a new agent session. `init` installs instructions only. It leaves key generation, SDK installation and MCP startup to you.

| Environment | Files installed or updated |
| :-- | :-- |
| Codex | `.agents/skills/pqc-for-vibe/` with the skill and references |
| Claude Code | `.claude/skills/pqc-for-vibe/` and `CLAUDE.md` |
| Cursor | `.cursor/rules/pqc-security.mdc` |
| Gemini | `GEMINI.md` |

### Install the SDK and local CLI

```sh
npm install --save-exact pqc-for-vibe@2.0.1
npx --no-install pqc-for-vibe --version
```

**[Release v2.0.1](https://github.com/swapnilbhatta1/PQC-for-Vibe/releases/tag/v2.0.1)** fixes Node 20 dependency warnings and checks engine compatibility in CI. The v2.0.0 API, key files and wire formats are unchanged. Upgrading from v2.0.0 requires no key rotation.

<details>
<summary><strong>বাংলা · ইনস্টলেশন ও চাবির নিরাপত্তা</strong></summary>

স্কিল ইনস্টল করতে প্রজেক্টের ফোল্ডারে `npx pqc-for-vibe@2.0.1 init` চালান। কোডে SDK ব্যবহার করলে প্যাকেজটিও dependency হিসেবে ইনস্টল করুন। পুরোনো প্রজেক্টে key বদলানোর আগে সুরক্ষিত ব্যাকআপ ও পুনরুদ্ধারের পরীক্ষা করুন। এজেন্টকে private key বা `.env.pqc` ফাইল দেবেন না।

</details>

<details>
<summary><strong>Install from a release archive or build from source</strong></summary>

If the package is unavailable on npm, download [pqc-for-vibe-2.0.1.tgz](https://github.com/swapnilbhatta1/PQC-for-Vibe/releases/download/v2.0.1/pqc-for-vibe-2.0.1.tgz) from GitHub Releases, verify its SHA-256 against `SHA256SUMS`, then run the following from your app directory with the downloaded file.

```sh
npm install ./pqc-for-vibe-2.0.1.tgz
npx --no-install pqc-for-vibe init
```

To build the same version from source, check out `v2.0.1` and run `npm ci`, `npm test`, `npm run build` and `npm pack` in the repository. To install only the instructions from a reviewed checkout, use `npx skills add /path/to/PQC-for-Vibe -a codex`.

</details>

> [!IMPORTANT]
> Independent security review is pending. Start with test data and read the [security guidance](SECURITY.md). This project has no NIST algorithm validation or FIPS 140-3 module certificate.

## Architecture

### How the vault encrypts one record

The default X-Wing suite combines ML-KEM-768 and X25519. A fresh data key encrypts the record. The recipient’s public key lets the sender protect that data key inside the same envelope.

```mermaid
flowchart TD
    A["Recipient public key"] --> B["X-Wing encapsulation"]
    B -->|Shared secret| C["HKDF-SHA256"]
    C -->|Wrapping key| D["Wrap data key · AES-256-GCM"]
    E["Random 32-byte data key"] --> D
    E --> F["Encrypt record · AES-256-GCM"]
    G["Plaintext + associated data"] --> F
    B -->|KEM ciphertext| H["PQV1 envelope"]
    D -->|Wrapped key| H
    F -->|Encrypted record| H
    classDef key fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef box fill:#ede9fe,stroke:#7966c2,color:#392d73
    class A,E key
    class B,H box
```

### SDK entry points

| Entry point | Scope |
|---|---|
| `pqc-for-vibe` | Vault, stream, passphrase vault, signatures, tokens, webhooks, licenses, archival signatures, policy, registry, portable scan helpers |
| `pqc-for-vibe/node` | Node filesystem providers, full directory scans and protocol file checks |
| `pqc-for-vibe/core` | Direct ML-KEM, ML-DSA and SLH-DSA operations using Noble |

<details>
<summary><strong>Standards, experimental suites and migration dates</strong></summary>

The [NIST standards](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) cover the PQ primitives. X-Wing is the default hybrid KEM. The 768/P-256 and 1024/P-384 combinations also appear in the [CFRG draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-concrete-hybrid-kems-04). The 512/X25519 and 1024/X25519 combinations are project-specific experimental extensions. Dual signatures and application wire formats are project-specific. The archival API supplies signatures, with no trusted timestamp or guarantee of validity for a fixed number of years.

[NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) describes deprecation after 2030 and disallowance after 2035 under NIST guidance, with earlier targets for some US federal systems. Prioritize long-lived confidentiality separately from short-lived signatures.

</details>

## Examples

| Use case | Working example |
| :-- | :-- |
| Encrypt customer records and issue warranties | [E-commerce](examples/ecommerce-pii-and-warranty.ts) |
| Sign and verify payment events | [Fintech webhooks](examples/fintech-webhook-signing.ts) |
| Issue tokens and offline licenses | [SaaS licensing](examples/saas-license-and-token.ts) |

### First run in a new project

After installing the local CLI, generate test keys only in a new workspace.

```sh
npx --no-install pqc-for-vibe keygen --type all
```

> [!WARNING]
> `.env.pqc` contains **plaintext secrets**. Use an access-controlled directory and verify Windows ACLs. Keep the file out of agent context, logs and version control. Updating `.gitignore` cannot protect an already tracked file or a backup.

The CLI updates `.gitignore` and refuses to replace existing keys during setup. When generating multiple key families, it validates them all before writing.

<details>
<summary><strong>Encrypt a record and verify a signed token</strong></summary>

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

</details>

### Webhook delivery

<details>
<summary><strong>Sign a payload and reject a duplicate delivery</strong></summary>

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

</details>

The synchronous verifier remembers verified nonces in one loaded module instance. The default timestamp window is ±300 seconds. The cache rejects new deliveries at 50,000 entries and clears on restart. Use a consistent tolerance and clock for each endpoint.

<details>
<summary><strong>Multiple processes, serverless deployments and Redis</strong></summary>

For multiple processes, serverless or persistent replay protection, route **every** delivery through `verifyWithStore` using a shared atomic store. For example, with a connected node-redis client and a pinned gateway public key, use

```js
const accepted = await pqcWebhook.verifyWithStore(rawBytes, headers, trustedPublicKey,
  async (id, ttl) => (await redis.set('pqc:delivery:' + id, '1', { NX: true, EX: ttl })) === 'OK'
);
```

Reject duplicates and fail closed on store errors. Make business operations idempotent by verified event ID. A CLI invocation is a separate process.

</details>

## Key lifecycle and v1 migration

Back up your keys and verify that you can restore them before migration or rotation.

<details>
<summary><strong>Import v1 signing keys and vault seeds</strong></summary>

- Use `secretKeyHandle` or the keypair object. A 64-byte signing seed and a 4,064-byte expanded secret are ambiguous. v2 requires the original `suite` for untagged bytes or Base64URL values, including Ed25519/ML-DSA-65. For example, `pqcSign.sign(data, rawKey, { suite: 'p256-ml-dsa-65' })`. Never guess from a secret's length. Frozen v1 wire fixtures remain tested.
- New key files store suite and key ID. Legacy active pairs are checked against their public keys. A legacy previous vault seed with no metadata is interpreted as X-Wing. Recover other historical suites using trusted deployment records before migrating. Missing old keys cannot be reconstructed by this update.

</details>

<details>
<summary><strong>Rotate and export keys</strong></summary>

- Back up and verify restoration before explicit `keygen --type vault --rotate` or `keygen --type sign --rotate`. Reload providers after rotation. Retained vault seeds decrypt historical records. Only the signing public keys are retained for prior signatures. Rotation does not revoke a compromised key. Use a revocation policy and a separate retention plan.
- Use `keygen --out new.json --json` only for a new private export. It contains secrets. Printing secrets through the CLI is disabled. A stale `.lock` after a crash requires manual review before removal.

</details>

<details>
<summary><strong>Configure policy and distribute licenses</strong></summary>

- Policy is opt-in. A supplied policy defaults to minimum level 3. Call options can tighten a global policy. `CNSA_2_0_CRYPTO_POLICY` is a restrictive example preset and does not establish regulatory compliance.
- Distribute licenses and warranties as `certificatePem` files. The legacy `qrPayload` URI alias exceeds a single standard QR symbol in byte mode. For an online QR, encode a short application-controlled reference and verify the retrieved certificate.

</details>

## Audit and local MCP

```sh
npx --no-install pqc-for-vibe audit ./src --strict --cbom cbom.json
npx --no-install pqc-for-vibe audit --protocol ./nginx.conf --strict
npx --no-install pqc-for-vibe standards --query NIST-IR-8547
```

Choose a fresh path for each CBOM report. The scanner scores the patterns it recognizes. A result of **N/A** means it found no evidence to score. Unsupported files, suppressed findings and dynamic code can hide uses.

<details>
<summary><strong>Language coverage, strict mode and CBOM validation</strong></summary>

The scanner uses the TypeScript AST for JS/TS when available. Python, Go, Rust, Java, Kotlin, PHP, Dart, C# and Swift use structural patterns with differing coverage. The skipped counts include line directives. The Python recipe marks the X25519 operation inside the X-Wing construction explicitly so it is not reported as standalone ECDH. Strict mode fails for no scanned files, unreadable or oversized inputs, flagged code or failed protocol checks. `--fail-under` also fails for an unavailable score. The HNDL model uses configurable assumptions. CBOM exports are tested against the [CycloneDX 1.6 schema](https://github.com/CycloneDX/specification/tree/1.6/schema).

</details>

<details>
<summary><strong>Connect an MCP client and explore the seven tools</strong></summary>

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

</details>

## Project tree

```text
PQC-for-Vibe/
├── SKILL.md                 Agent instructions
├── .cursor/rules/           Cursor integration
├── src/
│   ├── index.ts             Portable SDK
│   ├── node.ts              Filesystem and scanner APIs
│   ├── core/                ML-KEM, ML-DSA and SLH-DSA
│   ├── vault/               Records, streams and passphrases
│   ├── sign/                Tokens, webhooks and licenses
│   ├── keys/                Providers, handles and rotation
│   ├── policy/              Suite restrictions and revocation
│   ├── audit/               Scanner and CycloneDX reports
│   ├── standards/           Offline registry
│   ├── cli/                 Command-line interface
│   └── mcp/                 Local MCP server
├── examples/                Runnable TypeScript examples
├── references/              Integration guides and Python code
├── scripts/                 Package and interoperability checks
└── tests/
    ├── lab/vectors/         ACVP cases and regression fixtures
    └── schemas/             CycloneDX validation
```

## Verification and references

The [CI workflow](https://github.com/swapnilbhatta1/PQC-for-Vibe/actions/workflows/ci.yml) runs 646 tests on each of Node 20, 22 and 24. These include 588 selected [NIST ACVP-Server cases](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files). The cases check primitive outputs. They do not certify the SDK, hybrid protocols or application security.

| Run from a source checkout | What it checks |
| :-- | :-- |
| `npm run typecheck` · `npm test` | Types and the full test suite |
| `npm run test:lab` | Offline ACVP cases, local regression, malformed inputs and property tests |
| `npm run vectors:check` | [Upstream hashes and fixture selection](tests/lab/vectors/README.md) |
| `npm run build` · `npm run test:package` | Build output, clean install, README examples and MCP tools |
| `npm run audit:self` | Strict scan of the SDK source |

A successful browser bundle checks portability. Test each deployment runtime separately.

### Further reading

- **SDK** · [Wire sizes](references/algorithm-specs.md) · [Payments](references/ecommerce-and-fintech-patterns.md) · [SaaS and streaming](references/saas-ai-and-chat-patterns.md)
- **Integrations** · [Python](references/python-recipes.md) · [KMS and HSM sketches](references/kms-and-hsm-adapters.md) · [Agent skill](SKILL.md)

---

<p align="center">
  <a href="./LICENSE">MIT License</a> · <a href="./CONTRIBUTING.md">Contributing</a> · <a href="./SECURITY.md">Report a security issue</a>
</p>
