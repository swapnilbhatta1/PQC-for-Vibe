## PQC-for-Vibe 2.0.1

- Node 20 compatibility is restored for the MCP server dependency and build tools. The project pins `@hono/node-server` 2.1.13 and `tsup` 8.5.1 while keeping `esbuild` 0.28.2.
- CI now enforces dependency engine requirements across Node 20, 22 and 24. The same suite can run on Ubuntu x64 and ARM64.
- The v2.0.0 public API, key files and wire formats are unchanged. Keep your existing keys.

## Install or upgrade

Run `npm install --save-exact pqc-for-vibe@2.0.1` in your app to upgrade the SDK. For project instructions, run `npx pqc-for-vibe@2.0.1 init`. Review any existing skill files before replacing local customizations.

For offline installation, verify the attached tarball against `SHA256SUMS`, then use `npm install ./pqc-for-vibe-2.0.1.tgz`.

[Migration guide](https://github.com/swapnilbhatta1/PQC-for-Vibe/blob/v2.0.1/README.md#key-lifecycle-and-v1-migration) · [Security guidance](https://github.com/swapnilbhatta1/PQC-for-Vibe/blob/v2.0.1/SECURITY.md)
