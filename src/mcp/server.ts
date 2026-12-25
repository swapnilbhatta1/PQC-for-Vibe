import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { generateCycloneDxCbom } from '../audit/cbom.js';
import { formatTerminalScorecard, scanCodebase } from '../audit/scanner.js';
import { generateArchivalKeyPair, signArchivalDocument, verifyArchivalDocument } from '../sign/archival.js';
import { generateSigningKeyPair, hybridSignBase64Url, hybridVerify } from '../sign/hybrid-sign.js';
import { generateLicense, verifyLicense } from '../sign/license.js';
import { issueToken, verifyToken } from '../sign/token.js';
import { signWebhookPayload, verifyWebhookPayload } from '../sign/webhook.js';
import { generateEncryptionKeyPair } from '../vault/hybrid-vault.js';

export function resolvePackageRoot(): string {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  for (let i = 0; i < 4; i++) {
    if (existsSync(path.join(dir, 'package.json')) && existsSync(path.join(dir, 'SKILL.md'))) {
      return dir;
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      break;
    }
    dir = parent;
  }
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
}

const RECIPE_FILE_MAP: Record<string, { title: string; relativePath: string }> = {
  'skill': {
    title: 'Universal Post-Quantum Vibe-Coding Agent Skill (SKILL.md)',
    relativePath: 'SKILL.md',
  },
  'algorithm-specs': {
    title: 'NIST FIPS 203/204/205 Hybrid Byte Sizes & Wire Specs',
    relativePath: 'references/algorithm-specs.md',
  },
  'ecommerce-fintech': {
    title: 'E-Commerce PII Vault, Payment Webhooks & Fintech Ledger Patterns',
    relativePath: 'references/ecommerce-and-fintech-patterns.md',
  },
  'saas-ai-chat': {
    title: 'SaaS PQT1 Tokens, Offline License Keys, AI RAG Vault & E2EE Chat Patterns',
    relativePath: 'references/saas-ai-and-chat-patterns.md',
  },
  'python': {
    title: 'Python / FastAPI / Django Hybrid PQC Recipes (liboqs + cryptography)',
    relativePath: 'references/python-recipes.md',
  },
};

/**
 * Creates a configured `McpServer` instance exposing `keygen`, `audit_codebase`,
 * `test_sign`, and `lookup_recipe` tools plus reference resources.
 */
export function createPqcMcpServer(): McpServer {
  const server = new McpServer({
    name: 'pqc-for-vibe',
    version: '1.0.0',
  });

  // 1. Tool: keygen
  server.registerTool(
    'keygen',
    {
      title: 'Generate Post-Quantum Hybrid Keypair',
      description:
        'Generates NIST FIPS-standardized hybrid cryptographic keypairs (vault = X-Wing ML-KEM-768 + X25519; sign = Ed25519 + ML-DSA-65; archival = Ed25519 + SLH-DSA-SHA2-128s) formatted as ready-to-use .env variables.',
      inputSchema: {
        keyType: z
          .enum(['vault', 'sign', 'archival', 'all'])
          .default('all')
          .describe('Which hybrid PQC keypair family to generate'),
      },
    },
    async ({ keyType }) => {
      const blocks: string[] = [];
      const payload: Record<string, unknown> = {};

      if (keyType === 'vault' || keyType === 'all') {
        const kp = generateEncryptionKeyPair();
        payload.vault = {
          algorithm: 'X-Wing (ML-KEM-768 + X25519)',
          kidHex: kp.kidHex,
          publicKeyBytes: kp.publicKey.length,
          secretKeyBytes: kp.secretKey.length,
          publicKeyBase64Url: kp.publicKeyBase64Url,
          secretKeyBase64Url: kp.secretKeyBase64Url,
        };
        blocks.push(
          `# Flow 1: Hybrid Encryption Vault (X-Wing ML-KEM-768 + X25519 | kid=${kp.kidHex})`,
          `PQC_VAULT_PUBLIC_KEY="${kp.publicKeyBase64Url}"`,
          `# SERVER-ONLY SECRET — NEVER expose via NEXT_PUBLIC_ or VITE_:`,
          `PQC_VAULT_SECRET_KEY="${kp.secretKeyBase64Url}"`,
          ''
        );
      }

      if (keyType === 'sign' || keyType === 'all') {
        const kp = generateSigningKeyPair();
        payload.sign = {
          algorithm: 'Hybrid Ed25519 + ML-DSA-65 (FIPS 204)',
          kidHex: kp.kidHex,
          publicKeyBytes: kp.publicKey.length,
          secretKeyBytes: kp.secretKey.length,
          seedBytes: kp.seed.length,
          publicKeyBase64Url: kp.publicKeyBase64Url,
          seedBase64Url: kp.seedBase64Url,
        };
        blocks.push(
          `# Flow 2: Hybrid Digital Signatures (Ed25519 + ML-DSA-65 | kid=${kp.kidHex})`,
          `PQC_SIGNING_PUBLIC_KEY="${kp.publicKeyBase64Url}"`,
          `# SERVER-ONLY COMPACT 64B DUAL SEED (expands deterministically to 4,064B key):`,
          `PQC_SIGNING_SECRET_KEY="${kp.seedBase64Url}"`,
          ''
        );
      }

      if (keyType === 'archival' || keyType === 'all') {
        const kp = generateArchivalKeyPair();
        payload.archival = {
          algorithm: 'Archival Ed25519 + SLH-DSA-SHA2-128s (FIPS 205)',
          kidHex: kp.kidHex,
          publicKeyBytes: kp.publicKey.length,
          secretKeyBytes: kp.secretKey.length,
          publicKeyBase64Url: kp.publicKeyBase64Url,
          secretKeyBase64Url: kp.secretKeyBase64Url,
        };
        blocks.push(
          `# Flow 3: 30-Year Archival Hash Signatures (Ed25519 + SLH-DSA-SHA2-128s | kid=${kp.kidHex})`,
          `PQC_ARCHIVAL_PUBLIC_KEY="${kp.publicKeyBase64Url}"`,
          `PQC_ARCHIVAL_SECRET_KEY="${kp.secretKeyBase64Url}"`,
          ''
        );
      }

      return {
        content: [
          {
            type: 'text',
            text: `${blocks.join('\n')}\nJSON Metadata:\n${JSON.stringify(payload, null, 2)}`,
          },
        ],
      };
    }
  );

  // 2. Tool: audit_codebase
  server.registerTool(
    'audit_codebase',
    {
      title: 'Audit Codebase for Quantum & Vibe-Coding Crypto Vulnerabilities',
      description:
        'Scans TS/JS, Python, Go, Rust, Java, PHP, Dart, and .env files for quantum-vulnerable RSA/ECDSA/JWTs and vibe-coding crypto bugs, returning a Quantum Readiness Score (0-100), remediation snippets, and optional CycloneDX v1.6 CBOM.',
      inputSchema: {
        targetPath: z
          .string()
          .default('.')
          .describe('Absolute or relative path to the directory or file to scan'),
        writeCbomPath: z
          .string()
          .optional()
          .describe('Optional file path to write CycloneDX v1.6 cbom.json'),
      },
    },
    async ({ targetPath, writeCbomPath }) => {
      const report = await scanCodebase(targetPath);
      const scorecard = formatTerminalScorecard(report);
      const cbom = generateCycloneDxCbom(report, path.basename(report.scannedPath));

      if (writeCbomPath) {
        const resolvedOut = path.resolve(writeCbomPath);
        await writeFile(resolvedOut, JSON.stringify(cbom, null, 2), 'utf8');
      }

      return {
        content: [
          {
            type: 'text',
            text: [
              scorecard,
              writeCbomPath
                ? `\nCycloneDX v1.6 CBOM written to: ${path.resolve(writeCbomPath)}`
                : '',
              `\nCBOM Summary: ${cbom.components.length} cryptographic asset groups, ${cbom.vulnerabilities.length} actionable vulnerabilities.`,
            ].join('\n'),
          },
        ],
      };
    }
  );

  // 3. Tool: test_sign
  server.registerTool(
    'test_sign',
    {
      title: 'Test Hybrid Post-Quantum Signing & Verification Flow',
      description:
        'Executes a live cryptographic sign-and-verify round-trip using Ed25519 + ML-DSA-65 (general, token, webhook, license) or Ed25519 + SLH-DSA-SHA2-128s (archival) and returns wire artifacts.',
      inputSchema: {
        mode: z
          .enum(['sign', 'token', 'webhook', 'license', 'archival'])
          .default('token')
          .describe('Which domain-separated signature workflow to execute'),
        payload: z
          .string()
          .default('{"userId":"usr_42","role":"admin"}')
          .describe('Message string, JSON claims, or webhook body to sign'),
      },
    },
    async ({ mode, payload }) => {
      if (mode === 'archival') {
        const kp = generateArchivalKeyPair();
        const bundle = signArchivalDocument(payload, kp.secretKey, {
          filename: 'contract.txt',
          mimeType: 'text/plain',
        });
        const verified = verifyArchivalDocument(bundle, payload, kp.publicKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode,
                  algorithm: 'Ed25519 + SLH-DSA-SHA2-128s (FIPS 205)',
                  signatureBytes: bundle.signature.length,
                  verified,
                  manifest: bundle.manifest,
                  publicKeyBase64Url: kp.publicKeyBase64Url,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      const kp = generateSigningKeyPair();

      if (mode === 'token') {
        let claimsObj: Record<string, unknown>;
        try {
          const parsed = JSON.parse(payload);
          claimsObj =
            typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
              ? (parsed as Record<string, unknown>)
              : { data: payload };
        } catch {
          claimsObj = { sub: payload };
        }
        const token = issueToken(claimsObj, kp.secretKey, { expiresIn: '1h' });
        const verifiedClaims = verifyToken(token, kp.publicKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode,
                  domainContext: 'pqc-vibe:token:v1',
                  token,
                  verified: verifiedClaims !== false,
                  verifiedClaims,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      if (mode === 'webhook') {
        const signed = signWebhookPayload(payload, kp.secretKey);
        const verified = verifyWebhookPayload(payload, signed.headers, kp.publicKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode,
                  domainContext: 'pqc-vibe:webhook:v1',
                  headers: signed.headers,
                  verified,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      if (mode === 'license') {
        const bundle = generateLicense(
          {
            productId: 'vibe-saas-pro',
            customerId: payload.slice(0, 48) || 'cust_demo',
            tier: 'enterprise',
            expiresAt: null,
            maxActivations: 5,
          },
          kp.secretKey
        );
        const verified = verifyLicense(bundle.licenseKey, kp.publicKey);
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode,
                  domainContext: 'pqc-vibe:license:v1',
                  licenseKey: bundle.licenseKey,
                  qrPayload: bundle.qrPayload,
                  verified: verified !== false,
                  claims: verified,
                },
                null,
                2
              ),
            },
          ],
        };
      }

      const sigB64 = hybridSignBase64Url(payload, kp.secretKey, { purpose: 'mcp-test' });
      const verified = hybridVerify(sigB64, payload, kp.publicKey, { purpose: 'mcp-test' });
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                mode: 'sign',
                domainContext: 'pqc-vibe:sign:v1:mcp-test',
                signatureBase64Url: sigB64,
                verified,
              },
              null,
              2
            ),
          },
        ],
      };
    }
  );

  // 4. Tool: lookup_recipe
  server.registerTool(
    'lookup_recipe',
    {
      title: 'Lookup Post-Quantum Vibe-Coding Implementation Recipe',
      description:
        'Retrieves copy-paste production recipes and architectural specifications for E-Commerce, Fintech, SaaS, AI/RAG, E2EE Chat, Python/FastAPI liboqs backends, or the SKILL.md routing tree.',
      inputSchema: {
        topic: z
          .enum(['skill', 'algorithm-specs', 'ecommerce-fintech', 'saas-ai-chat', 'python'])
          .describe('Which reference guide or domain recipe to retrieve'),
      },
    },
    async ({ topic }) => {
      const entry = RECIPE_FILE_MAP[topic];
      if (!entry) {
        return {
          content: [{ type: 'text', text: `Unknown recipe topic: ${topic}` }],
          isError: true,
        };
      }

      const pkgRoot = resolvePackageRoot();
      const fullPath = path.join(pkgRoot, entry.relativePath);
      try {
        const markdown = await readFile(fullPath, 'utf8');
        return {
          content: [
            {
              type: 'text',
              text: `# ${entry.title}\n\n${markdown}`,
            },
          ],
        };
      } catch (err) {
        return {
          content: [
            {
              type: 'text',
              text: `Unable to read ${entry.relativePath}: ${(err as Error).message}`,
            },
          ],
          isError: true,
        };
      }
    }
  );

  // Register static MCP resources for each bundled markdown guide
  for (const [slug, info] of Object.entries(RECIPE_FILE_MAP)) {
    const uri = `pqc://docs/${slug}`;
    server.registerResource(
      `pqc-${slug}`,
      uri,
      {
        title: info.title,
        description: info.title,
        mimeType: 'text/markdown',
      },
      async () => {
        const pkgRoot = resolvePackageRoot();
        const text = await readFile(path.join(pkgRoot, info.relativePath), 'utf8');
        return {
          contents: [
            {
              uri,
              mimeType: 'text/markdown',
              text,
            },
          ],
        };
      }
    );
  }

  return server;
}

/**
 * Starts the `pqc-for-vibe` MCP Server over stdio transport.
 */
export async function startMcpServer(): Promise<void> {
  const server = createPqcMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
