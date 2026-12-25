import { existsSync } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { generateCycloneDxCbom } from '../audit/cbom.js';
import {
  validateProtocolConfigText,
  type ProtocolConfigKind,
} from '../audit/protocol-config.js';
import { formatTerminalScorecard, scanCodebase } from '../audit/scanner.js';
import type { ArchivalSuiteId, KemSuiteId, SignatureSuiteId } from '../constants.js';
import {
  provisionZeroLeakKeyFile,
  resolveSafeWorkspacePath,
} from '../keys/file-provider.js';
import {
  generateArchivalKeyPair,
  signArchivalDocument,
  verifyArchivalDocument,
} from '../sign/archival.js';
import {
  generateSigningKeyPair,
  hybridSignBase64Url,
  hybridVerify,
} from '../sign/hybrid-sign.js';
import { generateLicense, verifyLicense } from '../sign/license.js';
import { issueToken, verifyToken } from '../sign/token.js';
import { signWebhookPayload, verifyWebhookPayload } from '../sign/webhook.js';
import { pqcStandards } from '../standards/registry.js';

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
  skill: {
    title: 'Universal Post-Quantum Vibe-Coding Agent Skill (SKILL.md)',
    relativePath: 'SKILL.md',
  },
  'algorithm-specs': {
    title: 'NIST FIPS 203/204/205 Multi-Level Hybrid Byte Sizes & Wire Specs',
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
  python: {
    title: 'Python / FastAPI / Django Hybrid PQC Recipes (liboqs + cryptography)',
    relativePath: 'references/python-recipes.md',
  },
  'kms-hsm': {
    title: 'AWS KMS, Google Cloud KMS, HashiCorp Vault & PKCS#11 HSM KeyProvider Adapters',
    relativePath: 'references/kms-and-hsm-adapters.md',
  },
};

/**
 * Creates a hardened Zero-Private-Key-Leak `McpServer` instance (v1.3.0).
 *
 * Security Invariant:
 * `keygen` and `rotate_key` NEVER emit raw `secretKey`, `seed`, or `.env` secret strings
 * into MCP JSON/text responses or LLM context windows. Secret material is written directly
 * to disk inside `workspaceRoot` with atomic `0o600` permissions and `.gitignore` protection.
 */
export function createPqcMcpServer(): McpServer {
  const server = new McpServer({
    name: 'pqc-for-vibe',
    version: '1.3.0',
  });

  // 1. Tool: keygen (Zero-Private-Key-Leak Architecture)
  server.registerTool(
    'keygen',
    {
      title: 'Provision Post-Quantum Hybrid Keypair (Zero-Private-Key-Leak)',
      description:
        'Generates NIST FIPS 203/204/205 hybrid keypairs and saves secret keys directly to a local 0600 file (.env.pqc) inside workspaceRoot while updating .gitignore. Never exposes private keys to the LLM prompt window.',
      inputSchema: {
        keyType: z
          .enum(['vault', 'sign', 'archival', 'all'])
          .default('vault')
          .describe('Which hybrid PQC keypair family to provision'),
        kemSuite: z
          .enum([
            'x-wing',
            'ml-kem-512-x25519',
            'ml-kem-768-p256',
            'ml-kem-1024-x25519',
            'ml-kem-1024-p384',
          ])
          .default('x-wing')
          .describe('Hybrid KEM suite when keyType is vault or all'),
        signatureSuite: z
          .enum([
            'ed25519-ml-dsa-44',
            'ed25519-ml-dsa-65',
            'p256-ml-dsa-65',
            'ed25519-ml-dsa-87',
          ])
          .default('ed25519-ml-dsa-65')
          .describe('Hybrid Signature suite when keyType is sign or all'),
        archivalSuite: z
          .string()
          .default('ed25519-slh-dsa-sha2-128s')
          .describe('Archival Ed25519 + SLH-DSA suite when keyType is archival or all'),
        workspaceRoot: z
          .string()
          .default('.')
          .describe('Target workspace root directory'),
        outFile: z
          .string()
          .default('.env.pqc')
          .describe('Relative path inside workspaceRoot to store 0600 secret keys'),
      },
    },
    async ({ keyType, kemSuite, signatureSuite, archivalSuite, workspaceRoot, outFile }) => {
      const typesToRun: Array<'vault' | 'sign' | 'archival'> =
        keyType === 'all' ? ['vault', 'sign', 'archival'] : [keyType];

      const results = [];
      for (const kt of typesToRun) {
        const res = await provisionZeroLeakKeyFile({
          workspaceRoot,
          outRelativePath: outFile,
          keyType: kt,
          kemSuite: kemSuite as KemSuiteId,
          signatureSuite: signatureSuite as SignatureSuiteId,
          archivalSuite: archivalSuite as ArchivalSuiteId,
          rotate: false,
        });
        results.push(res);
      }

      const outputPayload = results.length === 1 ? results[0] : { provisionedKeys: results };
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(outputPayload, null, 2),
          },
        ],
      };
    }
  );

  // 2. Tool: rotate_key (Zero-Private-Key-Leak Key Rotation)
  server.registerTool(
    'rotate_key',
    {
      title: 'Rotate Post-Quantum Hybrid Keypair Safely on Disk',
      description:
        'Rotates active vault or signing keys inside .env.pqc (preserving previous key for zero-downtime decryption/verification) with 0600 permissions and zero secret key exposure to the LLM.',
      inputSchema: {
        keyType: z.enum(['vault', 'sign']).default('vault'),
        kemSuite: z
          .enum([
            'x-wing',
            'ml-kem-512-x25519',
            'ml-kem-768-p256',
            'ml-kem-1024-x25519',
            'ml-kem-1024-p384',
          ])
          .default('x-wing'),
        signatureSuite: z
          .enum([
            'ed25519-ml-dsa-44',
            'ed25519-ml-dsa-65',
            'p256-ml-dsa-65',
            'ed25519-ml-dsa-87',
          ])
          .default('ed25519-ml-dsa-65'),
        workspaceRoot: z.string().default('.'),
        outFile: z.string().default('.env.pqc'),
      },
    },
    async ({ keyType, kemSuite, signatureSuite, workspaceRoot, outFile }) => {
      const rotated = await provisionZeroLeakKeyFile({
        workspaceRoot,
        outRelativePath: outFile,
        keyType,
        kemSuite: kemSuite as KemSuiteId,
        signatureSuite: signatureSuite as SignatureSuiteId,
        rotate: true,
      });

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ rotated: true, ...rotated }, null, 2),
          },
        ],
      };
    }
  );

  // 3. Tool: audit_codebase (AST + Structural + Mosca HNDL + Protocol Config + CBOM)
  server.registerTool(
    'audit_codebase',
    {
      title: 'Audit Codebase for Quantum, HNDL & Vibe-Coding Crypto Vulnerabilities',
      description:
        'Runs alias-aware TypeScript AST + multi-language structural crypto analysis, Mosca HNDL exposure classification, TLS/OpenSSH protocol readiness checks, and CycloneDX v1.6 CBOM generation.',
      inputSchema: {
        targetPath: z
          .string()
          .default('.')
          .describe('Directory or file path to audit'),
        writeCbomPath: z
          .string()
          .optional()
          .describe('Optional relative path inside targetPath to export cbom.json'),
        dataShelfLifeYearsX: z.number().positive().default(10),
        migrationTimeYearsY: z.number().positive().default(2),
        crqcHorizonYearsZ: z.number().positive().default(8),
      },
    },
    async ({
      targetPath,
      writeCbomPath,
      dataShelfLifeYearsX,
      migrationTimeYearsY,
      crqcHorizonYearsZ,
    }) => {
      const report = await scanCodebase(targetPath, {
        dataShelfLifeYearsX,
        migrationTimeYearsY,
        crqcHorizonYearsZ,
      });
      const scorecard = formatTerminalScorecard(report);
      const cbom = generateCycloneDxCbom(report, path.basename(report.scannedPath));

      let savedCbomLocation = '';
      if (writeCbomPath) {
        const safeOut = resolveSafeWorkspacePath(
          path.resolve(targetPath),
          writeCbomPath
        );
        await writeFile(safeOut.resolvedTarget, JSON.stringify(cbom, null, 2) + '\n', 'utf8');
        savedCbomLocation = safeOut.resolvedTarget;
      }

      return {
        content: [
          {
            type: 'text',
            text: [
              scorecard,
              savedCbomLocation ? `\nCycloneDX v1.6 CBOM written to: ${savedCbomLocation}` : '',
              `\nCBOM Summary: ${cbom.components.length} cryptographic asset groups, ${cbom.vulnerabilities.length} actionable vulnerabilities.`,
            ].join('\n'),
          },
        ],
      };
    }
  );

  // 4. Tool: lookup_pqc_standard (Phase 2.2 Standards Intelligence Registry)
  server.registerTool(
    'lookup_pqc_standard',
    {
      title: 'Lookup NIST FIPS, CNSA 2.0 & IETF PQC Standards Intelligence',
      description:
        'Queries the offline-bundled PQC standards registry (FIPS 203, FIPS 204, FIPS 205, Draft FIPS 206 exclusion rationale, NIST IR 8547 2030/2035 deprecation schedule, X-Wing, Hybrid TLS 1.3).',
      inputSchema: {
        query: z
          .string()
          .optional()
          .describe('Standard ID (e.g. "FIPS-203", "FIPS-206-DRAFT", "IETF-XWING") or classical algorithm ("RSA-2048", "ECDSA")'),
      },
    },
    async ({ query }) => {
      if (!query || query.trim().length === 0) {
        return {
          content: [{ type: 'text', text: JSON.stringify(pqcStandards.raw, null, 2) }],
        };
      }
      const standard = pqcStandards.get(query);
      const timeline = pqcStandards.getDeprecationTimeline(query);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify({ query, standard, classicalDeprecationTimeline: timeline }, null, 2),
          },
        ],
      };
    }
  );

  // 5. Tool: validate_protocol_config (Phase 3.2 TLS 1.3 / OpenSSH Config Validator)
  server.registerTool(
    'validate_protocol_config',
    {
      title: 'Validate Nginx, OpenSSL 3.5+ or OpenSSH Config for Hybrid PQC Readiness',
      description:
        'Checks TLS 1.3 web server configs (nginx.conf, openssl.cnf, Caddyfile) for X25519MLKEM768 hybrid groups and OpenSSH configs (sshd_config, ssh_config) for mlkem768x25519-sha256.',
      inputSchema: {
        configText: z.string().optional().describe('Inline configuration file content to validate'),
        filePath: z.string().optional().describe('Path to configuration file on disk'),
        kind: z
          .enum(['nginx-tls', 'openssl-tls', 'caddy-tls', 'node-tls', 'openssh'])
          .optional()
          .describe('Explicit protocol config flavor'),
      },
    },
    async ({ configText, filePath, kind }) => {
      let text = configText ?? '';
      const labelPath = filePath ?? (kind === 'openssh' ? 'sshd_config' : 'nginx.conf');
      if (!text && filePath) {
        text = await readFile(path.resolve(filePath), 'utf8');
      }
      const validation = validateProtocolConfigText(
        text,
        labelPath,
        kind as ProtocolConfigKind | undefined
      );
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(validation, null, 2),
          },
        ],
      };
    }
  );

  // 6. Tool: test_sign (Ephemeral self-test — emits only public key & signature verification proof, zero private keys)
  server.registerTool(
    'test_sign',
    {
      title: 'Test Hybrid Post-Quantum Signing & Verification Flow',
      description:
        'Executes a live ephemeral cryptographic sign-and-verify round-trip across hybrid signature or archival suites and returns only public verification artifacts.',
      inputSchema: {
        mode: z
          .enum(['sign', 'token', 'webhook', 'license', 'archival'])
          .default('token'),
        suite: z
          .enum([
            'ed25519-ml-dsa-44',
            'ed25519-ml-dsa-65',
            'p256-ml-dsa-65',
            'ed25519-ml-dsa-87',
          ])
          .default('ed25519-ml-dsa-65'),
        payload: z
          .string()
          .default('{"userId":"usr_42","role":"admin"}'),
      },
    },
    async ({ mode, suite, payload }) => {
      if (mode === 'archival') {
        const kp = generateArchivalKeyPair();
        try {
          const bundle = signArchivalDocument(payload, kp.secretKeyHandle, {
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
                    suite: kp.suite,
                    kid: kp.kidHex,
                    signatureBytes: bundle.signature.length,
                    verified,
                    manifest: bundle.manifest,
                    publicKey: kp.prefixedPublicKey,
                  },
                  null,
                  2
                ),
              },
            ],
          };
        } finally {
          kp.secretKey.fill(0);
          kp.secretKeyHandle.zeroize();
        }
      }

      const kp = generateSigningKeyPair({ suite });
      try {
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
          const token = issueToken(claimsObj, kp.secretKeyHandle, {
            expiresIn: '1h',
            suite,
          });
          const verifiedClaims = verifyToken(token, kp.publicKey);
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    mode,
                    suite,
                    kid: kp.kidHex,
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
          const signed = signWebhookPayload(payload, kp.secretKeyHandle, { suite });
          const verified = verifyWebhookPayload(payload, signed.headers, kp.publicKey);
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    mode,
                    suite,
                    kid: kp.kidHex,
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
              suite,
            },
            kp.secretKeyHandle
          );
          const verified = verifyLicense(bundle.licenseKey, kp.publicKey);
          return {
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    mode,
                    suite,
                    kid: kp.kidHex,
                    domainContext: 'pqc-vibe:license:v1',
                    licenseKey: bundle.licenseKey,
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

        const sigB64 = hybridSignBase64Url(payload, kp.secretKeyHandle, {
          purpose: 'mcp-test',
          suite,
        });
        const verified = hybridVerify(sigB64, payload, kp.publicKey, {
          purpose: 'mcp-test',
          suite,
        });
        return {
          content: [
            {
              type: 'text',
              text: JSON.stringify(
                {
                  mode: 'sign',
                  suite,
                  kid: kp.kidHex,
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
      } finally {
        kp.secretKey.fill(0);
        kp.seed.fill(0);
        kp.secretKeyHandle.zeroize();
      }
    }
  );

  // 7. Tool: lookup_recipe
  server.registerTool(
    'lookup_recipe',
    {
      title: 'Lookup Post-Quantum Vibe-Coding Implementation Recipe',
      description:
        'Retrieves copy-paste production recipes for E-Commerce, Fintech, SaaS, AI/RAG, E2EE Chat, Python/FastAPI liboqs backends, Cloud KMS / HSM KeyProvider adapters, or SKILL.md.',
      inputSchema: {
        topic: z
          .enum([
            'skill',
            'algorithm-specs',
            'ecommerce-fintech',
            'saas-ai-chat',
            'python',
            'kms-hsm',
          ])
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

  // Static MCP Resources: Reference Guides + PQC Standards Intelligence Registry
  server.registerResource(
    'pqc-standards-registry',
    'pqc://standards/registry',
    {
      title: 'NIST FIPS, CNSA 2.0 & IETF Post-Quantum Standards Registry (v1)',
      description:
        'Structured JSON database of finalized & draft PQC standards, byte sizes, and NIST IR 8547 2030/2035 deprecation timelines.',
      mimeType: 'application/json',
    },
    async () => ({
      contents: [
        {
          uri: 'pqc://standards/registry',
          mimeType: 'application/json',
          text: JSON.stringify(pqcStandards.raw, null, 2),
        },
      ],
    })
  );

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

export async function startMcpServer(): Promise<void> {
  const server = createPqcMcpServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
