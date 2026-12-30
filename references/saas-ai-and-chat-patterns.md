# SaaS, AI Agent / RAG, E2EE Chat & Browser Extension Patterns

Integration examples for custom tokens and licenses, encrypting AI vector database chunks, signing agent-to-agent tool calls, and streaming end-to-end encrypted files.

---

## 1. Stateless Quantum-Safe SaaS Session & API Entitlements (`pqcToken`)

Replaces `RS256` / `ES256` JWT libraries (`jsonwebtoken`, `jose`) with `PQT1` tokens (`pqt1.<payload>.<hybrid_sig>`). Algorithm-confusion (`RS256 -> HS256`) and `"alg": "none"` attacks are structurally impossible because `PQT1` has no caller-controlled algorithm header.

```typescript
import { pqcToken } from 'pqc-for-vibe';

// Auth service issues token on login
export function issueSessionToken(user: { id: string; orgId: string; plan: 'free' | 'pro' }) {
  return pqcToken.issue(
    { orgId: user.orgId, plan: user.plan },
    process.env.PQC_SIGNING_SECRET_KEY!,
    {
      suite: 'ed25519-ml-dsa-65',
      subject: user.id,
      issuer: 'https://auth.my-vibe-saas.com',
      audience: 'https://api.my-vibe-saas.com',
      expiresIn: '1h',
    }
  );
}

// Edge / API route verifies token with zero database round-trips
export function authenticateRequest(authHeader: string | null) {
  if (!authHeader?.startsWith('Bearer ')) return null;
  const rawToken = authHeader.slice(7).trim();

  const claims = pqcToken.verify<{ orgId: string; plan: 'free' | 'pro' }>(
    rawToken,
    process.env.PQC_SIGNING_PUBLIC_KEY!,
    {
      issuer: 'https://auth.my-vibe-saas.com',
      audience: 'https://api.my-vibe-saas.com',
    }
  );

  // `claims` is literal `false` if invalid/expired, or strongly typed claims object if authentic
  return claims || null;
}
```

---

## 2. Offline-Verifiable Desktop, CLI & Mobile SaaS License Keys (`pqcLicense`)

Embed **only** the 1,984-byte `PQC_SIGNING_PUBLIC_KEY` inside your Electron, Tauri, React Native, or CLI binary. A valid signature authenticates the license. A local client can still be modified to skip verification.

```typescript
import { pqcLicense } from 'pqc-for-vibe';

// Embed public key constant in shipped desktop/CLI app (safe to be public!)
const EMBEDDED_PRODUCT_PUBLIC_KEY = '...1,984-byte Base64URL public key...';

export function activateOfflineLicense(certificateOrKeyText: string) {
  const license = pqcLicense.verify(certificateOrKeyText, EMBEDDED_PRODUCT_PUBLIC_KEY, {
    expectedProductId: 'hyperstudio-desktop',
  });

  if (!license) {
    throw new Error('Invalid or expired license certificate.');
  }

  return {
    tier: license.tier,
    customerId: license.customerId,
    maxActivations: license.maxActivations,
  };
}
```

---

## 3. Client-encrypted AI Chat Memory, Vector DB RAG Vault & Signed Agent Tool Calls

### 3.1 Client-Encrypted RAG Chunk Payloads (pgvector / Pinecone / Qdrant)

Vector databases frequently store sensitive customer documents in plaintext `metadata.text` alongside embeddings. Encrypt every chunk's raw text and metadata with `pqcVault` bound to `(tenantId, docId, chunkIndex)` to protect chunk text. Embeddings and record IDs can still disclose information.

```typescript
import { pqcVault } from 'pqc-for-vibe';

export async function encryptRagChunk(params: {
  tenantId: string;
  documentId: string;
  chunkIndex: number;
  chunkText: string;
  tenantPublicKey: string;
}) {
  const aadContext = `tenant:${params.tenantId}|doc:${params.documentId}|chunk:${params.chunkIndex}`;
  const sealed = await pqcVault.encrypt(params.chunkText, params.tenantPublicKey, { aadContext });
  return {
    id: `${params.documentId}#${params.chunkIndex}`,
    encryptedText: sealed.serialized, // Store in vector metadata instead of plaintext!
  };
}
```

### 3.2 Signed Agent-to-Agent / MCP Tool Invocation Envelopes

When an orchestrator agent delegates privileged tool calls (e.g., `execute_refund`, `deploy_preview`) to worker agents, wrap the tool authorization in a short-lived 60-second `pqcToken` scoped to the exact tool name and argument SHA-256 hash:

```typescript
import { sha256 } from '@noble/hashes/sha2.js';
import { encodeUtf8, pqcToken, toHex } from 'pqc-for-vibe';

export function signAgentToolInvocation(
  toolName: string,
  toolArgs: Record<string, unknown>,
  orchestratorSecretKey: string
) {
  const argsHash = toHex(sha256(encodeUtf8(JSON.stringify(toolArgs))));
  return pqcToken.issue(
    { tool: toolName, argsSha256: argsHash },
    orchestratorSecretKey,
    { suite: 'ed25519-ml-dsa-65', expiresIn: '60s', audience: 'worker-agent-pool', issuer: 'orchestrator-agent' }
  );
}
```

---

## 4. End-to-End Encrypted (E2EE) Large File Streaming (`pqcStream`) & Passphrase Sync (`pqcPassphraseVault`)

### 4.1 Local User Key Hierarchy from a Human Passphrase

```typescript
import { pqcPassphraseVault } from 'pqc-for-vibe';

// On user registration / unlock on client device:
export async function unlockClientDeviceVault(passphrase: string, savedSalt?: Uint8Array) {
  const derived = await pqcPassphraseVault.deriveKeys(passphrase, savedSalt);

  // Sync ONLY `publicKeyBase64Url` + `argonSalt` to server so peers can send E2EE messages/files.
  // `derived.encryptionKeyPair.secretKey` and `derived.localMasterKey` NEVER leave the device!
  return derived;
}
```

### 4.2 Multi-Megabyte Chunked File Encryption (`64 KiB` STREAM-AEAD)

```typescript
import { createReadStream, createWriteStream } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { pqcStream } from 'pqc-for-vibe';

export async function encryptFileToDisk(
  inputPath: string,
  outputPath: string,
  recipientPublicKey: string,
  roomId: string,
  originalFilename: string
) {
  const encryptedGenerator = pqcStream.encryptStream(
    createReadStream(inputPath),
    recipientPublicKey,
    {
      chunkByteLength: 65536,
      aadContext: `room:${roomId}|file:${originalFilename}`,
    }
  );
  await pipeline(Readable.from(encryptedGenerator), createWriteStream(outputPath));
}

export async function decryptFileFromDisk(
  encryptedPath: string,
  outputPath: string,
  recipientSecretKey: string,
  roomId: string,
  originalFilename: string
) {
  const decryptedGenerator = pqcStream.decryptStream(
    createReadStream(encryptedPath),
    recipientSecretKey,
    {
      aadContext: `room:${roomId}|file:${originalFilename}`,
    }
  );
  // outputPath must be a private temporary destination. Publish it only after success.
  await pipeline(Readable.from(decryptedGenerator), createWriteStream(outputPath, {flags: 'wx', mode: 0o600}));
}
```
