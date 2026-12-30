# E-Commerce, Marketplace & Fintech Post-Quantum Patterns

Illustrative integration recipes for Next.js App Router, Supabase / PostgreSQL, payment & courier webhooks, offline digital warranties, and append-only signed fintech ledgers.

---

## 1. Field-Level Hybrid Encrypted Customer PII (Supabase / Postgres)

Never store customer phone numbers, shipping addresses, National IDs (NID/SSN), or tax numbers in plaintext columns—and never omit row-bound `aadContext` (which prevents an attacker with DB write access from copying another user's encrypted column into their own profile row to read it!).

### SQL Schema

```sql
CREATE TABLE customers (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE NOT NULL,
  phone_pqc TEXT NOT NULL,          -- Stores "pqv1$<base64url>"
  shipping_addr_pqc TEXT NOT NULL,  -- Stores "pqv1$<base64url>"
  nid_pqc TEXT,                     -- Stores "pqv1$<base64url>"
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### TypeScript Repository Helper (with Zero-Downtime Key Rotation)

```typescript
import { pqcVault } from 'pqc-for-vibe';

import { FileKeyRingProvider } from 'pqc-for-vibe/node';

const vaultProvider = await FileKeyRingProvider.fromEnvFile('.env.pqc');

export async function sealCustomerPii(
  customerId: string,
  input: { phone: string; shippingAddress: string; nid?: string }
) {
  const [phone_pqc, shipping_addr_pqc, nid_pqc] = await Promise.all([
    pqcVault.encrypt(input.phone, vaultProvider, {
      aadContext: `table:customers|col:phone_pqc|id:${customerId}`,
    }),
    pqcVault.encrypt(input.shippingAddress, vaultProvider, {
      aadContext: `table:customers|col:shipping_addr_pqc|id:${customerId}`,
    }),
    input.nid
      ? pqcVault.encrypt(input.nid, vaultProvider, {
          aadContext: `table:customers|col:nid_pqc|id:${customerId}`,
        })
      : Promise.resolve(null),
  ]);

  return {
    id: customerId,
    phone_pqc: phone_pqc.serialized,
    shipping_addr_pqc: shipping_addr_pqc.serialized,
    nid_pqc: nid_pqc?.serialized ?? null,
  };
}

export async function unsealCustomerPii(row: {
  id: string;
  phone_pqc: string;
  shipping_addr_pqc: string;
  nid_pqc: string | null;
}) {
  const [phone, shippingAddress, nid] = await Promise.all([
    pqcVault.decryptString(row.phone_pqc, vaultProvider, {
      aadContext: `table:customers|col:phone_pqc|id:${row.id}`,
    }),
    pqcVault.decryptString(row.shipping_addr_pqc, vaultProvider, {
      aadContext: `table:customers|col:shipping_addr_pqc|id:${row.id}`,
    }),
    row.nid_pqc
      ? pqcVault.decryptString(row.nid_pqc, vaultProvider, {
          aadContext: `table:customers|col:nid_pqc|id:${row.id}`,
        })
      : Promise.resolve(null),
  ]);

  return { id: row.id, phone, shippingAddress, nid };
}
```

---

## 2. Quantum-Signed Payment, MFS & Courier Webhooks (Next.js App Router)

For systems that require public verification rather than shared keys, use `Ed25519 + ML-DSA-65` dual signatures: only the payment gateway holds `PQC_SIGNING_SECRET_KEY`, while merchant & courier services only hold `PQC_SIGNING_PUBLIC_KEY`.

These examples assume a provisioned Ed25519/ML-DSA-65 pair and explicitly identify the suite. Use a provider for other suites or rotation.

### Sender (Payment Gateway / MFS Payout Engine)

```typescript
import { pqcWebhook } from 'pqc-for-vibe';

export async function dispatchPayoutWebhook(url: string, eventPayload: object) {
  const rawBody = JSON.stringify(eventPayload);
  const signed = pqcWebhook.signPayload(rawBody, process.env.PQC_SIGNING_SECRET_KEY!, { suite: 'ed25519-ml-dsa-65' });

  const res = await fetch(url, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...signed.headers,
    },
    body: rawBody,
  });
  return res.ok;
}
```

### Receiver (`app/api/webhooks/payout/route.ts`)

```typescript
import { pqcWebhook } from 'pqc-for-vibe';

// For multiple instances use verifyWithStore and an atomic shared store as shown in README.md.

export async function POST(req: Request) {
  // CRITICAL: verify over exact raw request bytes before JSON.parse()
  const rawBody = new Uint8Array(await req.arrayBuffer());
  const headersObj = Object.fromEntries(req.headers.entries());

  const isAuthentic = pqcWebhook.verifyPayload(
    rawBody,
    headersObj,
    process.env.PAYMENT_GATEWAY_PQC_PUBLIC_KEY!,
    {
      toleranceSeconds: 300,
    }
  );

  if (!isAuthentic) {
    return new Response(JSON.stringify({ error: 'Invalid or replayed webhook signature' }), {
      status: 401,
    });
  }

  const event = JSON.parse(new TextDecoder().decode(rawBody));
  // Process verified order/payout idempotently...
  return new Response(JSON.stringify({ received: true, eventId: event.id }), { status: 200 });
}
```

---

## 3. Signed E-Commerce Digital Warranty Invoices & Gift Vouchers

```typescript
import { pqcLicense } from 'pqc-for-vibe';

// Issue at checkout completion
export function issueWarrantyCertificate(orderId: string, serialNumber: string, buyerId: string) {
  return pqcLicense.generate(
    {
      suite: 'ed25519-ml-dsa-65',
      prefix: 'WARRANTY',
      productId: 'macbook-m5-care',
      customerId: buyerId,
      tier: '2-year-official-warranty',
      expiresAt: new Date(Date.now() + 2 * 365 * 86400 * 1000).toISOString(),
      features: { orderId, serialNumber },
    },
    process.env.PQC_SIGNING_SECRET_KEY!
  );
}

// Service-center technician verifies completely offline using embedded 1,984-byte public key
export function verifyServiceCenterClaim(scannedPayload: string, embeddedPublicKey: string) {
  return pqcLicense.verify(scannedPayload, embeddedPublicKey, {
    expectedPrefix: 'WARRANTY',
    expectedProductId: 'macbook-m5-care',
  });
}
```

---

## 4. Append-Only Hash-Chained + Dual-Signed Fintech Ledger Receipts

Detects changes to the supplied chain by linking `prevHash` + current transaction fields with `SHA-512` and dual-signing every receipt under `purpose: 'fintech-ledger-v1'`:

Pin a trusted latest sequence and digest independently to detect rollback. Use an unambiguous serialization of ledger fields.

```typescript
import { sha512 } from '@noble/hashes/sha2.js';
import { encodeUtf8, pqcSign, toHex } from 'pqc-for-vibe';

export interface LedgerEntry {
  seq: number;
  txId: string;
  fromAccount: string;
  toAccount: string;
  amountMinorUnits: string; // e.g. "250000" ($2,500.00)
  currency: string;
  prevEntryHash: string;
  entryHash: string;
  pqcSignature: string;
}

export function appendSignedLedgerEntry(
  prevEntryHash: string,
  tx: Omit<LedgerEntry, 'prevEntryHash' | 'entryHash' | 'pqcSignature'>,
  signingSecretKey: string
): LedgerEntry {
  const canonicalRow = JSON.stringify([tx.seq, tx.txId, tx.fromAccount, tx.toAccount, tx.amountMinorUnits, tx.currency, prevEntryHash]);
  const entryHash = toHex(sha512(encodeUtf8(canonicalRow)));
  const pqcSignature = pqcSign.signBase64Url(entryHash, signingSecretKey, {
    suite: 'ed25519-ml-dsa-65',
    purpose: 'fintech-ledger-v1',
  });

  return {
    ...tx,
    prevEntryHash,
    entryHash,
    pqcSignature,
  };
}

export function verifyLedgerChain(entries: readonly LedgerEntry[], signingPublicKey: string): boolean {
  let expectedPrevHash = '0'.repeat(128);
  for (const row of entries) {
    if (row.prevEntryHash !== expectedPrevHash) return false;
    const canonicalRow = JSON.stringify([row.seq, row.txId, row.fromAccount, row.toAccount, row.amountMinorUnits, row.currency, row.prevEntryHash]);
    const recomputedHash = toHex(sha512(encodeUtf8(canonicalRow)));
    if (recomputedHash !== row.entryHash) return false;
    const sigOk = pqcSign.verify(row.pqcSignature, row.entryHash, signingPublicKey, {
      suite: 'ed25519-ml-dsa-65',
    purpose: 'fintech-ledger-v1',
    });
    if (!sigOk) return false;
    expectedPrevHash = row.entryHash;
  }
  return true;
}
```
