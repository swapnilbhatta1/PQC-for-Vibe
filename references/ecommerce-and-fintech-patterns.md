# E-Commerce, Marketplace & Fintech Post-Quantum Patterns

Copy-paste production recipes for Next.js App Router, Supabase / PostgreSQL, payment & courier webhooks, QR digital warranties, and append-only signed fintech ledgers.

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

const VAULT_PUBLIC_KEY = process.env.PQC_VAULT_PUBLIC_KEY!;
const VAULT_SECRET_KEYRING = [
  process.env.PQC_VAULT_SECRET_KEY!,
  ...(process.env.PQC_VAULT_OLD_SECRET_KEY ? [process.env.PQC_VAULT_OLD_SECRET_KEY] : []),
];

export async function sealCustomerPii(
  customerId: string,
  input: { phone: string; shippingAddress: string; nid?: string }
) {
  const [phone_pqc, shipping_addr_pqc, nid_pqc] = await Promise.all([
    pqcVault.encrypt(input.phone, VAULT_PUBLIC_KEY, {
      aadContext: `table:customers|col:phone_pqc|id:${customerId}`,
    }),
    pqcVault.encrypt(input.shippingAddress, VAULT_PUBLIC_KEY, {
      aadContext: `table:customers|col:shipping_addr_pqc|id:${customerId}`,
    }),
    input.nid
      ? pqcVault.encrypt(input.nid, VAULT_PUBLIC_KEY, {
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
    pqcVault.decryptString(row.phone_pqc, VAULT_SECRET_KEYRING, {
      aadContext: `table:customers|col:phone_pqc|id:${row.id}`,
    }),
    pqcVault.decryptString(row.shipping_addr_pqc, VAULT_SECRET_KEYRING, {
      aadContext: `table:customers|col:shipping_addr_pqc|id:${row.id}`,
    }),
    row.nid_pqc
      ? pqcVault.decryptString(row.nid_pqc, VAULT_SECRET_KEYRING, {
          aadContext: `table:customers|col:nid_pqc|id:${row.id}`,
        })
      : Promise.resolve(null),
  ]);

  return { id: row.id, phone, shippingAddress, nid };
}
```

---

## 2. Quantum-Signed Payment, MFS & Courier Webhooks (Next.js App Router)

Replaces weak shared-secret HMACs (where every verifier also holds the secret needed to forge callbacks!) with asymmetric `Ed25519 + ML-DSA-65` dual signatures: only the payment gateway holds `PQC_SIGNING_SECRET_KEY`, while merchant & courier services only hold `PQC_SIGNING_PUBLIC_KEY`.

### Sender (Payment Gateway / MFS Payout Engine)

```typescript
import { pqcWebhook } from 'pqc-for-vibe';

export async function dispatchPayoutWebhook(url: string, eventPayload: object) {
  const rawBody = JSON.stringify(eventPayload);
  const signed = pqcWebhook.signPayload(rawBody, process.env.PQC_SIGNING_SECRET_KEY!);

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

// In production multi-instance deployments, back nonce deduplication with Redis SET NX EX 600
const processedNonces = new Set<string>();

export async function POST(req: Request) {
  // CRITICAL: verify over exact raw request bytes before JSON.parse()
  const rawBody = await req.text();
  const headersObj = Object.fromEntries(req.headers.entries());

  const isAuthentic = pqcWebhook.verifyPayload(
    rawBody,
    headersObj,
    process.env.PAYMENT_GATEWAY_PQC_PUBLIC_KEY!,
    {
      toleranceSeconds: 300,
      seenNonces: processedNonces,
    }
  );

  if (!isAuthentic) {
    return new Response(JSON.stringify({ error: 'Invalid or replayed webhook signature' }), {
      status: 401,
    });
  }

  const event = JSON.parse(rawBody);
  // Process verified order/payout idempotently...
  return new Response(JSON.stringify({ received: true, eventId: event.id }), { status: 200 });
}
```

---

## 3. Unforgeable E-Commerce Digital Warranty Invoices & Gift Vouchers

```typescript
import { pqcLicense } from 'pqc-for-vibe';

// Issue at checkout completion
export function issueWarrantyCertificate(orderId: string, serialNumber: string, buyerId: string) {
  return pqcLicense.generate(
    {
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

Prevents insider database mutation of wallet balances or audit rows by chaining `prevHash` + current transaction fields with `SHA-512` and dual-signing every receipt under `purpose: 'fintech-ledger-v1'`:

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
  const canonicalRow = `${tx.seq}|${tx.txId}|${tx.fromAccount}|${tx.toAccount}|${tx.amountMinorUnits}|${tx.currency}|${prevEntryHash}`;
  const entryHash = toHex(sha512(encodeUtf8(canonicalRow)));
  const pqcSignature = pqcSign.signBase64Url(entryHash, signingSecretKey, {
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
    const canonicalRow = `${row.seq}|${row.txId}|${row.fromAccount}|${row.toAccount}|${row.amountMinorUnits}|${row.currency}|${row.prevEntryHash}`;
    const recomputedHash = toHex(sha512(encodeUtf8(canonicalRow)));
    if (recomputedHash !== row.entryHash) return false;
    const sigOk = pqcSign.verify(row.pqcSignature, row.entryHash, signingPublicKey, {
      purpose: 'fintech-ledger-v1',
    });
    if (!sigOk) return false;
    expectedPrevHash = row.entryHash;
  }
  return true;
}
```
