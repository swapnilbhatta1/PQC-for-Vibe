# Enterprise Cloud KMS, HashiCorp Vault & PKCS#11 HSM `KeyProvider` Adapters

These are untested adapter sketches. They require a configured provider SDK, identity, permissions, key lifecycle and integration tests. The PKCS#11 bridge is an interface to implement with your vendor. No cloud service, HSM functionality or certification is bundled with this package.

With wrapped keys, plaintext seed material reaches the application process. Protect that process, check suite and key ID on restoration, and limit retention. For hardware operations, confirm the device supports the exact transcript, context and output encodings your callers use.

## 1. AWS KMS Adapter (`@aws-sdk/client-kms` in your application repo)

```typescript
import { DecryptCommand, EncryptCommand, KMSClient } from '@aws-sdk/client-kms';
import {
  InMemoryKeyRingProvider,
  pqcSign,
  pqcVault,
  zeroize,
  type KemSuiteId,
  type KeyProvider,
  type SignatureSuiteId,
} from 'pqc-for-vibe';

export interface AwsKmsWrappedKeyRecord {
  kid: string;
  kind: 'kem' | 'signature';
  suite: KemSuiteId | SignatureSuiteId;
  status: 'active' | 'decrypt_only' | 'verify_only' | 'revoked';
  publicKeyBase64Url: string;
  kmsCiphertextBlobBase64: string;
}

export class AwsKmsPqcKeyProvider {
  public static async provisionWrappedVaultKey(
    kms: KMSClient,
    kmsKeyArn: string,
    suite: KemSuiteId = 'x-wing'
  ): Promise<AwsKmsWrappedKeyRecord> {
    const kp = pqcVault.generateKeyPair({ suite });
    try {
      const res = await kms.send(
        new EncryptCommand({
          KeyId: kmsKeyArn,
          Plaintext: kp.secretKey,
          EncryptionContext: {
            service: 'pqc-for-vibe',
            kid: kp.kidHex,
            suite: kp.suite,
          },
        })
      );
      return {
        kid: kp.kidHex,
        kind: 'kem',
        suite: kp.suite,
        status: 'active',
        publicKeyBase64Url: kp.publicKeyBase64Url,
        kmsCiphertextBlobBase64: Buffer.from(res.CiphertextBlob!).toString('base64'),
      };
    } finally {
      zeroize(kp.secretKey);
      kp.secretKeyHandle.zeroize();
    }
  }

  public static async hydrateKeyProvider(
    kms: KMSClient,
    kmsKeyArn: string,
    records: readonly AwsKmsWrappedKeyRecord[]
  ): Promise<KeyProvider> {
    const ring = new InMemoryKeyRingProvider();

    for (const rec of records) {
      if (rec.status === 'revoked') continue;

      const unwrapped = await kms.send(
        new DecryptCommand({
          KeyId: kmsKeyArn,
          CiphertextBlob: Buffer.from(rec.kmsCiphertextBlobBase64, 'base64'),
          EncryptionContext: {
            service: 'pqc-for-vibe',
            kid: rec.kid,
            suite: rec.suite,
          },
        })
      );
      const secretBytes = new Uint8Array(unwrapped.Plaintext!);
      try {
        if (rec.kind === 'kem') {
          ring.importEncryptionKey({
            suite: rec.suite as KemSuiteId,
            secretKey: secretBytes,
            status: rec.status === 'active' ? 'active' : 'decrypt_only',
          });
        } else {
          const kp = pqcSign.generateKeyPair({
            seed: secretBytes,
            suite: rec.suite as SignatureSuiteId,
          });
          ring.importSigningKey({
            suite: rec.suite as SignatureSuiteId,
            publicKey: kp.publicKey,
            secretKey: kp.secretKey,
            status: rec.status === 'active' ? 'active' : 'verify_only',
          });
          zeroize(kp.secretKey, kp.seed);
          kp.secretKeyHandle.zeroize();
        }
      } finally {
        zeroize(secretBytes);
      }
    }
    return ring;
  }
}
```

---

## 2. Google Cloud KMS Adapter (`@google-cloud/kms`)

```typescript
import { KeyManagementServiceClient } from '@google-cloud/kms';
import { InMemoryKeyRingProvider, pqcVault, zeroize, type KeyProvider } from 'pqc-for-vibe';

export async function loadGcpKmsVaultProvider(
  client: KeyManagementServiceClient,
  cryptoKeyResourceName: string,
  wrappedSeedCiphertext: Uint8Array,
  kid: string
): Promise<KeyProvider> {
  const aad = Buffer.from(`pqc-vibe:gcp-kms|kid:${kid}`, 'utf8');
  const [decryptResponse] = await client.decrypt({
    name: cryptoKeyResourceName,
    ciphertext: wrappedSeedCiphertext,
    additionalAuthenticatedData: aad,
  });

  const seed = new Uint8Array(decryptResponse.plaintext as Uint8Array);
  try {
    const ring = new InMemoryKeyRingProvider();
    ring.importEncryptionKey({ suite: 'x-wing', secretKey: seed, status: 'active' });
    return ring;
  } finally {
    zeroize(seed);
  }
}
```

---

## 3. HashiCorp Vault Transit Engine Adapter (Zero SDK — Pure `fetch`)

Works in Cloudflare Workers, Vercel Edge, Deno, and Node.js using Vault's HTTP Transit `encrypt`/`decrypt` API:

```typescript
import { InMemoryKeyRingProvider, zeroize, type KeyProvider } from 'pqc-for-vibe';

export async function loadHashiCorpVaultTransitProvider(params: {
  vaultAddr: string;
  vaultToken: string;
  transitKeyName: string;
  vaultCiphertext: string; // e.g. "vault:v1:..."
  kid: string;
}): Promise<KeyProvider> {
  const contextB64 = Buffer.from(`pqc-vibe:${params.kid}`).toString('base64');
  const res = await fetch(
    `${params.vaultAddr}/v1/transit/decrypt/${encodeURIComponent(params.transitKeyName)}`,
    {
      method: 'POST',
      headers: {
        'X-Vault-Token': params.vaultToken,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        ciphertext: params.vaultCiphertext,
        context: contextB64,
      }),
    }
  );
  if (!res.ok) {
    throw new Error(`Vault Transit decrypt failed: HTTP ${res.status}`);
  }
  const body = (await res.json()) as { data: { plaintext: string } };
  const seed = new Uint8Array(Buffer.from(body.data.plaintext, 'base64'));
  try {
    const ring = new InMemoryKeyRingProvider();
    ring.importEncryptionKey({ suite: 'ml-kem-1024-x25519', secretKey: seed, status: 'active' });
    return ring;
  } finally {
    zeroize(seed);
  }
}
```

---

## 4. PKCS#11 Hardware Security Module (HSM) Adapter Pattern (FIPS 140-3 Level 3+)

For sovereign financial, root CA, and defense systems running Thales Luna, Entrust nShield, YubiHSM 2, or AWS CloudHSM with PKCS#11 v3.2 (`CKM_ML_KEM`, `CKM_ML_DSA`, `CKM_EDDSA`):

```typescript
import type { KemSuiteId, KeyMetadata, KeyProvider } from 'pqc-for-vibe';

export interface Pkcs11HsmBridge {
  getHybridPublicKey(slotKeyLabel: string): Promise<{ kid: string; publicKey: Uint8Array; metadata: KeyMetadata }>;
  hsmHybridDecapsulate(kid: string, kemCipherText: Uint8Array): Promise<Uint8Array>;
  hsmHybridSign(transcript: Uint8Array, context: Uint8Array): Promise<{ kid: string; signature: Uint8Array }>;
  listHsmKeys(): Promise<readonly KeyMetadata[]>;
}

export class Pkcs11KeyProvider implements KeyProvider {
  constructor(
    private readonly hsm: Pkcs11HsmBridge,
    private readonly activeKemLabel: string
  ) {}

  async getActiveEncryptionPublicKey(_suite?: KemSuiteId) {
    return this.hsm.getHybridPublicKey(this.activeKemLabel);
  }

  async decapsulateWithKid(kid: string, kemCipherText: Uint8Array): Promise<Uint8Array> {
    // Private decapsulation keys never leave the HSM boundary!
    return this.hsm.hsmHybridDecapsulate(kid, kemCipherText);
  }

  async signWithActiveKey(transcript: Uint8Array, context: Uint8Array) {
    // Dual classical + ML-DSA signing executes inside tamper-responsive HSM hardware
    return this.hsm.hsmHybridSign(transcript, context);
  }

  async getVerificationPublicKey(kid: string) {
    const keys = await this.hsm.listHsmKeys();
    const match = keys.find((k) => k.kid === kid);
    if (!match) return null;
    const pub = await this.hsm.getHybridPublicKey(kid);
    return { publicKey: pub.publicKey, metadata: match };
  }

  async listKeys() {
    return this.hsm.listHsmKeys();
  }
}
```
