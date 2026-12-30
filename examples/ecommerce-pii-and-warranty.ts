import { pqcLicense, pqcSign, pqcVault } from '../src/index.js';

async function main(): Promise<void> {
  console.log('=== E-Commerce Customer PII Vault & Offline Warranty Demo ===\n');

  // 1. Key provisioning (initial v1 vault key + rotated v2 vault key + warranty signing key)
  const vaultKeysV1 = pqcVault.generateKeyPair();
  const vaultKeysV2 = pqcVault.generateKeyPair();
  const warrantySigningKeys = pqcSign.generateKeyPair();

  console.log(`Vault Key v1 kid : ${vaultKeysV1.kidHex}`);
  console.log(`Vault Key v2 kid : ${vaultKeysV2.kidHex}`);
  console.log(`Signing Key kid  : ${warrantySigningKeys.kidHex}\n`);

  // 2. Encrypt customer PII bound to exact row primary key (prevents DB copy-paste attacks)
  const customerId = 'cust_bd_98412';
  const phoneEnvelopeV1 = await pqcVault.encrypt('+8801712345678', vaultKeysV1.publicKeyBase64Url, {
    aadContext: `table:customers|col:phone|id:${customerId}`,
  });

  // Rotate active encryption key to v2 for newly written shipping address
  const addressEnvelopeV2 = await pqcVault.encrypt(
    'House 14, Road 7, Dhanmondi, Dhaka 1205',
    vaultKeysV2.publicKeyBase64Url,
    {
      aadContext: `table:customers|col:address|id:${customerId}`,
    }
  );

  console.log(`Postgres phone_pqc   : ${phoneEnvelopeV1.serialized.slice(0, 64)}...`);
  console.log(`Postgres address_pqc : ${addressEnvelopeV2.serialized.slice(0, 64)}...\n`);

  // 3. Zero-downtime decryption using automatic kid keyring [v2, v1]
  const serverKeyRing = [vaultKeysV2.secretKeyBase64Url, vaultKeysV1.secretKeyBase64Url];
  const decryptedPhone = await pqcVault.decryptString(phoneEnvelopeV1.serialized, serverKeyRing, {
    aadContext: `table:customers|col:phone|id:${customerId}`,
  });
  const decryptedAddress = await pqcVault.decryptString(
    addressEnvelopeV2.serialized,
    serverKeyRing,
    {
      aadContext: `table:customers|col:address|id:${customerId}`,
    }
  );

  console.log(`Decrypted Phone      : ${decryptedPhone}`);
  console.log(`Decrypted Address    : ${decryptedAddress}`);

  // 4. Prove row-copy attack detection: attacker copies cust_bd_98412's phone ciphertext into attacker_999's row
  try {
    await pqcVault.decryptString(phoneEnvelopeV1.serialized, serverKeyRing, {
      aadContext: 'table:customers|col:phone|id:attacker_999',
    });
  } catch (err) {
    console.log(`Row-Copy Attack Blocked : ${(err as Error).message}\n`);
  }

  // 5. Issue offline-verifiable digital warranty invoice
  const warranty = pqcLicense.generate(
    {
      prefix: 'WARRANTY',
      productId: 'oled-monitor-32-4k',
      customerId,
      tier: '3-year-replacement-warranty',
      expiresAt: '2029-12-31T23:59:59Z',
      features: {
        orderId: 'ORD-2026-88120',
        serialNumber: 'SN-OLED32-99481A',
      },
    },
    warrantySigningKeys.secretKeyHandle
  );

  console.log(`Warranty file length : ${warranty.certificatePem.length} chars`);
  const verifiedClaim = pqcLicense.verify(
    warranty.certificatePem,
    warrantySigningKeys.publicKeyBase64Url,
    {
      expectedPrefix: 'WARRANTY',
      expectedProductId: 'oled-monitor-32-4k',
    }
  );

  console.log('Offline Service-Center Verification Result:', verifiedClaim);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
