import { pqcLicense, pqcSign, pqcToken } from '../src/index.js';

async function main(): Promise<void> {
  console.log('=== SaaS Stateless PQT1 Auth Token & Offline License Certificate Demo ===\n');

  const saasKeys = pqcSign.generateKeyPair();
  console.log(`Generated Hybrid Ed25519 + ML-DSA-65 Keypair (kid=${saasKeys.kidHex})`);
  console.log(`  Public Key : ${saasKeys.publicKey.length} bytes`);
  console.log(`  Dual Seed  : ${saasKeys.seed.length} bytes (expands to ${saasKeys.secretKey.length}B)\n`);

  // 1. Issue stateless PQT1 API session token (replaces RS256/ES256 JWT)
  const sessionToken = pqcToken.issue(
    {
      orgId: 'org_acme_ai',
      role: 'owner',
      scopes: ['projects:write', 'deployments:promote'],
    },
    saasKeys.secretKeyHandle,
    {
      subject: 'usr_swapnil_01',
      issuer: 'https://auth.vibesecure.dev',
      audience: 'https://api.vibesecure.dev',
      expiresIn: '1h',
    }
  );

  console.log(`Issued PQT1 Token (${sessionToken.length} chars):`);
  console.log(`  ${sessionToken.slice(0, 88)}...\n`);

  const verifiedToken = pqcToken.verify<{ orgId: string; role: string; scopes: string[] }>(
    sessionToken,
    saasKeys.publicKeyBase64Url,
    {
      issuer: 'https://auth.vibesecure.dev',
      audience: 'https://api.vibesecure.dev',
    }
  );
  console.log('Verified Token Claims:', verifiedToken, '\n');

  // 2. Generate copy-pasteable .pqlic offline desktop license certificate
  const desktopLicense = pqcLicense.generate(
    {
      prefix: 'VIBCPRO',
      productId: 'vibecode-desktop-ide',
      customerId: 'org_acme_ai',
      tier: 'enterprise-offline',
      expiresAt: '2028-12-31T23:59:59Z',
      maxActivations: 25,
      features: { localModels: true, airgappedAudit: true },
    },
    saasKeys.secretKeyHandle
  );

  console.log('Generated .pqlic Certificate Header Preview:');
  console.log(desktopLicense.certificatePem.split('\n').slice(0, 7).join('\n'));
  console.log('  ...\n');

  const verifiedLicense = pqcLicense.verify(
    desktopLicense.certificatePem,
    saasKeys.publicKeyBase64Url,
    {
      expectedProductId: 'vibecode-desktop-ide',
      expectedPrefix: 'VIBCPRO',
    }
  );
  console.log('Offline Desktop License Verification:', verifiedLicense);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
