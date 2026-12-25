import { pqcArchivalSign, pqcSign, pqcWebhook } from '../src/index.js';

async function main(): Promise<void> {
  console.log('=== Fintech Tamper-Proof Webhook & 30-Year Archival Loan Contract Demo ===\n');

  const gatewaySigningKeys = pqcSign.generateKeyPair();
  const seenNonces = new Set<string>();

  // 1. Payment gateway signs instant MFS / settlement payout webhook
  const payoutEventBody = JSON.stringify({
    eventId: 'evt_payout_20261225_001',
    type: 'payout.settled',
    merchantId: 'merch_dhaka_77',
    amountMinor: 1500000,
    currency: 'BDT',
  });

  const signedWebhook = pqcWebhook.signPayload(payoutEventBody, gatewaySigningKeys.seedBase64Url);
  console.log('Signed Webhook HTTP Headers:');
  console.log(`  x-pqc-webhook-timestamp : ${signedWebhook.headers['x-pqc-webhook-timestamp']}`);
  console.log(`  x-pqc-webhook-nonce     : ${signedWebhook.headers['x-pqc-webhook-nonce']}`);
  console.log(`  x-pqc-webhook-kid       : ${signedWebhook.headers['x-pqc-webhook-kid']}\n`);

  // 2. First delivery succeeds & records nonce in idempotency set
  const firstAttempt = pqcWebhook.verifyPayload(
    payoutEventBody,
    signedWebhook.headers,
    gatewaySigningKeys.publicKeyBase64Url,
    { toleranceSeconds: 300, seenNonces }
  );
  console.log(`1st Webhook Delivery Verified : ${firstAttempt}`);

  // 3. Attacker replays the exact same captured HTTP request 2 seconds later -> blocked!
  const replayAttempt = pqcWebhook.verifyPayload(
    payoutEventBody,
    signedWebhook.headers,
    gatewaySigningKeys.publicKeyBase64Url,
    { toleranceSeconds: 300, seenNonces }
  );
  console.log(`Replayed Webhook Blocked      : ${!replayAttempt}`);

  // 4. Attacker modifies amountMinor in transit -> blocked!
  const tamperedBody = payoutEventBody.replace('1500000', '9990000');
  const freshSigned = pqcWebhook.signPayload(payoutEventBody, gatewaySigningKeys.seedBase64Url);
  const tamperedAttempt = pqcWebhook.verifyPayload(
    tamperedBody,
    freshSigned.headers,
    gatewaySigningKeys.publicKeyBase64Url
  );
  console.log(`Tampered Amount Blocked       : ${!tamperedAttempt}\n`);

  // 5. Flow 3: Dual Ed25519 + SLH-DSA-SHA2-128s (FIPS 205) 30-year archival loan deed signature
  const archivalKeys = pqcArchivalSign.generateKeyPair();
  const loanAgreementBytes = new TextEncoder().encode(
    'SME TERM LOAN AGREEMENT #LN-2026-4419 | Principal: 5,000,000 BDT | Tenure: 15 Years'
  );

  const archivalBundle = pqcArchivalSign.signDocument(loanAgreementBytes, archivalKeys.secretKey, {
    filename: 'loan-agreement-LN-2026-4419.pdf',
    mimeType: 'application/pdf',
    signerId: 'notary-authority-bd-01',
  });

  const archivalValid = pqcArchivalSign.verifyDocument(
    archivalBundle,
    loanAgreementBytes,
    archivalKeys.publicKey
  );
  console.log(
    `Archival Ed25519 + SLH-DSA-SHA2-128s (${archivalBundle.signature.length}B sig) Verified: ${archivalValid}`
  );
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
