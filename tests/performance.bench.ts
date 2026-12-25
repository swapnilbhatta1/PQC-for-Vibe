import { bench, describe } from 'vitest';
import {
  pqcArchivalSign,
  pqcSign,
  pqcToken,
  pqcVault,
  randomBytes,
} from '../src/index.js';

describe('PQC-for-Vibe v1.3 Multi-Level (NIST Level 1 / 2 / 3 / 5) Throughput Benchmarks', async () => {
  const samplePayload = randomBytes(1024); // 1 KiB record
  const aad = 'table:orders|col:payload|id:bench_1';

  const kemL1 = pqcVault.generateKeyPair({ suite: 'ml-kem-512-x25519' });
  const kemL3 = pqcVault.generateKeyPair({ suite: 'x-wing' });
  const kemL5 = pqcVault.generateKeyPair({ suite: 'ml-kem-1024-p384' });

  const envL1 = await pqcVault.encrypt(samplePayload, kemL1.publicKey, { aadContext: aad });
  const envL3 = await pqcVault.encrypt(samplePayload, kemL3.publicKey, { aadContext: aad });
  const envL5 = await pqcVault.encrypt(samplePayload, kemL5.publicKey, { aadContext: aad });

  const sigL2 = pqcSign.generateKeyPair({ suite: 'ed25519-ml-dsa-44' });
  const sigL3 = pqcSign.generateKeyPair({ suite: 'ed25519-ml-dsa-65' });
  const sigL5 = pqcSign.generateKeyPair({ suite: 'ed25519-ml-dsa-87' });

  const signedL2 = pqcSign.sign(samplePayload, sigL2.secretKeyHandle, {
    suite: 'ed25519-ml-dsa-44',
    purpose: 'bench',
  });
  const signedL3 = pqcSign.sign(samplePayload, sigL3.secretKeyHandle, {
    suite: 'ed25519-ml-dsa-65',
    purpose: 'bench',
  });
  const signedL5 = pqcSign.sign(samplePayload, sigL5.secretKeyHandle, {
    suite: 'ed25519-ml-dsa-87',
    purpose: 'bench',
  });

  const tokenL3 = pqcToken.issue({ sub: 'usr_bench', role: 'pro' }, sigL3.secretKeyHandle);

  const archivalKeys = pqcArchivalSign.generateKeyPair();
  const archivalBundle = pqcArchivalSign.signDocument(samplePayload, archivalKeys.secretKeyHandle, {
    filename: 'bench.pdf',
  });

  bench('KEM Level 1 (ml-kem-512-x25519, 800B ct): Encrypt + Decrypt 1 KiB', async () => {
    const e = await pqcVault.encrypt(samplePayload, kemL1.publicKey, { aadContext: aad });
    await pqcVault.decrypt(e.bytes, kemL1.secretKeyHandle, { aadContext: aad });
  });

  bench('KEM Level 3 (x-wing ML-KEM-768+X25519, 1120B ct): Encrypt 1 KiB', async () => {
    await pqcVault.encrypt(samplePayload, kemL3.publicKey, { aadContext: aad });
  });

  bench('KEM Level 3 (x-wing ML-KEM-768+X25519, 1120B ct): Decrypt 1 KiB', async () => {
    await pqcVault.decrypt(envL3.bytes, kemL3.secretKeyHandle, { aadContext: aad });
  });

  bench('KEM Level 5 (ml-kem-1024-p384, 1665B ct): Decrypt 1 KiB', async () => {
    await pqcVault.decrypt(envL5.bytes, kemL5.secretKeyHandle, { aadContext: aad });
  });

  bench('Sig Level 2 (ed25519-ml-dsa-44, 2484B sig): Sign + Verify', () => {
    const s = pqcSign.sign(samplePayload, sigL2.secretKeyHandle, {
      suite: 'ed25519-ml-dsa-44',
      purpose: 'bench',
    });
    pqcSign.verify(s, samplePayload, sigL2.publicKey, { purpose: 'bench' });
  });

  bench('Sig Level 3 (ed25519-ml-dsa-65, 3373B sig): Sign', () => {
    pqcSign.sign(samplePayload, sigL3.secretKeyHandle, {
      suite: 'ed25519-ml-dsa-65',
      purpose: 'bench',
    });
  });

  bench('Sig Level 3 (ed25519-ml-dsa-65, 3373B sig): Strict AND-Verify', () => {
    pqcSign.verify(signedL3, samplePayload, sigL3.publicKey, { purpose: 'bench' });
  });

  bench('Sig Level 5 (ed25519-ml-dsa-87, 4691B sig): Strict AND-Verify', () => {
    pqcSign.verify(signedL5, samplePayload, sigL5.publicKey, { purpose: 'bench' });
  });

  bench('PQT1 Stateless Token Verify (Level 3)', () => {
    pqcToken.verify(tokenL3, sigL3.publicKey);
  });

  bench('Archival FIPS 205 (Ed25519 + SLH-DSA-SHA2-128s, 7920B sig): Verify', () => {
    pqcArchivalSign.verifyDocument(archivalBundle, samplePayload, archivalKeys.publicKey);
  });

  void envL1;
  void signedL2;
});
