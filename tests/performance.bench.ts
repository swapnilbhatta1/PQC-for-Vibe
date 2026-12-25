import { bench, describe } from 'vitest';
import {
  pqcArchivalSign,
  pqcSign,
  pqcToken,
  pqcVault,
  randomBytes,
} from '../src/index.js';

describe('PQC-for-Vibe Cryptographic Throughput Benchmarks', async () => {
  const vaultKeys = pqcVault.generateKeyPair();
  const samplePayload = randomBytes(1024); // 1 KiB record
  const aad = 'table:orders|col:payload|id:bench_1';
  const encryptedSample = await pqcVault.encrypt(samplePayload, vaultKeys.publicKey, {
    aadContext: aad,
  });

  const signKeys = pqcSign.generateKeyPair();
  const signature = pqcSign.sign(samplePayload, signKeys.secretKey, { purpose: 'bench' });
  const token = pqcToken.issue({ sub: 'usr_bench', role: 'pro' }, signKeys.secretKey);

  const archivalKeys = pqcArchivalSign.generateKeyPair();
  const archivalBundle = pqcArchivalSign.signDocument(samplePayload, archivalKeys.secretKey, {
    filename: 'bench.pdf',
  });

  bench('Flow 1: X-Wing (ML-KEM-768 + X25519) KeyGen', () => {
    pqcVault.generateKeyPair();
  });

  bench('Flow 1: pqcVault.encrypt (1 KiB + HKDF + AES-256-GCM)', async () => {
    await pqcVault.encrypt(samplePayload, vaultKeys.publicKey, { aadContext: aad });
  });

  bench('Flow 1: pqcVault.decrypt (1 KiB + HKDF + AES-256-GCM)', async () => {
    await pqcVault.decrypt(encryptedSample.bytes, vaultKeys.secretKey, { aadContext: aad });
  });

  bench('Flow 2: Hybrid Ed25519 + ML-DSA-65 KeyGen', () => {
    pqcSign.generateKeyPair();
  });

  bench('Flow 2: Hybrid Ed25519 + ML-DSA-65 Sign', () => {
    pqcSign.sign(samplePayload, signKeys.secretKey, { purpose: 'bench' });
  });

  bench('Flow 2: Hybrid Ed25519 + ML-DSA-65 Strict AND-Verify', () => {
    pqcSign.verify(signature, samplePayload, signKeys.publicKey, { purpose: 'bench' });
  });

  bench('Flow 2: PQT1 Stateless Token Verify', () => {
    pqcToken.verify(token, signKeys.publicKey);
  });

  bench('Flow 3: Archival Ed25519 + SLH-DSA-SHA2-128s Verify', () => {
    pqcArchivalSign.verifyDocument(archivalBundle, samplePayload, archivalKeys.publicKey);
  });
});
