import { sha256 } from '@noble/hashes/sha2.js';
import { describe, expect, it } from 'vitest';
import {
  coreDsa,
  coreKem,
  coreSlhDsa,
  type PureMlDsaVariant,
  type PureMlKemVariant,
} from '../../src/core/index.js';
import {
  concatBytes,
  fromHex,
  pqcLicense,
  pqcSign,
  pqcToken,
  pqcVault,
  pqcWebhook,
  toHex,
  type KemSuiteId,
  type SignatureSuiteId,
  type SlhDsaParamSetId,
} from '../../src/index.js';
import goldenVectors from './vectors/golden-envelopes-v1.json' with { type: 'json' };
import acvpKat from './vectors/nist-acvp-kat.json' with { type: 'json' };

describe('Phase 2 Lab: NIST FIPS 203 / 204 / 205 Deterministic Known-Answer Tests (ACVP KATs)', () => {
  it('reproduces FIPS 203 ML-KEM-512/768/1024 KeyGen(d,z), Encaps(ek,m), Decaps, and Implicit Rejection', () => {
    for (const vec of acvpKat.mlKem) {
      const variant = vec.variant as PureMlKemVariant;
      const seed64 = concatBytes(fromHex(vec.dHex), fromHex(vec.zHex));
      const m = fromHex(vec.mHex);

      const { publicKey, secretKey } = coreKem.keygen(variant, seed64);
      expect(toHex(sha256(publicKey))).toBe(vec.ekSha256Hex);
      expect(toHex(sha256(secretKey))).toBe(vec.dkSha256Hex);
      expect(toHex(publicKey.subarray(0, 32))).toBe(vec.ekPrefix32Hex);

      const { cipherText, sharedSecret } = coreKem.encapsulate(publicKey, variant, m);
      expect(toHex(sha256(cipherText))).toBe(vec.ctSha256Hex);
      expect(toHex(cipherText)).toBe(vec.ctHex);
      expect(toHex(sharedSecret)).toBe(vec.sharedSecretHex);

      const decapsulated = coreKem.decapsulate(cipherText, secretKey, variant);
      expect(toHex(decapsulated)).toBe(vec.sharedSecretHex);

      // Verify deterministic Fujisaki-Okamoto implicit rejection output on tampered ciphertext
      const badCt = cipherText.slice();
      badCt[0] = (badCt[0] ?? 0) ^ 0xff;
      const rejectedSecret = coreKem.decapsulate(badCt, secretKey, variant);
      expect(toHex(rejectedSecret)).toBe(vec.corruptedCt0ImplicitRejectSecretHex);
      expect(toHex(rejectedSecret)).not.toBe(vec.sharedSecretHex);
    }
  });

  it('reproduces FIPS 204 ML-DSA-44/65/87 KeyGen(xi), deterministic/hedged Sign, Verify, and context separation', () => {
    for (const vec of acvpKat.mlDsa) {
      const variant = vec.variant as PureMlDsaVariant;
      const seed = fromHex(vec.seedHex);
      const msg = fromHex(vec.messageHex);
      const ctx = fromHex(vec.contextHex);
      const hedgedRnd = fromHex(vec.hedgedRndHex);

      const { publicKey, secretKey } = coreDsa.keygen(variant, seed);
      expect(toHex(sha256(publicKey))).toBe(vec.pkSha256Hex);
      expect(toHex(sha256(secretKey))).toBe(vec.skSha256Hex);

      const detSig = coreDsa.sign(msg, secretKey, variant, {
        context: ctx,
        extraEntropy: false,
      });
      expect(toHex(sha256(detSig))).toBe(vec.deterministicSigSha256Hex);
      expect(toHex(detSig.subarray(0, 64))).toBe(vec.deterministicSigPrefix64Hex);
      expect(coreDsa.verify(detSig, msg, publicKey, variant, { context: ctx })).toBe(true);

      const hedgedSig = coreDsa.sign(msg, secretKey, variant, {
        context: ctx,
        extraEntropy: hedgedRnd,
      });
      expect(toHex(sha256(hedgedSig))).toBe(vec.hedgedSigSha256Hex);
      expect(coreDsa.verify(hedgedSig, msg, publicKey, variant, { context: ctx })).toBe(true);

      // Mismatched context must fail verification
      expect(
        coreDsa.verify(detSig, msg, publicKey, variant, { context: 'wrong-acvp-context' })
      ).toBe(false);
    }
  });

  it('reproduces FIPS 205 SLH-DSA (SHA2-128s, SHAKE-128f, SHA2-256s) KeyGen, deterministic Sign, and Verify', () => {
    for (const vec of acvpKat.slhDsa) {
      const paramSet = vec.paramSet as SlhDsaParamSetId;
      const seed = fromHex(vec.seedHex);
      const msg = fromHex(vec.messageHex);
      const ctx = fromHex(vec.contextHex);

      const { publicKey, secretKey } = coreSlhDsa.keygen(paramSet, seed);
      expect(toHex(publicKey)).toBe(vec.publicKeyHex);
      expect(toHex(secretKey)).toBe(vec.secretKeyHex);

      const sig = coreSlhDsa.sign(msg, secretKey, paramSet, {
        context: ctx,
        extraEntropy: false,
      });
      expect(sig.length).toBe(vec.signatureBytes);
      expect(toHex(sha256(sig))).toBe(vec.deterministicSigSha256Hex);
      expect(toHex(sig.subarray(0, 64))).toBe(vec.deterministicSigPrefix64Hex);
      expect(coreSlhDsa.verify(sig, msg, publicKey, paramSet, { context: ctx })).toBe(true);
      expect(
        coreSlhDsa.verify(sig, msg, publicKey, paramSet, { context: 'wrong-fips205-ctx' })
      ).toBe(false);
    }
  });

  it('decrypts and verifies all cross-language interoperability golden vectors (algId 0x01..0x05 & sig 0x01..0x04)', async () => {
    for (const envVec of goldenVectors.envelopes) {
      const suite = envVec.suite as KemSuiteId;
      const seed = fromHex(envVec.recipientSeedHex);
      const kp = pqcVault.generateKeyPair({ seed, suite });

      expect(kp.publicKeyBase64Url).toBe(envVec.recipientPublicKeyBase64Url);
      expect(kp.kidHex).toBe(envVec.kidHex);

      const decrypted = await pqcVault.decryptString(
        envVec.serializedEnvelope,
        kp.secretKeyHandle,
        { aadContext: envVec.aadContext }
      );
      expect(decrypted).toBe(envVec.plaintextUtf8);
    }

    for (const sigVec of goldenVectors.signatures) {
      const suite = sigVec.suite as SignatureSuiteId;
      const seed = fromHex(sigVec.dualSeedHex);
      const kp = pqcSign.generateKeyPair({ seed, suite });

      expect(kp.publicKeyBase64Url).toBe(sigVec.publicKeyBase64Url);

      const claims = pqcToken.verify<{ tenant: string; level: number }>(
        sigVec.pqt1Token,
        kp.publicKey,
        {
          issuer: 'https://interop.pqc-for-vibe.dev',
          nowUnixSeconds: 1800001000,
        }
      );
      expect(claims).not.toBe(false);
      if (claims) {
        expect(claims.tenant).toBe('interop-org');
      }

      const whOk = pqcWebhook.verifyPayload(
        sigVec.webhookBody,
        sigVec.webhookHeaderValue,
        kp.publicKey,
        { nowUnixSeconds: 1800000050 }
      );
      expect(whOk).toBe(true);

      const licOk = pqcLicense.verify(sigVec.licenseKey, kp.publicKey, {
        expectedPrefix: 'INTEROP',
        expectedProductId: 'pqc-interop-suite',
      });
      expect(licOk).not.toBe(false);
    }
  });
});
