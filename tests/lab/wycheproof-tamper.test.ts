import { describe, expect, it } from 'vitest';
import {
  assertSupportedDsaVariant,
  coreKem,
  type PureMlKemVariant,
} from '../../src/core/index.js';
import {
  HYBRID_KEM_SUITES,
  HYBRID_SIGNATURE_SUITES,
  ML_KEM_PRIME_Q,
  PQV1_HEADER_BYTE_LENGTH,
  PqcAuthenticationError,
  PqcUnsupportedAlgorithmError,
  PqcWireFormatError,
  WRAPPED_DEK_BYTE_LENGTH,
  pqcSign,
  pqcVault,
  type KemSuiteId,
  type SignatureSuiteId,
} from '../../src/index.js';

/**
 * Encodes two 12-bit integers `(c0, c1)` into 3 bytes using FIPS 203 `ByteEncode_12` packing
 * so we can synthesize non-canonical coefficients `>= q (3329)` for negative modulus testing.
 */
function write12BitPair(buf: Uint8Array, byteOffset: number, c0: number, c1: number): void {
  buf[byteOffset] = c0 & 0xff;
  buf[byteOffset + 1] = ((c0 >>> 8) & 0x0f) | ((c1 & 0x0f) << 4);
  buf[byteOffset + 2] = (c1 >>> 4) & 0xff;
}

describe('Phase 2 Lab: Wycheproof-Style Malformed Input, Modulus & Split-Signature Tampering', () => {
  it('enforces FIPS 203 §7.2 encapsulation-key modulus check (rejecting coefficients >= q = 3329)', async () => {
    const variants: PureMlKemVariant[] = ['ml-kem-512', 'ml-kem-768', 'ml-kem-1024'];

    for (const variant of variants) {
      const spec = coreKem.getSpec(variant);
      const { publicKey } = coreKem.keygen(variant);
      const polyByteLen = 384 * spec.moduleRankK;

      for (const illegalCoeff of [ML_KEM_PRIME_Q, ML_KEM_PRIME_Q + 1, 4095]) {
        // Tamper first polynomial coefficient c0
        const badFirst = publicKey.slice();
        write12BitPair(badFirst, 0, illegalCoeff, 100);
        expect(() => coreKem.encapsulate(badFirst, variant)).toThrow(PqcWireFormatError);

        // Tamper final polynomial coefficient c1 right before 32-byte rho seed
        const badLast = publicKey.slice();
        write12BitPair(badLast, polyByteLen - 3, 42, illegalCoeff);
        expect(() => coreKem.encapsulate(badLast, variant)).toThrow(PqcWireFormatError);
      }
    }

    // Verify all 5 Hybrid KEM suites in pqcVault also enforce FIPS 203 §7.2 before encapsulation
    for (const suiteId of Object.keys(HYBRID_KEM_SUITES) as KemSuiteId[]) {
      const kp = pqcVault.generateKeyPair({ suite: suiteId });
      const nonCanonicalHybridPk = kp.publicKey.slice();
      write12BitPair(nonCanonicalHybridPk, 0, 3329, 3329);
      await expect(
        pqcVault.encrypt('secret', nonCanonicalHybridPk, { suite: suiteId })
      ).rejects.toThrow(PqcWireFormatError);
    }
  });

  it('guarantees Implicit-Rejection Oracle Uniformity across all 5 PQV1 Hybrid KEM suites', async () => {
    for (const suiteId of Object.keys(HYBRID_KEM_SUITES) as KemSuiteId[]) {
      const spec = HYBRID_KEM_SUITES[suiteId];
      const kp = pqcVault.generateKeyPair({ suite: suiteId });
      const aad = `suite:${suiteId}|table:secrets|id:1`;
      const env = await pqcVault.encrypt('oracle-uniformity-probe', kp.publicKey, {
        suite: suiteId,
        aadContext: aad,
      });

      const mutationTargets: Array<{ label: string; mutate: () => Promise<Uint8Array> }> = [
        {
          label: 'corrupted ML-KEM ciphertext (implicit rejection)',
          mutate: () => {
            const b = env.bytes.slice();
            const idx = PQV1_HEADER_BYTE_LENGTH + 7;
            b[idx] = (b[idx] ?? 0) ^ 0x80;
            return pqcVault.decrypt(b, kp.secretKeyHandle, { aadContext: aad });
          },
        },
        {
          label: 'corrupted classical ECDH ephemeral public key',
          mutate: () => {
            const b = env.bytes.slice();
            const idx = PQV1_HEADER_BYTE_LENGTH + spec.cipherTextBytes - 2;
            b[idx] = (b[idx] ?? 0) ^ 0x01;
            return pqcVault.decrypt(b, kp.secretKeyHandle, { aadContext: aad });
          },
        },
        {
          label: 'corrupted wrappedDek tag',
          mutate: () => {
            const b = env.bytes.slice();
            const idx =
              PQV1_HEADER_BYTE_LENGTH + spec.cipherTextBytes + WRAPPED_DEK_BYTE_LENGTH - 1;
            b[idx] = (b[idx] ?? 0) ^ 0x40;
            return pqcVault.decrypt(b, kp.secretKeyHandle, { aadContext: aad });
          },
        },
        {
          label: 'corrupted payload ciphertext',
          mutate: () => {
            const b = env.bytes.slice();
            const idx = b.length - 3;
            b[idx] = (b[idx] ?? 0) ^ 0x20;
            return pqcVault.decrypt(b, kp.secretKeyHandle, { aadContext: aad });
          },
        },
        {
          label: 'mismatched aadContext',
          mutate: () =>
            pqcVault.decrypt(env.bytes, kp.secretKeyHandle, {
              aadContext: `${aad}:tampered`,
            }),
        },
      ];

      for (const target of mutationTargets) {
        let caught: unknown = null;
        try {
          await target.mutate();
        } catch (err) {
          caught = err;
        }
        expect(caught, `${suiteId} -> ${target.label}`).toBeInstanceOf(PqcAuthenticationError);
        expect((caught as PqcAuthenticationError).code).toBe('PQC_AUTHENTICATION_FAILED');
        expect((caught as PqcAuthenticationError).message).toBe(
          'Envelope authentication failed'
        );
      }
    }
  });

  it('enforces Hybrid Split-Tamper Matrix across all 4 Hybrid Signature Suites (Level 2, 3, 5 & P-256)', () => {
    for (const suiteId of Object.keys(HYBRID_SIGNATURE_SUITES) as SignatureSuiteId[]) {
      const spec = HYBRID_SIGNATURE_SUITES[suiteId];
      const kp = pqcSign.generateKeyPair({ suite: suiteId });
      const msg = `split-tamper-payload:${suiteId}`;
      const sig = pqcSign.sign(msg, kp.secretKeyHandle, {
        suite: suiteId,
        purpose: 'wycheproof-alpha',
      });

      expect(sig.length).toBe(spec.signatureBytes);
      expect(
        pqcSign.verify(sig, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-alpha',
        })
      ).toBe(true);

      // (a) Valid classical half + forged PQC half -> false
      const forgedPqc = sig.slice();
      const pqOffset = spec.classicalSignatureBytes + 25;
      forgedPqc[pqOffset] = (forgedPqc[pqOffset] ?? 0) ^ 0x01;
      expect(
        pqcSign.verify(forgedPqc, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-alpha',
        })
      ).toBe(false);

      // (b) Forged classical half + valid PQC half -> false
      const forgedClassical = sig.slice();
      forgedClassical[4] = (forgedClassical[4] ?? 0) ^ 0x01;
      expect(
        pqcSign.verify(forgedClassical, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-alpha',
        })
      ).toBe(false);

      // (c) Swapped domain-separation context string -> false
      expect(
        pqcSign.verify(sig, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-beta',
        })
      ).toBe(false);

      // (d) Truncated or appended trailing byte -> false
      const truncated = sig.subarray(0, sig.length - 1);
      const appended = new Uint8Array(sig.length + 1);
      appended.set(sig, 0);
      appended[sig.length] = 0x00;

      expect(
        pqcSign.verify(truncated, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-alpha',
        })
      ).toBe(false);
      expect(
        pqcSign.verify(appended, msg, kp.publicKey, {
          suite: suiteId,
          purpose: 'wycheproof-alpha',
        })
      ).toBe(false);
    }
  });

  it('explicitly rejects Draft FIPS 206 (FN-DSA / Falcon) with clear side-channel rationale', () => {
    for (const draftAlg of ['falcon', 'falcon-512', 'fn-dsa', 'fn-dsa-1024']) {
      expect(() => assertSupportedDsaVariant(draftAlg)).toThrow(PqcUnsupportedAlgorithmError);
      expect(() => pqcSign.getSuite(draftAlg)).toThrow(PqcUnsupportedAlgorithmError);
    }
  });
});
