import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  PqcAuthenticationError,
  PqcError,
  fromBase64Url,
  fromHex,
  pqcLicense,
  pqcPassphraseVault,
  pqcSign,
  pqcStream,
  pqcToken,
  pqcVault,
  pqcWebhook,
  toBase64Url,
} from '../../src/index.js';

describe('Phase 2 Lab: Property-Based Fuzzing Across All Binary & String Wire Parsers (fast-check)', () => {
  const vaultKeys = pqcVault.generateKeyPair();
  const signKeys = pqcSign.generateKeyPair();

  it('fuzzes Base64URL and Hex codecs without unhandled non-PqcError exceptions', () => {
    fc.assert(
      fc.property(fc.uint8Array({ minLength: 0, maxLength: 512 }), (bytes) => {
        const b64 = toBase64Url(bytes);
        const roundTrip = fromBase64Url(b64);
        expect(roundTrip).toEqual(bytes);
      }),
      { numRuns: 150 }
    );

    fc.assert(
      fc.property(fc.string({ maxLength: 300 }), (arbitraryStr) => {
        try {
          fromBase64Url(arbitraryStr);
        } catch (err) {
          expect(err).toBeInstanceOf(PqcError);
        }
        try {
          fromHex(arbitraryStr);
        } catch (err) {
          expect(err).toBeInstanceOf(PqcError);
        }
      }),
      { numRuns: 200 }
    );
  });

  it('fuzzes PQV1, PQP1, and PQS1 binary & string parsers against arbitrary corrupted buffers', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.uint8Array({ minLength: 0, maxLength: 3000 }),
        fc.string({ maxLength: 400 }),
        async (randomBuf, randomStr) => {
          try {
            pqcVault.inspect(randomBuf);
          } catch (err) {
            expect(err).toBeInstanceOf(PqcError);
          }

          await expect(
            pqcVault.decrypt(randomBuf, vaultKeys.secretKeyHandle)
          ).rejects.toThrow(PqcAuthenticationError);

          await expect(
            pqcVault.decrypt(randomStr, vaultKeys.secretKeyHandle)
          ).rejects.toThrow(PqcAuthenticationError);

          await expect(
            pqcPassphraseVault.unseal(randomBuf, 'fuzz-passphrase')
          ).rejects.toThrow(PqcAuthenticationError);

          await expect(
            pqcStream.decryptBuffer(randomBuf, vaultKeys.secretKeyHandle)
          ).rejects.toThrow(PqcAuthenticationError);
        }
      ),
      { numRuns: 60 }
    );
  });

  it('fuzzes PQT1 token, PQLIC license, and webhook parsers against arbitrary strings and mutated valid tokens', () => {
    const validToken = pqcToken.issue({ sub: 'fuzz_user' }, signKeys.secretKeyHandle);
    const validLicense = pqcLicense.generate(
      {
        productId: 'fuzz-prod',
        customerId: 'fuzz-cust',
        tier: 'pro',
        expiresAt: null,
      },
      signKeys.secretKeyHandle
    );

    fc.assert(
      fc.property(fc.string({ maxLength: 5000 }), (arbitraryInput) => {
        expect(pqcToken.verify(arbitraryInput, signKeys.publicKey)).toBe(false);
        expect(pqcLicense.verify(arbitraryInput, signKeys.publicKey)).toBe(false);
        expect(
          pqcWebhook.verifyPayload('{"a":1}', arbitraryInput, signKeys.publicKey)
        ).toBe(false);
      }),
      { numRuns: 150 }
    );

    // Single-character mutation property on valid token & license must always return false
    fc.assert(
      fc.property(
        fc.integer({ min: 5, max: validToken.length - 2 }),
        (charIdx) => {
          const orig = validToken[charIdx]!;
          const replacement = orig === 'A' ? 'B' : 'A';
          const mutated =
            validToken.slice(0, charIdx) + replacement + validToken.slice(charIdx + 1);
          expect(pqcToken.verify(mutated, signKeys.publicKey)).toBe(false);
        }
      ),
      { numRuns: 60 }
    );

    fc.assert(
      fc.property(
        fc.integer({ min: 8, max: validLicense.licenseKey.length - 2 }),
        (charIdx) => {
          const orig = validLicense.licenseKey[charIdx]!;
          const replacement = orig === 'A' ? 'B' : 'A';
          const mutated =
            validLicense.licenseKey.slice(0, charIdx) +
            replacement +
            validLicense.licenseKey.slice(charIdx + 1);
          expect(pqcLicense.verify(mutated, signKeys.publicKey)).toBe(false);
        }
      ),
      { numRuns: 60 }
    );
  });
});
