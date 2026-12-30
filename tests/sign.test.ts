import { describe, expect, it } from 'vitest';
import {
  ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH,
  ARCHIVAL_SECRET_KEY_BYTE_LENGTH,
  ARCHIVAL_SIGNATURE_BYTE_LENGTH,
  ED25519_SIGNATURE_BYTE_LENGTH,
  HYBRID_SIGNATURE_BYTE_LENGTH,
  HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH,
  HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH,
  HYBRID_SIGN_SEED_BYTE_LENGTH,
  PqcContextError,
  PqcTokenError,
  encodeUtf8,
  pqcArchivalSign,
  pqcLicense,
  pqcSign,
  pqcToken,
  pqcWebhook,
  toBase64Url,
} from '../src/index.js';

describe('Flow 2: Hybrid Digital Signatures (Ed25519 + ML-DSA-65)', () => {
  const keys = pqcSign.generateKeyPair();

  it('produces exact NIST FIPS 204 + RFC 8032 byte sizes', () => {
    expect(keys.publicKey.length).toBe(HYBRID_SIGN_PUBLIC_KEY_BYTE_LENGTH); // 1984
    expect(keys.secretKey.length).toBe(HYBRID_SIGN_SECRET_KEY_BYTE_LENGTH); // 4064
    expect(keys.seed.length).toBe(HYBRID_SIGN_SEED_BYTE_LENGTH); // 64

    const sigFromFullKey = pqcSign.sign('ledger-tx-001', keys.secretKey, { suite: keys.suite, purpose: 'ledger' });
    const sigFromCompactSeed = pqcSign.sign('ledger-tx-001', keys.seedBase64Url, {
      suite: keys.suite,
      purpose: 'ledger',
    });

    expect(sigFromFullKey.length).toBe(HYBRID_SIGNATURE_BYTE_LENGTH); // 3373
    expect(sigFromCompactSeed.length).toBe(HYBRID_SIGNATURE_BYTE_LENGTH); // 3373
    expect(pqcSign.verify(sigFromFullKey, 'ledger-tx-001', keys.publicKey, { purpose: 'ledger' })).toBe(
      true
    );
    expect(
      pqcSign.verify(sigFromCompactSeed, 'ledger-tx-001', keys.publicKeyBase64Url, {
        purpose: 'ledger',
      })
    ).toBe(true);
  });

  it('enforces Strict AND-Verification: tampering or stripping EITHER Ed25519 OR ML-DSA-65 returns false', () => {
    const message = 'transfer:50000:USD:acc_1->acc_2';
    const validSig = pqcSign.sign(message, keys.secretKeyHandle, { purpose: 'settlement' });

    // 1. Corrupt ONLY the classical Ed25519 half (byte 10 of [0..63]); ML-DSA-65 half remains valid
    const corruptedEdHalf = validSig.slice();
    corruptedEdHalf[10] = (corruptedEdHalf[10] ?? 0) ^ 0x01;
    expect(
      pqcSign.verify(corruptedEdHalf, message, keys.publicKey, { purpose: 'settlement' })
    ).toBe(false);

    // 2. Corrupt ONLY the post-quantum ML-DSA-65 half (byte 500 of [64..3372]); Ed25519 half remains valid
    const corruptedPqHalf = validSig.slice();
    corruptedPqHalf[500] = (corruptedPqHalf[500] ?? 0) ^ 0x01;
    expect(
      pqcSign.verify(corruptedPqHalf, message, keys.publicKey, { purpose: 'settlement' })
    ).toBe(false);

    // 3. Strip Ed25519 half (leaving only 3,309-byte ML-DSA-65 signature)
    const strippedEd = validSig.subarray(ED25519_SIGNATURE_BYTE_LENGTH);
    expect(pqcSign.verify(strippedEd, message, keys.publicKey, { purpose: 'settlement' })).toBe(
      false
    );

    // 4. Strip ML-DSA-65 half (leaving only 64-byte Ed25519 signature)
    const strippedPq = validSig.subarray(0, ED25519_SIGNATURE_BYTE_LENGTH);
    expect(pqcSign.verify(strippedPq, message, keys.publicKey, { purpose: 'settlement' })).toBe(
      false
    );
  });

  it('enforces FIPS 204 domain separation context boundaries', () => {
    const sig = pqcSign.sign('payload', keys.secretKeyHandle, { purpose: 'purpose-alpha' });
    expect(pqcSign.verify(sig, 'payload', keys.publicKey, { purpose: 'purpose-beta' })).toBe(false);

    expect(() => pqcSign.sign('payload', keys.secretKeyHandle, { purpose: '   ' })).toThrow(
      PqcContextError
    );
    expect(() => pqcSign.sign('payload', keys.secretKeyHandle, { purpose: 'x'.repeat(250) })).toThrow(
      PqcContextError
    );
  });
});

describe('Flow 2 Modules: pqcToken, pqcWebhook, pqcLicense & Cross-Context Replay Matrix', () => {
  const keys = pqcSign.generateKeyPair();

  it('issues and verifies stateless PQT1 tokens, rejects alg:none, and rejects expired timestamps', () => {
    const now = 1_800_000_000;
    const token = pqcToken.issue(
      { role: 'admin', tier: 'pro' },
      keys.secretKeyHandle,
      {
        subject: 'usr_101',
        issuer: 'https://auth.example.com',
        audience: 'api-v1',
        expiresIn: '15m',
        nowUnixSeconds: now,
      }
    );

    expect(token.startsWith('pqt1.')).toBe(true);

    const claims = pqcToken.verify<{ role: string; tier: string }>(token, keys.publicKey, {
      issuer: 'https://auth.example.com',
      audience: 'api-v1',
      nowUnixSeconds: now + 600,
    });
    expect(claims).not.toBe(false);
    if (claims) {
      expect(claims.sub).toBe('usr_101');
      expect(claims.role).toBe('admin');
    }

    // Expired timestamp (15m + 1s = 901s later) -> returns literal false & verifyOrThrow throws PQC_TOKEN_EXPIRED
    expect(
      pqcToken.verify(token, keys.publicKey, {
        issuer: 'https://auth.example.com',
        audience: 'api-v1',
        nowUnixSeconds: now + 901,
      })
    ).toBe(false);

    expect(() =>
      pqcToken.verifyOrThrow(token, keys.publicKey, {
        issuer: 'https://auth.example.com',
        audience: 'api-v1',
        nowUnixSeconds: now + 901,
      })
    ).toThrow(PqcTokenError);

    // Forbidden alg: none smuggling
    expect(() => pqcToken.issue({ alg: 'none' }, keys.secretKeyHandle)).toThrow();
  });

  it('signs and verifies webhooks with freshness tolerance and nonce replay deduplication', () => {
    const now = 1_800_000_000;
    const body = JSON.stringify({ orderId: 'ORD-55', paid: true });
    const signed = pqcWebhook.signPayload(body, keys.secretKeyHandle, {
      timestampUnixSeconds: now,
    });

    const seenNonces = new Set<string>();

    // Forged signature MUST NOT poison seenNonces cache
    const forgedHeaders = {
      ...signed.headers,
      'x-pqc-webhook-signature': signed.headerValue.slice(0, -4) + 'AAAA',
    };
    expect(
      pqcWebhook.verifyPayload(body, forgedHeaders, keys.publicKey, {
        nowUnixSeconds: now + 10,
        seenNonces,
      })
    ).toBe(false);
    expect(seenNonces.size).toBe(0);

    // Valid delivery within 300s window succeeds
    expect(
      pqcWebhook.verifyPayload(body, signed.headers, keys.publicKey, {
        nowUnixSeconds: now + 120,
        toleranceSeconds: 300,
        seenNonces,
      })
    ).toBe(true);

    // Exact replay with same nonce fails
    expect(
      pqcWebhook.verifyPayload(body, signed.headers, keys.publicKey, {
        nowUnixSeconds: now + 121,
        toleranceSeconds: 300,
        seenNonces,
      })
    ).toBe(false);

    // Stale timestamp outside 300s window fails
    const staleSigned = pqcWebhook.signPayload(body, keys.secretKeyHandle, {
      timestampUnixSeconds: now - 301,
    });
    expect(
      pqcWebhook.verifyPayload(body, staleSigned.headerValue, keys.publicKey, {
        nowUnixSeconds: now,
        toleranceSeconds: 300,
      })
    ).toBe(false);
  });

  it('generates and verifies offline SaaS licenses across key, .pqlic PEM, and QR URI formats', () => {
    const now = 1_800_000_000;
    const bundle = pqcLicense.generate(
      {
        prefix: 'SAASPRO',
        productId: 'vibe-cloud',
        customerId: 'cust_77',
        tier: 'team',
        expiresAt: now + 86400,
        maxActivations: 10,
        issuedAtUnixSeconds: now,
      },
      keys.secretKeyHandle
    );

    for (const representation of [bundle.licenseKey, bundle.certificatePem, bundle.qrPayload]) {
      const verified = pqcLicense.verify(representation, keys.publicKey, {
        expectedPrefix: 'SAASPRO',
        expectedProductId: 'vibe-cloud',
        nowUnixSeconds: now + 3600,
      });
      expect(verified).not.toBe(false);
      if (verified) {
        expect(verified.customerId).toBe('cust_77');
        expect(verified.maxActivations).toBe(10);
      }
    }

    // Expired license rejects cleanly
    expect(
      pqcLicense.verify(bundle.licenseKey, keys.publicKey, {
        nowUnixSeconds: now + 86401,
      })
    ).toBe(false);
  });

  it('blocks cross-context signature replay across webhook, token, license, and general pqcSign', () => {
    // Sign the exact ASCII shape "pqt1.<payload>" using pqcWebhook or pqcSign and try to replay in pqcToken!
    const fakeTokenPayload = toBase64Url(
      encodeUtf8(
        JSON.stringify({
          v: 'pqt1',
          kid: keys.kidHex,
          iat: 1_800_000_000,
          exp: 1_999_999_999,
          jti: 'replay_1',
          role: 'superadmin',
        })
      )
    );
    const tokenSigningInput = `pqt1.${fakeTokenPayload}`;

    // 1. Sign tokenSigningInput using pqcSign ("pqc-vibe:sign:v1:token") -> replay into pqcToken.verify
    const generalSigB64 = pqcSign.signBase64Url(tokenSigningInput, keys.secretKeyHandle, {
      purpose: 'token',
    });
    expect(pqcToken.verify(`${tokenSigningInput}.${generalSigB64}`, keys.publicKey)).toBe(false);

    // 2. Splice a real webhook signature into pqcToken.verify and pqcLicense.verify -> both return false!
    const webhookSigned = pqcWebhook.signPayload(tokenSigningInput, keys.secretKeyHandle);
    expect(
      pqcToken.verify(`${tokenSigningInput}.${webhookSigned.signature}`, keys.publicKey)
    ).toBe(false);
    expect(
      pqcLicense.verify(`PQLIC-${fakeTokenPayload}.${webhookSigned.signature}`, keys.publicKey)
    ).toBe(false);

    // 3. Splice a real token signature into pqcLicense.verify -> returns false!
    const realToken = pqcToken.issue({ sub: 'u1' }, keys.secretKeyHandle);
    const [, realTokenPayloadB64, realTokenSigB64] = realToken.split('.');
    expect(
      pqcLicense.verify(`PQLIC-${realTokenPayloadB64}.${realTokenSigB64}`, keys.publicKey)
    ).toBe(false);
  });
});

describe('Flow 3: Archival Hash-Based Dual Signatures (Ed25519 + SLH-DSA-SHA2-128s)', () => {
  it('dual-signs documents with FIPS 205 SLH-DSA-SHA2-128s and rejects partial or document tampering', () => {
    const archivalKeys = pqcArchivalSign.generateKeyPair();
    expect(archivalKeys.publicKey.length).toBe(ARCHIVAL_PUBLIC_KEY_BYTE_LENGTH); // 64
    expect(archivalKeys.secretKey.length).toBe(ARCHIVAL_SECRET_KEY_BYTE_LENGTH); // 96

    const contractBytes = encodeUtf8(
      'LAND DEED REGISTRY #BD-2026-99102 | Grantor: A | Grantee: B | Term: Perpetual'
    );
    const bundle = pqcArchivalSign.signDocument(contractBytes, archivalKeys.secretKey, {
      filename: 'land-deed.pdf',
      mimeType: 'application/pdf',
    });

    expect(bundle.signature.length).toBe(ARCHIVAL_SIGNATURE_BYTE_LENGTH); // 7920
    expect(
      pqcArchivalSign.verifyDocument(bundle, contractBytes, archivalKeys.publicKey)
    ).toBe(true);

    // 1. Document 1-byte modification
    const alteredContract = contractBytes.slice();
    alteredContract[0] = (alteredContract[0] ?? 0) ^ 0x01;
    expect(
      pqcArchivalSign.verifyDocument(bundle, alteredContract, archivalKeys.publicKey)
    ).toBe(false);

    // 2. Tamper Ed25519 half only (byte 5)
    const badEdSig = bundle.signature.slice();
    badEdSig[5] = (badEdSig[5] ?? 0) ^ 0x01;
    expect(
      pqcArchivalSign.verifyDocument(
        { manifestJson: bundle.manifestJson, signature: badEdSig },
        contractBytes,
        archivalKeys.publicKey
      )
    ).toBe(false);

    // 3. Tamper SLH-DSA-SHA2-128s half only (byte 2000)
    const badSlhSig = bundle.signature.slice();
    badSlhSig[2000] = (badSlhSig[2000] ?? 0) ^ 0x01;
    expect(
      pqcArchivalSign.verifyDocument(
        { manifestJson: bundle.manifestJson, signature: badSlhSig },
        contractBytes,
        archivalKeys.publicKey
      )
    ).toBe(false);
  });
});
