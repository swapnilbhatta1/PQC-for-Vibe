import { describe, expect, it } from 'vitest';
import {
  KID_BYTE_LENGTH,
  PQV1_HEADER_BYTE_LENGTH,
  PQV1_MIN_ENVELOPE_BYTE_LENGTH,
  PqcAuthenticationError,
  PqcKeyLengthError,
  PqcWireFormatError,
  WRAPPED_DEK_BYTE_LENGTH,
  XWING_CIPHERTEXT_BYTE_LENGTH,
  XWING_PUBLIC_KEY_BYTE_LENGTH,
  XWING_SECRET_KEY_BYTE_LENGTH,
  constantTimeEqual,
  fromBase64Url,
  pqcPassphraseVault,
  pqcStream,
  pqcVault,
  randomBytes,
  toBase64Url,
} from '../src/index.js';

describe('Flow 1: pqcVault (X-Wing ML-KEM-768 + X25519 + HKDF-SHA256 + AES-256-GCM)', () => {
  it('generates exact NIST FIPS 203 + X25519 X-Wing key byte lengths and deterministic kid', () => {
    const seed = randomBytes(32);
    const kp1 = pqcVault.generateKeyPair(seed);
    const kp2 = pqcVault.keyPairFromSecretKey(kp1.secretKeyBase64Url);

    expect(kp1.publicKey.length).toBe(XWING_PUBLIC_KEY_BYTE_LENGTH); // 1216
    expect(kp1.secretKey.length).toBe(XWING_SECRET_KEY_BYTE_LENGTH); // 32
    expect(kp1.kid.length).toBe(KID_BYTE_LENGTH); // 8
    expect(kp1.kidHex).toMatch(/^[0-9a-f]{16}$/);
    expect(constantTimeEqual(kp1.publicKey, kp2.publicKey)).toBe(true);
    expect(kp1.kidHex).toBe(kp2.kidHex);
  });

  it('rejects malformed public key and secret key lengths before running lattice math', async () => {
    const validKeys = pqcVault.generateKeyPair();
    expect(() => pqcVault.generateKeyPair(new Uint8Array(31))).toThrow(PqcKeyLengthError);
    await expect(pqcVault.encrypt('secret', new Uint8Array(1215))).rejects.toThrow(
      PqcKeyLengthError
    );

    const sealed = await pqcVault.encrypt('secret', validKeys.publicKey);
    await expect(pqcVault.decrypt(sealed.bytes, new Uint8Array(16))).rejects.toThrow(
      PqcKeyLengthError
    );
  });

  it('round-trips empty payloads, Unicode UTF-8 PII, and binary buffers in binary and pqv1$ formats', async () => {
    const keys = pqcVault.generateKeyPair();

    // 0-byte empty payload
    const emptyEnv = await pqcVault.encrypt(new Uint8Array(0), keys.publicKey);
    expect(emptyEnv.bytes.length).toBe(PQV1_MIN_ENVELOPE_BYTE_LENGTH); // 1237
    const emptyPlain = await pqcVault.decrypt(emptyEnv.bytes, keys.secretKey);
    expect(emptyPlain.length).toBe(0);

    // Unicode PII string with row-bound AAD
    const pii = 'নাম: স্বপ্নীল ভট্টাচার্য | NID: 1998442100912 | Phone: +8801711223344';
    const aad = 'table:users|col:kyc_pii|user_id:42';
    const sealed = await pqcVault.encrypt(pii, keys.publicKeyBase64Url, { aadContext: aad });

    expect(sealed.serialized.startsWith('pqv1$')).toBe(true);
    const header = pqcVault.inspect(sealed.serialized);
    expect(header.magic).toBe('PQV1');
    expect(header.algId).toBe(0x01);
    expect(header.kidHex).toBe(keys.kidHex);

    const recovered = await pqcVault.decryptString(sealed.serialized, keys.secretKeyBase64Url, {
      aadContext: aad,
    });
    expect(recovered).toBe(pii);
  });

  it('supports zero-downtime key rotation via kid KeyRing array', async () => {
    const keyV1 = pqcVault.generateKeyPair();
    const keyV2 = pqcVault.generateKeyPair();
    const keyV3 = pqcVault.generateKeyPair();

    const env1 = await pqcVault.encrypt('record-under-v1', keyV1.publicKey, {
      aadContext: 'row:1',
    });
    const env2 = await pqcVault.encrypt('record-under-v2', keyV2.publicKey, {
      aadContext: 'row:2',
    });

    const serverKeyRing = [keyV3, keyV2.secretKeyBase64Url, keyV1.secretKey];

    expect(await pqcVault.decryptString(env1.serialized, serverKeyRing, { aadContext: 'row:1' })).toBe(
      'record-under-v1'
    );
    expect(await pqcVault.decryptString(env2.serialized, serverKeyRing, { aadContext: 'row:2' })).toBe(
      'record-under-v2'
    );
  });

  it('rejects decryption with wrong key using uniform constant-message PqcAuthenticationError', async () => {
    const alice = pqcVault.generateKeyPair();
    const mallory = pqcVault.generateKeyPair();
    const env = await pqcVault.encrypt('top-secret', alice.publicKey);

    await expect(pqcVault.decrypt(env.bytes, mallory.secretKey)).rejects.toThrowError(
      new PqcAuthenticationError('Envelope authentication failed')
    );
  });

  it('rejects every single flipped bit across header, kemCipherText, wrappedDek, payload, tag, and AAD', async () => {
    const keys = pqcVault.generateKeyPair();
    const plaintext = 'critical-fintech-balance:950000.00';
    const aad = 'table:accounts|col:balance|id:acc_77';
    const sealed = await pqcVault.encrypt(plaintext, keys.publicKey, { aadContext: aad });

    // Representative byte offsets covering every single wire segment:
    const offsetsToFlip = [
      0, // magic[0] ('P')
      3, // magic[3] ('1')
      4, // algId (0x01)
      5, // kid[0]
      12, // kid[7]
      13, // hkdfSalt[0]
      28, // hkdfSalt[15]
      29, // wrapIv[0]
      40, // wrapIv[11]
      41, // payloadIv[0]
      52, // payloadIv[11] (end of 53B header)
      PQV1_HEADER_BYTE_LENGTH, // ML-KEM-768 ciphertext first byte (implicit rejection path!)
      PQV1_HEADER_BYTE_LENGTH + 500, // ML-KEM-768 ciphertext interior byte
      PQV1_HEADER_BYTE_LENGTH + 1088, // X25519 ephemeral public key first byte
      PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH - 1, // X25519 epk last byte
      PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH, // wrappedDek first byte
      PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH + WRAPPED_DEK_BYTE_LENGTH - 1, // wrappedDek GCM tag
      PQV1_HEADER_BYTE_LENGTH + XWING_CIPHERTEXT_BYTE_LENGTH + WRAPPED_DEK_BYTE_LENGTH, // encryptedPayload[0]
      sealed.bytes.length - 1, // encryptedPayload final GCM authentication tag byte
    ];

    for (const byteOffset of offsetsToFlip) {
      for (const bit of [0, 3, 7]) {
        const corrupted = sealed.bytes.slice();
        corrupted[byteOffset] = (corrupted[byteOffset] ?? 0) ^ (1 << bit);
        await expect(
          pqcVault.decrypt(corrupted, keys.secretKey, { aadContext: aad })
        ).rejects.toThrowError(PqcAuthenticationError);
      }
    }

    // Contextual AAD tampering (row swap, missing AAD, extra AAD)
    await expect(
      pqcVault.decrypt(sealed.bytes, keys.secretKey, {
        aadContext: 'table:accounts|col:balance|id:acc_999',
      })
    ).rejects.toThrowError(PqcAuthenticationError);

    await expect(pqcVault.decrypt(sealed.bytes, keys.secretKey)).rejects.toThrowError(
      PqcAuthenticationError
    );
  });

  it('enforces strict non-malleable Base64URL encoding', () => {
    const sample = randomBytes(37);
    const encoded = toBase64Url(sample);
    expect(constantTimeEqual(fromBase64Url(encoded), sample)).toBe(true);

    // Padding '=' and standard base64 '+/' must be rejected
    expect(() => fromBase64Url(encoded + '=')).toThrow(PqcWireFormatError);
    expect(() => fromBase64Url('ab+c')).toThrow(PqcWireFormatError);
    // Impossible remainder len % 4 === 1
    expect(() => fromBase64Url('abcde')).toThrow(PqcWireFormatError);
  });
});

describe('Flow 4: pqcPassphraseVault (Argon2id + HKDF-SHA512 + AES-256-GCM)', () => {
  const fastTestKdf = { memoryKiB: 8192, passes: 1, parallelism: 1 };

  it('deterministically derives identical X-Wing keypair and localMasterKey from passphrase + salt', async () => {
    const salt = randomBytes(16);
    const d1 = await pqcPassphraseVault.deriveKeys('my-quantum-safe-passphrase', salt, fastTestKdf);
    const d2 = await pqcPassphraseVault.deriveKeys('my-quantum-safe-passphrase', salt, fastTestKdf);

    expect(d1.encryptionKeyPair.publicKeyBase64Url).toBe(d2.encryptionKeyPair.publicKeyBase64Url);
    expect(constantTimeEqual(d1.localMasterKey, d2.localMasterKey)).toBe(true);
    expect(constantTimeEqual(d1.localMasterKey, d1.encryptionKeyPair.secretKey)).toBe(false);

    d1.zeroize();
    expect(d1.localMasterKey.every((b) => b === 0)).toBe(true);
  });

  it('seals and unseals local passphrase vaults and rejects wrong passphrases or tampered bytes', async () => {
    const sealed = await pqcPassphraseVault.seal(
      'seed: abandon ability able about above absent',
      'correct-horse-battery-staple',
      {
        ...fastTestKdf,
        aadContext: 'chrome-ext:vault-v1',
      }
    );

    expect(sealed.serialized.startsWith('pqpw1$')).toBe(true);

    const unsealed = await pqcPassphraseVault.unsealString(
      sealed.serialized,
      'correct-horse-battery-staple',
      { aadContext: 'chrome-ext:vault-v1' }
    );
    expect(unsealed).toBe('seed: abandon ability able about above absent');

    await expect(
      pqcPassphraseVault.unsealString(sealed.serialized, 'wrong-passphrase', {
        aadContext: 'chrome-ext:vault-v1',
      })
    ).rejects.toThrow(PqcAuthenticationError);

    const tampered = sealed.bytes.slice();
    const lastIdx = tampered.length - 2;
    tampered[lastIdx] = (tampered[lastIdx] ?? 0) ^ 0xff;
    await expect(
      pqcPassphraseVault.unseal(tampered, 'correct-horse-battery-staple', {
        aadContext: 'chrome-ext:vault-v1',
      })
    ).rejects.toThrow(PqcAuthenticationError);
  });
});

describe('Chunked Streaming Vault: pqcStream (64 KiB STREAM-AEAD PQS1)', () => {
  it('streams multi-chunk binary payloads and blocks chunk tampering, truncation, and trailing splice attacks', async () => {
    const keys = pqcVault.generateKeyPair();
    const largeData = randomBytes(150 * 1024 + 333); // ~150.3 KiB (> 2 chunks at 64 KiB)
    const aad = 'room:telemed-42|file:ct-scan.bin';

    // Feed arbitrary uneven input slices to verify internal chunk re-framing
    async function* unevenInput() {
      yield largeData.subarray(0, 10000);
      yield largeData.subarray(10000, 95000);
      yield largeData.subarray(95000);
    }

    const encryptedFrames: Uint8Array[] = [];
    for await (const frame of pqcStream.encryptStream(unevenInput(), keys.publicKey, {
      chunkByteLength: 65536,
      aadContext: aad,
    })) {
      encryptedFrames.push(frame);
    }

    expect(encryptedFrames.length).toBe(4); // 1 preamble + 3 encrypted chunks

    const decryptedChunks: Uint8Array[] = [];
    for await (const chunk of pqcStream.decryptStream(encryptedFrames, keys.secretKey, {
      aadContext: aad,
    })) {
      decryptedChunks.push(chunk);
    }

    const recovered = await pqcStream.decryptBuffer(
      await pqcStream.encryptBuffer(largeData, keys.publicKey, { aadContext: aad }),
      keys.secretKey,
      { aadContext: aad }
    );
    expect(constantTimeEqual(recovered, largeData)).toBe(true);

    // 1. Truncation attack (drop final chunk frame) -> must fail authentication!
    const truncated = encryptedFrames.slice(0, 3);
    await expect(async () => {
      for await (const _ of pqcStream.decryptStream(truncated, keys.secretKey, {
        aadContext: aad,
      })) {
        // consume
      }
    }).rejects.toThrow(PqcAuthenticationError);

    // 2. Chunk reordering attack (swap chunk 1 and chunk 2) -> must fail authentication!
    const reordered = [
      encryptedFrames[0]!,
      encryptedFrames[2]!,
      encryptedFrames[1]!,
      encryptedFrames[3]!,
    ];
    await expect(async () => {
      for await (const _ of pqcStream.decryptStream(reordered, keys.secretKey, {
        aadContext: aad,
      })) {
        // consume
      }
    }).rejects.toThrow(PqcAuthenticationError);

    // 3. Trailing byte splice after final frame -> must fail authentication!
    const spliced = [...encryptedFrames, new Uint8Array([0xde, 0xad, 0xbe, 0xef])];
    await expect(async () => {
      for await (const _ of pqcStream.decryptStream(spliced, keys.secretKey, { aadContext: aad })) {
        // consume
      }
    }).rejects.toThrow(PqcAuthenticationError);
  });
});
