import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import {
  coreKem,
  coreDsa,
  coreSlhDsa,
  type PureMlKemVariant,
  type PureMlDsaVariant,
} from '../../src/core/index.js';
import { fromHex, toHex, type SlhDsaParamSetId } from '../../src/index.js';

interface Case {
  name: string;
  vsId: number;
  tgId: number;
  parameterSet: string;
  operation: 'keyGen' | 'encapsulation' | 'decapsulation' | 'sigVer';
  test: {
    tcId: number;
    d?: string;
    z?: string;
    seed?: string;
    skSeed?: string;
    skPrf?: string;
    pkSeed?: string;
    ek?: string;
    dk?: string;
    m?: string;
    c?: string;
    signature?: string;
    message?: string;
    pk?: string;
    context?: string;
  };
  answer: {
    tcId: number;
    ek?: string;
    dk?: string;
    pk?: string;
    sk?: string;
    c?: string;
    k?: string;
    testPassed?: boolean;
  };
}

const cases: Case[] = JSON.parse(
  gunzipSync(readFileSync(new URL('./vectors/acvp-588.json.gz', import.meta.url))).toString('utf8')
);

function matches(actual: Uint8Array, expected?: string) {
  expect(toHex(actual)).toBe(expected?.toLowerCase());
}

describe('NIST ACVP-Server published vectors', () => {
  it('contains the pinned, distinct set of 588 cases', () => {
    expect(cases).toHaveLength(588);
    expect(new Set(cases.map((c) => [c.name, c.tgId, c.test.tcId].join('/'))).size).toBe(588);
    expect(cases.filter((c) => c.operation === 'keyGen')).toHaveLength(270);
    expect(cases.filter((c) => c.operation === 'sigVer')).toHaveLength(213);
  });

  it.each(cases)(
    '$parameterSet $operation group $tgId case $test.tcId',
    ({ parameterSet, operation, test: t, answer: a }) => {
      expect(a.tcId).toBe(t.tcId);
      const id = parameterSet.toLowerCase();
      const kem = id as PureMlKemVariant;
      const dsa = id as PureMlDsaVariant;
      const slh = id as SlhDsaParamSetId;
      switch (operation) {
        case 'keyGen': {
          const kp = id.startsWith('ml-kem')
            ? coreKem.keygen(kem, fromHex(t.d! + t.z!))
            : id.startsWith('ml-dsa')
              ? coreDsa.keygen(dsa, fromHex(t.seed!))
              : coreSlhDsa.keygen(slh, fromHex(t.skSeed! + t.skPrf! + t.pkSeed!));
          matches(kp.publicKey, a.ek ?? a.pk);
          matches(kp.secretKey, a.dk ?? a.sk);
          break;
        }
        case 'encapsulation': {
          const result = coreKem.encapsulate(fromHex(t.ek!), kem, fromHex(t.m!));
          matches(result.cipherText, a.c);
          matches(result.sharedSecret, a.k);
          break;
        }
        case 'decapsulation':
          matches(coreKem.decapsulate(fromHex(t.c!), fromHex(t.dk!), kem), a.k);
          break;
        case 'sigVer': {
          const args = [fromHex(t.signature!), fromHex(t.message!), fromHex(t.pk!)] as const;
          const options = { context: fromHex(t.context!), allowEmptyContext: true };
          const valid = id.startsWith('ml-dsa')
            ? coreDsa.verify(...args, dsa, options)
            : coreSlhDsa.verify(...args, slh, options);
          expect(valid).toBe(a.testPassed);
          break;
        }
        default:
          throw new Error('Unknown ACVP operation');
      }
    }
  );
});
