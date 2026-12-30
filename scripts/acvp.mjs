// Reproduce the offline subset from the original NIST files. No SDK code is used here.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { gunzipSync, gzipSync } from 'node:zlib';

const vectors = new URL('../tests/lab/vectors/', import.meta.url);
const { commit, sha256 } = JSON.parse(await readFile(new URL('acvp-source.json', vectors)));
const root = `https://raw.githubusercontent.com/usnistgov/ACVP-Server/${commit}/gen-val/json-files`;
const dir = process.env.ACVP_INPUTS;
async function load(name, kind) {
  const file = `${name}-${kind}.json`;
  const bytes = dir
    ? await readFile(join(dir, file))
    : await fetch(`${root}/${name}/${kind}.json`).then(async (response) => {
        if (!response.ok) throw Error(`${file} HTTP ${response.status}`);
        return Buffer.from(await response.arrayBuffer());
      });
  assert.equal(createHash('sha256').update(bytes).digest('hex'), sha256[file], file);
  return JSON.parse(bytes);
}

const cases = [];
for (const file of Object.keys(sha256)
  .filter((f) => f.endsWith('-prompt.json'))
  .sort()) {
  const name = file.replace('-prompt.json', '');
  const prompt = await load(name, 'prompt');
  const expected = await load(name, 'expectedResults');
  assert.equal(expected.vsId, prompt.vsId);
  for (const group of prompt.testGroups) {
    const operation = group.function ?? prompt.mode;
    if (
      operation === 'sigVer' &&
      !(group.signatureInterface === 'external' && group.preHash === 'pure')
    )
      continue;
    if (!['keyGen', 'encapsulation', 'decapsulation', 'sigVer'].includes(operation)) continue;
    const answers = expected.testGroups.find((g) => g.tgId === group.tgId);
    for (const test of group.tests) {
      const answer = answers.tests.find((t) => t.tcId === test.tcId);
      assert.ok(answer);
      cases.push({
        name,
        vsId: prompt.vsId,
        tgId: group.tgId,
        parameterSet: group.parameterSet,
        operation,
        test,
        answer,
      });
    }
  }
}
assert.equal(cases.length, 588);
const encoded = JSON.stringify(cases);
const archive = new URL('acvp-588.json.gz', vectors);
if (process.argv.includes('--write')) await writeFile(archive, gzipSync(encoded, { level: 9 }));
assert.equal(
  createHash('sha256')
    .update(gunzipSync(await readFile(archive)))
    .digest('hex'),
  createHash('sha256').update(encoded).digest('hex')
);
console.log(`Verified ${cases.length} ACVP fixtures against ${commit}`);
