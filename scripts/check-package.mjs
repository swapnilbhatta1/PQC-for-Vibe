// Run via npm run test:package after building. All writes go to a fresh consumer app.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const npm = process.env.npm_execpath;
assert.ok(npm, 'Use npm run test:package');
const cwd = await mkdtemp(join(tmpdir(), 'pqc-package-'));
const run = (...args) =>
  execFileSync(process.execPath, args, { cwd, encoding: 'utf8', windowsHide: true });
const cliPath = join(cwd, 'node_modules', 'pqc-for-vibe', 'dist', 'cli.js');
const cli = (...args) => run(cliPath, ...args);
const read = (f) => readFile(join(cwd, f), 'utf8');
const { version } = JSON.parse(await readFile('package.json', 'utf8'));

try {
  const source = process.env.PQC_TEST_TARBALL;
  let archive = source;
  if (!archive) {
    const [file] = JSON.parse(
      execFileSync(
        process.execPath,
        [npm, 'pack', '--ignore-scripts', '--pack-destination', cwd, '--json'],
        { encoding: 'utf8', windowsHide: true }
      )
    );
    archive = join(cwd, file.filename);
  }
  await writeFile(join(cwd, 'package.json'), JSON.stringify({ private: true, type: 'module' }));
  run(
    npm,
    'install',
    '--omit=dev',
    '--no-audit',
    '--no-fund',
    '--ignore-scripts',
    '--prefer-offline',
    archive
  );
  assert.equal(cli('--version').trim(), version);
  run(
    '-e',
    "for(const id of ['pqc-for-vibe','pqc-for-vibe/core','pqc-for-vibe/node']) require(id)"
  );
  cli('init');
  for (const folder of ['.agents', '.claude']) {
    const path = folder + '/skills/pqc-for-vibe/';
    assert.equal(await read(path + 'SKILL.md'), await read('node_modules/pqc-for-vibe/SKILL.md'));
    await read(path + 'references/interop.py');
  }
  const output = cli('keygen', '--type', 'all');
  const env = await read('.env.pqc');
  const privateEntries = [...env.matchAll(/SECRET_KEY="([^"]+)"/g)];
  assert.equal(privateEntries.length, 3);
  for (const [, secret] of privateEntries) assert.ok(!output.includes(secret));
  const guide = (await read('node_modules/pqc-for-vibe/README.md')).replaceAll('\r\n', '\n');
  const blocks = [...guide.matchAll(/```js\n([\s\S]*?)```/g)];
  assert.ok(blocks.length >= 2);
  for (const [, code] of blocks.slice(0, 2)) run('--input-type=module', '-e', code);
  await writeFile(
    join(cwd, 'legacy.ts'),
    "const algorithm='RS256'; jwt.sign(payload,key,{algorithm});"
  );
  const report = JSON.parse(cli('audit', 'legacy.ts', '--json'));
  assert.match(report.analysisEngine, /^ast/);
  assert.equal(report.counts.high, 1);
  const client = new Client({ name: 'package-test', version });
  try {
    await client.connect(
      new StdioClientTransport({ command: process.execPath, args: [cliPath, 'mcp'], cwd })
    );
    const names = (await client.listTools()).tools.map((t) => t.name);
    assert.equal(names.length, 7);
    for (const [name, args] of [
      ['lookup_recipe', { topic: 'skill' }],
      ['lookup_pqc_standard', { query: 'FIPS-203' }],
      [
        'validate_protocol_config',
        { kind: 'openssh', configText: 'KexAlgorithms mlkem768x25519-sha256' },
      ],
      ['audit_codebase', { targetPath: 'legacy.ts' }],
      ['test_sign', { mode: 'token' }],
      ['keygen', { keyType: 'sign', outFile: '.env.demo', signatureSuite: 'p256-ml-dsa-65' }],
      ['rotate_key', { keyType: 'sign', outFile: '.env.demo' }],
    ]) {
      const result = await client.callTool({ name, arguments: args });
      assert.ok(!result.isError, name);
      if (name === 'rotate_key') assert.match(result.content[0].text, /p256-ml-dsa-65/);
    }
  } finally {
    await client.close();
  }
  console.log(
    `Packed ${version} passed installation, skill, CLI, CJS/ESM, README, AST and seven MCP tool checks.`
  );
} finally {
  await rm(cwd, { recursive: true, force: true });
}
