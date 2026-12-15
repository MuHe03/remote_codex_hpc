'use strict';
// Synthetic fixtures only. No network listeners, credentials, user homes or live Agents.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const assert = require('node:assert/strict');
assert.equal(Number(process.versions.node.split('.')[0]), 24, 'Use Node 24');
const repo = path.resolve(__dirname, '../..');
const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-phase2b-'));
const env = {HOME: temp, USERPROFILE: temp, TMP: temp, TEMP: temp, TMPDIR: temp};
for (const key of ['PATH','SystemRoot','WINDIR','COMSPEC']) {
  if (process.env[key]) env[key] = process.env[key];
}
function test(name, args = []) {
  const result = spawnSync(process.execPath, [path.join(__dirname, name), ...args], {
    cwd: temp, env, timeout: 120000, encoding: 'utf8'
  });
  // Never relay raw fixture contents or child error dumps.
  assert.equal(result.status, 0, name + ' failed');
  console.log('PASS', name, ...args);
}
try {
  const prior = spawnSync('git', ['show', '9dddb60b9618:apps/relay/portal-library.js'],
    {cwd: repo, env, timeout: 15000});
  assert.equal(prior.status, 0, 'Phase 2A history unavailable. Fetch the complete history.');
  assert.equal(createHash('sha256').update(prior.stdout).digest('hex'),
    '7facc2cb89f43617d6c35aa08bd84695cf4c306dbab32faa78a3b41263a390a2');
  env.R1_LIBRARY = path.join(temp, 'library-r1.cjs');
  fs.writeFileSync(env.R1_LIBRARY, prior.stdout, {flag:'wx'});
  for (const name of ['contract/test-contract','tests/model','tests/migration',
    'tests/v1-store','tests/v1-edge','tests/policy']) test(name + '.cjs');
  for (const n of ['1000','5000','10000']) test('tests/capacity.cjs', [n]);
} finally {
  fs.rmSync(temp, {recursive:true, force:true, maxRetries:3});
}
