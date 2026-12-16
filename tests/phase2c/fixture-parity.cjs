'use strict';
// Compare only shared wire examples. The server owns authorization policy.
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const client = path.resolve(__dirname, '../../apps/host-agent/metadata-only/v1/contract');
const server = path.resolve(__dirname, '../phase2b/contract');
const names = dir => fs.readdirSync(dir).filter(n => n.endsWith('.json')).sort();
const files = names(server);
assert(files.includes('policy.json') && files.length >= 13);
assert.deepEqual(names(client), files);
for (const name of files) {
  assert.deepEqual(fs.readFileSync(path.join(client, name)),
    fs.readFileSync(path.join(server, name)), name);
}
console.log('PASS shared wire fixtures', files.length);
