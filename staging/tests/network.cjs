'use strict';
// Test socket matching in memory. These are illustrative loopback addresses.
const assert=require('node:assert/strict');
const {ensureSockets}=require('../network.cjs');
const base='127.0.0.2', tunnel='127.0.0.3', vip='127.0.0.4', relay='127.0.0.1';
const before={443:[base,tunnel],8443:[],18787:[]};
const live={443:[vip,tunnel,base],8443:[tunnel],18787:[relay]};
ensureSockets(base,tunnel,before);
ensureSockets(base,tunnel,live,{vip});
for(const a of ['0.0.0.0','*','[::]',vip]) {
  assert.throws(()=>ensureSockets(base,tunnel,{...before,443:[base,tunnel,a]}));
  assert.throws(()=>ensureSockets(base,tunnel,{...live,8443:[a]},{vip}));
}
assert.throws(()=>ensureSockets(base,tunnel,{...live,18787:[base]},{vip}));
assert.throws(()=>ensureSockets(base,tunnel,{...before,443:[tunnel]}));
assert.throws(()=>ensureSockets(base,tunnel,{...live,443:[base,tunnel]},{vip}));
console.log('PASS expected listener sets, wildcard, portal, relay and missing listener rejection');
