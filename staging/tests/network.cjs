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

// Pure input tests, never installed on a network interface.
const p=require('../policy.cjs');
const {remoteScope}=require('../materials.cjs');
const ip=i=>[40+i,0,0,7].join('.');
const fixed={id:'lab-0123456789ab',vip:ip(1),egress:[ip(2)],sourcePolicy:'allowlist',
  nic:'nic0',wg:'tun0',peers:['10.0.0.2','10.0.0.3'],portalIP:'10.0.0.1',
  portalName:'catalog-lab.test',start:1,end:660001,heartbeatSeconds:30,requests:120,
  sessions:101,sources:1,linkCA:'a'.repeat(64),uiCA:'b'.repeat(64),linkLeaf:'c'.repeat(64),uiLeaf:'d'.repeat(64)};
const dynamic={...fixed,sourcePolicy:'dynamic-mtls',egress:[]};
const main={dst:'default',dev:fixed.nic,gateway:'10.1.0.1',flags:[]};
const facts={defaults:[main],returns:[],nat:ip(3),internal:'10.1.0.2',nic:['10.1.0.2'],
  addresses:['10.1.0.2'],local:[fixed.vip],targets:[fixed.vip],nonlocal:'0'};
for(const c of [fixed,dynamic,{...fixed,sourcePolicy:undefined}]) {
  p.checkConfig(c);
  remoteScope(c);
}
for(const c of [{...fixed,egress:[]},{...fixed,egress:[fixed.vip]},{...fixed,egress:['0.0.0.0']},
  {...fixed,egress:[ip(2),ip(2)]},{...dynamic,sourcePolicy:undefined},{...dynamic,sourcePolicy:null},
  {...dynamic,sourcePolicy:'dynamic'},{...dynamic,egress:[ip(2)]},{...dynamic,egress:null}])
  assert.throws(()=>p.checkConfig(c));
p.checkVIP(dynamic,facts);
for(const bad of [{defaults:[]},{defaults:[main,main]},{local:[]},{targets:[]},{nat:fixed.vip},
  {nonlocal:'1'},{addresses:[fixed.vip]},{returns:[main]},...[
    {dev:fixed.wg},{flags:['linkdown']},{type:'blackhole'},{gateway:null},{nexthops:[{}]}
  ].map(change=>({defaults:[{...main,...change}]}))])
  assert.throws(()=>p.checkVIP(dynamic,{...facts,...bad}));
const r={dst:ip(2),from:fixed.vip,dev:fixed.nic};
p.checkVIP(fixed,{...facts,returns:[r]});
p.returnPath(fixed,ip(2));
assert.throws(()=>p.returnPath(fixed,ip(3)));
p.route(dynamic,ip(2),r);
for(const bad of [{dev:fixed.wg},{from:facts.nat},{dst:ip(3)},{type:'local'},{type:'unreachable'}])
  assert.throws(()=>p.route(dynamic,ip(2),{...r,...bad}));
console.log('PASS explicit dynamic opt-in, pinned allowlist, default and per-peer return path, scope drift');
