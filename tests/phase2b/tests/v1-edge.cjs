'use strict';
const {PortalLibrary}=require('../../../apps/relay/portal-library');
const {fixture,clock,policy:historyPolicy}=require('../contract/test-contract.cjs');
const policy={...historyPolicy,allowRuntime:true}; // Synthetic runner evidence only.
const {randomUUID}=require('node:crypto');
const fs=require('node:fs'),assert=require('node:assert/strict');
const m=require('../../../cloud/metadata-v1.cjs');
const {metadataHttp}=require('../../../apps/relay/metadata-http.js');
let now=clock;
const lib=new PortalLibrary(fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'v1-edges-')),()=>null,()=>now);
const active=fixture('register.request');
const full=fixture('full-1.request');
const {nativeThreadId}=full.sessions[0];
const iso=t=>new Date(t).toISOString();
const item=()=>lib.view().items.find(i=>i.thread===nativeThreadId);
const seq=new Map();
const sourceIds=new Map();
function open(p){
 const b={...active,hostId:p.hostId,nodeId:p.nodeId,profileId:p.profileId,serverId:p.serverId};
 lib.metadata.ingest('register',b,p);
 return b;
}
function submit(p,values){
 const b=open(p);
 if(!sourceIds.has(p.hostId))sourceIds.set(p.hostId,randomUUID());
 const next=1+(seq.get(p.hostId)||0);
 const s={sessionId:sourceIds.get(p.hostId),projectId:'demo-project',observedAt:iso(now),...values};
 const batch={...full,...b,seq:next,batchId:randomUUID(),scanId:randomUUID(),final:true,sync:next===1?'full':'delta',sessions:[s]};
 lib.metadata.ingest('events',batch,p);
 seq.set(p.hostId,next);
}
assert.equal(metadataHttp().reserved.size,0);
const cfg=fixture('policy');
assert.throws(()=>m.pins(JSON.stringify({...cfg,another:policy.fingerprint})));
for(const bad of [{...cfg[policy.hostId],extension:[]},{...cfg[policy.hostId],projectIds:['demo-project','demo-project']},
 {...cfg[policy.hostId],defaultProject:'wrong'}, {...cfg[policy.hostId],mode:'observe'}]){
 assert.throws(()=>m.pins(JSON.stringify({[policy.hostId]:bad})));
}
const p2={...policy,hostId:'demo-g1-other'};
const p3={...policy,hostId:'demo-g2-other',nodeId:'g2'};
const stopped=()=>({runtimeEvidence:'local_runner',evidenceAt:iso(now),runtimeStatus:'stopped',writerActive:false});
const live=()=>({...stopped(),runtimeStatus:'running',writerActive:true});
const proof={nativeThreadId,threadEvidence:'thread.id'};
submit(policy,{lastActivityAt:iso(now-1000),activitySource:'mtime'});
const pending=lib.view().items[0];
assert(pending.pending && pending.runtimeStatus==='unknown'&&pending.writerActive===null);
lib.edit({id:pending.id,action:'edit',alias:'Before confirmation',revision:0});
now+=10;
submit(policy,{...proof,...stopped()});
assert(!item().pending&&item().alias==='Before confirmation');
assert.equal(item().runtimeStatus,'stopped');
assert.equal(item().writerActive,false);
assert.throws(()=>open({...policy,profileId:'other'}),e=>e.code==='IDENTITY_CONFLICT');
now+=10;
submit(policy,live());
submit(p2,{...proof,...live()});
assert.equal(item().writerConflict,false);
assert.equal(item().runningNode,'g1');
assert.deepEqual(item().observedNodes,['g1']);
now+=10;
submit(p3,{...proof,...live(),evidenceAt:iso(now-70000)});
assert.equal(item().runtimeStatus,'running');
assert.equal(item().writerConflict,false);
assert.equal(item().sources.find(s=>s.nodeId==='g2').writerActive,null);
now+=1;
submit(p3,live());
const prev=lib.poll();
assert(prev.items[0].writerConflict);
now+=60000;
const expired=lib.poll(prev.stamp);
assert(!expired.items[0].writerConflict&&expired.items[0].writerActive===null);
now+=100;
submit(p3,{...live(),evidenceAt:iso(now-60100)});
assert.equal(item().runtimeStatus,'unknown');
assert.equal(item().writerActive,null);
now+=100;
submit(p3,live());
assert.equal(item().runningNode,'g2');
lib.metadata.ingest('release',{...active,hostId:p3.hostId,nodeId:p3.nodeId},p3);
open(p3);
assert.equal(item().runningNode,null);
assert(item().sources.every(s=>s.writerActive===null));
now+=10;
submit({...policy,hostId:'demo-new-home',profileId:'other'},proof);
submit({...policy,hostId:'other-demo',serverId:'other'},proof);
assert.equal(lib.view().items.filter(i=>i.thread===nativeThreadId).length,3);
assert.equal(lib.db.prepare('pragma integrity_check').get().integrity_check,'ok');
lib.close();
console.log('PASS policy fail-closed, identity promotion, same-node writer deduplication, stopped, expired and stale evidence, profile and server separation');
