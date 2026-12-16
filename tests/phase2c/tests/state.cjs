'use strict';
const {source,guard,assert,policy,reg,first,row,randomUUID}=require('./lab.cjs');
const fs=require('fs'),root=fs.mkdtempSync('/tmp/roles-');
guard();
const {PortalLibrary}=require(source+'/apps/relay/portal-library');
let now=Date.now();
const open=()=>new PortalLibrary(root,()=>null,()=>now);
let lib=open();
const list=(params={})=>lib.pages.request(new URLSearchParams(params));
const tree=()=>list({view:'tree'}).counts;
const item=()=>list({q:row.nativeThreadId}).items[0];
const call=(op,b,p)=>lib.metadata.ingest(op,b,p);
function agent(n,extra={}){
 const p={...policy,hostId:'lab-'+n,nodeId:'n'+n,...extra};
 const b={...reg,agentInstanceId:randomUUID()};
 for(const k of ['hostId','nodeId','serverId','profileId'])b[k]=p[k];
 let seq=call('register',b,p).nextSeq;
 const sessionId=randomUUID();
 function send(fields={},empty=false){
   const batch={...first,...b,seq,sync:seq===1?'full':'delta',scanId:randomUUID(),batchId:randomUUID(),final:true,
     sessions:empty?[]:[{...row,sessionId,observedAt:new Date(now).toISOString(),...fields}]};
   call('events',batch,p);seq++;return batch;
 }
 return {send,p,b,op:action=>call(action,b,p)};
}
const due=()=>({runtimeStatus:'running',writerActive:true,runtimeEvidence:'local_runner',evidenceAt:new Date(now).toISOString()});
const a=agent(1),b=agent(2,{nodeOnly:true}),c=agent(3,{nodeOnly:true});
for(const node of [b,c]){
 assert.equal(node.op('heartbeat').nextSeq,1);
 assert.throws(()=>node.send({},true),e=>e.code==='DENIED');
 assert.throws(()=>node.send(),e=>e.code==='DENIED');
}
for(const value of [due(),{...due(),writerActive:false,runtimeStatus:'stopped'}])
 assert.throws(()=>a.send(value),e=>e.code==='DENIED');
a.send();
assert.equal(tree().total,1);assert.equal(item().sources.length,1);
assert.equal(item().runtimeStatus,'unknown');assert.equal(item().writerActive,null);
assert.equal(list().origins.filter(o=>o.online).length,3);
console.log('PASS one Index, two Node-only register/heartbeat, empty full and historical events denied, ordinary runtime denied');
const writers=[agent(4,{allowRuntime:true}),agent(5,{allowRuntime:true,nodeId:'n4'}),agent(6,{allowRuntime:true})];
const old=writers[0].send(due());
writers[1].send(due());
assert.equal(item().runningNode,'n4');assert(!item().conflict);
writers[2].send(due());
assert(item().conflict);assert.equal(tree().conflict,1);
assert.equal(list({tab:'conflict'}).items.length,1);
const stamp=list().stamp;
now+=59999;assert(item().conflict);
now++;assert(!item().conflict);assert.equal(item().writerActive,null);
assert.equal(tree().running,0);assert.notEqual(list().stamp,stamp);
assert(call('events',old,writers[0].p).duplicate);
assert(!item().running);
writers[0].send(due());assert(item().running);
writers[0].op('release');assert(!item().running);
now+=30000;assert(!list().origins.some(o=>o.online));
assert.equal(item().runtimeStatus,'unknown');
console.log('PASS authorised evidence, same node dedup, conflict, 60s/90s clock advance without writes, stale replay, release');
const x=agent(7),y=agent(8),z=agent(9);
for(const m of [x,y,z])m.send({nativeThreadId:null,threadEvidence:'unknown'});
assert.equal(tree().pending,3);
const pending=list({tab:'pending'}).items.find(g=>list().origins.find(o=>g.sources[0].origin===o.id).hostId===x.p.hostId);
function edit(args){lib.edit({...args,id:pending.id,revision:list().revision});}
edit({action:'edit',alias:'Keep',projectId:'manual',projectName:'Keep'});
for(const action of ['archived','favorite'])edit({action,value:true});
now+=100;
for(const m of [x,y,z])m.send();
assert.equal(tree().pending,0);
const merged=list({tab:'archived'}).items[0];
assert(merged.favorite&&merged.alias==='Keep'&&merged.projectId==='manual'&&merged.sources.length===7);
assert.throws(()=>x.send({nativeThreadId:randomUUID()}),e=>e.code==='IDENTITY_CONFLICT');
agent(10,{profileId:'another'}).send();
agent(11,{serverId:'another'}).send();
assert.equal(tree().total,3);
lib.close();lib=open();
assert(!list().origins.some(o=>o.online));
assert.equal(tree().total,3);assert.equal(tree().archived,1);assert.equal(tree().favorite,1);
assert.equal(list({tab:'archived'}).items[0].alias,'Keep');
console.log('PASS independent unknowns, three promotions preserving notes, ID replacement denied, server/profile separation, restart');
lib.close();
