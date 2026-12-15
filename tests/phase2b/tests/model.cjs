'use strict';
const {PortalLibrary}=require('../../../apps/relay/portal-library');
const fs=require('node:fs'), assert=require('node:assert/strict'), {randomUUID}=require('node:crypto');
const base=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'catalogue-model-'));
const leases=new Map();
const open=()=>new PortalLibrary(base,h=>leases.get(h));
let db=open(), count=0;
const view=()=>db.view();
function edit(op){db.edit({...op,revision:view().revision});}
const common='0191a0bb-2023-7b34-832d-3b1a47ef8470';
const testUUID=randomUUID();
const hosts=[];
function bind(id,server,profile,node){
  edit({action:'bind',id,serverId:server,serverName:'Cluster '+server,profileId:profile,
    profileName:'Home '+profile,nodeId:node,projectId:'shared',projectName:'Demo'});
}
for (let j=0;j<3;j++) for (let k=0;k<2;k++) for (let n=0;n<2;n++){
  const hostId='lab'+j+'-node'+n+'-p'+k, agent=randomUUID();
  const host={hostId,codexHome:'/test/'+k};
  leases.set(hostId,agent);
  const id=db.heartbeat(host,agent);
  bind(id,'lab'+j,'p'+k,'node'+n);
  hosts.push({host,agent,id});
}
const stamp=Date.parse('2026-01-10T09:00:00Z');
function discover(h,sessionId,candidate,confirmed,live=false,extra={}){
 const s={sessionId,nativeThreadId:candidate,title:'same title',cwd:'/same',conversationKey:'same',
   source:live?'managed':'rollout',updatedAt:new Date(stamp+count++*1000).toISOString(),live,state:'running',
   threadEvidence:confirmed?'session_meta':'',writerActive:live,...extra};
 db.observe(h.host.hostId,s,s);
}
db.transaction(()=>{
 for (const h of hosts){
  discover(h,'shared-thread',common,true,true);
  discover(h,'unknown',testUUID,false);
  discover(h,'bad-uuid','not-a-uuid',true);
  for(let i=0;i<50;i++)discover(h,'session-'+i,randomUUID(),true);
 }
});
const t=performance.now();
const snapshot=view();
const first=db.poll();
const delta=db.poll(first.stamp);
assert(delta.origins.length===12&&!delta.items);
console.log('unchanged payload_bytes',Buffer.byteLength(JSON.stringify(delta)));
console.log('synthetic',count,'logical',snapshot.items.length,'view_ms',(performance.now()-t).toFixed(1),'json_bytes',Buffer.byteLength(JSON.stringify(snapshot)));
assert.equal(snapshot.origins.length,12);
assert.equal(snapshot.items.length,630);
assert.equal(snapshot.items.filter(g=>g.conflict).length,6);
assert.equal(snapshot.items.filter(g=>g.pending).length,24);
assert(snapshot.items.every((x,i,a)=>!i||x.updated<=a[i-1].updated));
assert.equal(new Set(snapshot.items.filter(g=>g.thread===common).map(g=>g.id)).size,6);
assert(!JSON.stringify(snapshot).includes('/test/'));
const target=snapshot.items.find(g=>g.conflict);
const targetId=target.id;
const read=()=>view().items.find(i=>i.id===targetId);
edit({action:'edit',id:targetId,projectId:'b',projectName:'Demo',alias:'Synthetic alias'});
edit({action:'favorite',id:targetId,value:true});
edit({action:'archived',id:targetId,value:true});
assert(read().running&&read().conflict&&read().archived&&read().favorite);
assert.equal(read().sources.length,2);
assert.equal(read().projectId,'b');
assert.equal(read().alias,'Synthetic alias');
assert.equal(view().items.filter(g=>g.favorite).length,1);
assert.throws(()=>db.edit({action:'favorite',id:targetId,value:false,revision:snapshot.revision}),e=>e.status===409);
assert.throws(()=>edit({action:'favorite',id:targetId,value:'true'}));
assert.throws(()=>edit({action:'edit',id:targetId,alias:'a'.repeat(101)}));
assert.throws(()=>edit({action:'archived',id:targetId,value:true,hostId:'wrong'}));
assert.throws(()=>edit({action:'start',id:targetId}));
assert.throws(()=>bind(hosts[0].id,'lab2','p0','node0'));
assert(read().archived);
const future=view().items.find(g=>!g.pending&&!g.running&&g.projectId==='shared');
const link=view().origins.find(o=>o.id===future.sources[0].origin);
edit({id:future.id,action:'favorite',value:true});
edit({action:'bind',id:link.id,serverId:link.serverId,serverName:'Cluster '+link.serverId,
 profileId:link.profileId,profileName:'Shared',nodeId:link.nodeId,projectId:'new-project',projectName:'New'});
assert.equal(view().items.find(g=>g.id===future.id).projectId,'new-project');
const pending=()=>view().items.filter(g=>g.pending&&g.serverId==='lab0'&&g.profileId==='p0'&&g.sources[0].candidate===testUUID);
assert.equal(pending().length,2);
edit({action:'favorite',id:pending()[0].id,value:true});
assert.throws(()=>edit({action:'confirm',id:pending()[0].sources[0].id,uuid:common}));
for(const row of pending())edit({action:'confirm',id:row.sources[0].id,uuid:testUUID});
assert.equal(pending().length,0);
assert(view().items.find(g=>g.thread===testUUID).favorite);
const [a,b]=target.sources.map(s=>hosts.find(h=>h.id===s.origin));
leases.delete(a.host.hostId);
assert(!read().conflict&&read().running);
const renewed=randomUUID();
db.heartbeat(a.host,renewed); leases.set(a.host.hostId,renewed);
assert(!read().conflict);
discover(a,'shared-thread',common,true,true,{writerActive:false});
assert(!read().conflict);
discover(a,'shared-thread',common,true,true);
assert(read().conflict);
db.release(b.host.hostId);
assert(!read().conflict);
db.heartbeat(b.host,b.agent);
assert(!read().conflict);
assert(db.poll(first.stamp).items);
const moved=db.heartbeat({...a.host,codexHome:'/test/different'},renewed);
assert.notEqual(moved,a.id);
discover(a,'shared-thread',common,true);
assert(!read().running);
assert.equal(read().sources.length,2);
assert(view().items.some(g=>g.pending&&g.sources[0].origin===moved));
db.close();db=open();
assert(read().archived&&read().favorite&&!read().running&&read().alias==='Synthetic alias'&&read().projectId==='b');
assert(view().origins.every(o=>!o.online));
edit({action:'archived',id:targetId,value:false});
assert(!read().archived);
db.close();
console.log('PASS isolation, multi-source, pending, ownership, transactions, restart; peak_KiB',process.resourceUsage().maxRSS);
