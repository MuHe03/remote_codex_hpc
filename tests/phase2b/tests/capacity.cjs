'use strict';
// Run once per size under the r1 heap ceiling. Synthetic and private only.
const fs=require('node:fs'),assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {PortalLibrary}=require('../../../apps/relay/portal-library');
const {fixture,policy,clock}=require('../contract/test-contract.cjs');
const wire=require('../../../cloud/metadata-v1.cjs');
const n=Number(process.argv[2]);
assert([1000,5000,10000].includes(n));
const root=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'catalogue-capacity-'));
const bytes=()=>fs.statSync(root+'/portal-library.sqlite').size;
const db=new PortalLibrary(root,()=>null,()=>clock);
const reg=fixture('register.request');
db.metadata.ingest('register',reg,policy);
const scanId=randomUUID();
let max=0,high=0;
let start=performance.now();
for(let i=0;i<n;i+=100){
 const page=i/100+1;
 const b={...reg,scanId,batchId:randomUUID(),sync:'full',seq:page,page,final:i+100>=n,type:'session.discovery',
 sessions:Array.from({length:100},(_,j)=>({...fixtureRow(),sessionId:randomUUID(),nativeThreadId:randomUUID(),
    observedAt:new Date(clock-(i+j)).toISOString()}))};
 const enc=Buffer.from(JSON.stringify(b));
 max=Math.max(max,enc.length);
 const t=performance.now();
 const data=wire.validate('events',wire.parse(enc),policy,clock);
 const resp=db.metadata.ingest('events',data,policy);
 assert.equal(resp.ackSeq,page);
 high=Math.max(high,performance.now()-t);
}
function fixtureRow(){return {projectId:'demo-project',threadEvidence:'session_meta',createdAt:'2026-01-01T00:00:00.000Z',
  createdSource:'session_meta',lastActivityAt:'2026-12-01T00:00:00.000Z',activitySource:'event'};}
const ingestMs=performance.now()-start;
start=performance.now();
const first=db.poll();assert.equal(first.items.length,n);
const response=Buffer.byteLength(JSON.stringify(first));
const pollMs=performance.now()-start;
start=performance.now();
const repeat=db.poll(first.stamp);assert(!repeat.items);
const deltaMs=performance.now()-start;
start=performance.now();
db.edit({action:'archived',value:true,id:first.items[0].id,revision:first.revision});
const editMs=performance.now()-start;
const mb=b=>+(b/1048576).toFixed(2);
console.log(JSON.stringify({n,pages:n/100,ingestMs:Math.round(ingestMs),maxPageMs:Math.round(high),
 fullPollMs:Math.round(pollMs),unchangedPollMs:Math.round(deltaMs),editMs:Math.round(editMs),
 databaseMiB:mb(bytes()),fullMiB:mb(response),deltaBytes:Buffer.byteLength(JSON.stringify(repeat)),
 largestBatchBytes:max,peakRSSMiB:mb(process.resourceUsage().maxRSS*1024),heapMiB:mb(process.memoryUsage().heapUsed)}));
db.close();
