'use strict';
// Wire-level cases only. This is never a Sender acceptance result.
const {Chain,temporary}=require('./chain.cjs');
const {Lab,assert,reg,wire,policy,config,batch,randomUUID,wait}=require('../tests/lab.cjs');
const {fixture,badCases}=require('../../phase2b/contract/test-contract.cjs');
const fs=require('fs'),https=require('https'),{DatabaseSync}=require('node:sqlite');
const lab=new Lab(),pki=temporary(),chain=new Chain(lab,pki.files('gateway'));
const index={...policy,fingerprint:pki.fp('index'),projectIds:['demo-project','analysis','unclassified']};
const roles={index,node:{...index,hostId:'lab-node',nodeId:'g2',nodeOnly:true,fingerprint:pki.fp('node')},
 runtime:{...index,hostId:'lab-runtime',allowRuntime:true,fingerprint:pki.fp('runtime')}};
fs.writeFileSync(lab.config,JSON.stringify({...config(index),...config(roles.node),...config(roles.runtime),'lab-legacy':pki.fp('legacy')}));
function post(op,b,who='index',extra={},root='root'){
 const body=Buffer.from(JSON.stringify(b));
 return new Promise((ok,no)=>{
   const r=https.request({hostname:'127.0.0.1',port:19443,minVersion:'TLSv1.3',rejectUnauthorized:true,
     ca:fs.readFileSync(pki.file(root)),...(who?{cert:fs.readFileSync(pki.file(who)),key:fs.readFileSync(pki.file(who,'key'))}:{}),
     path:op.startsWith('/')?op:wire.prefix+op,method:'POST',agent:false,
     headers:{host:'127.0.0.1','content-type':'application/json','content-length':body.length,...extra}},
     res=>{
       const chunks=[];
       res.on('error',no);
       res.on('data',c=>chunks.push(c));
       res.on('end',()=>{
         try{
           const bytes=Buffer.concat(chunks);
           const result=JSON.parse(bytes);
           // H3 and unknown certificates may fail before the v1 dispatcher.
           if(result.ok || result.code){
             assert.equal(res.headers['content-length'],String(bytes.length));
             assert.equal(res.headers['transfer-encoding'],undefined);
             assert.equal(res.headers['content-encoding'],undefined);
             assert.equal(res.headers['cache-control'],'no-store');
             assert.equal(res.rawHeaders.filter((k,i)=>i%2===0&&k.toLowerCase()==='content-length').length,1);
           }
           ok({status:res.statusCode,...result});
         }catch(e){no(e);}
       });
     });
   r.on('error',no);r.setTimeout(15000,()=>r.destroy(Error('timeout')));r.end(body);
 });
}
function db(){
 const sql=new DatabaseSync(lab.dir+'/portal-library.sqlite',{readOnly:true});
 try{return sql.prepare("SELECT count(*) sources,max(lastObservedAt) observed,sum(presence='not_seen') missing FROM meta_observation").get();}
 finally{sql.close();}
}
async function run(){
 await lab.start();await chain.start();
 await assert.rejects(post('register',reg,null));
 await assert.rejects(post('register',reg,'index',{},'other'));
 await chain.stop();chain.files=pki.files('wrongIP');await chain.start();
 await assert.rejects(post('register',reg),e=>e.code==='ERR_TLS_CERT_ALTNAME_INVALID');
 await chain.stop();chain.files=pki.files('gateway');await chain.start();
 for(const id of ['legacy','impostor'])assert.equal((await post('register',reg,id)).status,403);
 for(const url of ['/api/agent/register','/api/agent/commands','/api/sessions/start','/api/sessions/resume','/api/library'])assert.equal((await post(url,reg)).status,403);
 assert.equal((await post('register',reg,'index',{'user-agent':'extra'})).status,403);
 for(const [where,k,val] of badCases){
   const action=where==='row'?'events':where;
   const b=fixture((action==='events'?'full-1':action)+'.request');
   (where==='row'?b.sessions[1]:b)[k]=val;
   assert([400,403,422].includes((await post(action,b)).status));
   await assert.rejects(lab.send(action,b,index),/HTTP (400|403|422)/);
 }
 assert.throws(()=>wire.reply('register',200,{...fixture('register.response'),capabilities:['unknown']}));
 console.log('PASS protocol only: TLS CA SAN missing cert fingerprint, H3 and command isolation, 45 mutations twice, unknown capability');
 const register=async(b=reg,who='index')=>{const r=await post('register',b,who);assert.equal(r.status,200);return r;};
 await register();
 const heartbeat=await post('heartbeat',reg);assert.equal(heartbeat.nextSeq,1);
 assert.equal((await post('register',{...reg,agentInstanceId:randomUUID()})).code,'INSTANCE_BUSY');
 const first=batch(1,100,'full',false),second=batch(2,1);
 const bad=structuredClone(first);
 bad.sessions[99].title='SYNTH_PRIVATE_TITLE';
 assert.equal((await post('events',bad)).status,400);assert.equal(db().sources,0);
 const incoming=chain.leaks;assert(incoming===1);
 const marker=()=>chain.leaks===incoming;
 assert.equal((await post('events',second)).code,'OUT_OF_ORDER');
 const runtime=structuredClone(second);
 Object.assign(runtime.sessions[0],{runtimeStatus:'running',writerActive:true,runtimeEvidence:'local_runner',evidenceAt:runtime.sessions[0].observedAt});
 for(const fields of [{},{runtimeStatus:'stopped',writerActive:false}]){
   Object.assign(runtime.sessions[0],fields);
   assert.equal((await post('events',runtime)).status,403);
   await assert.rejects(lab.send('events',runtime,index),/HTTP 403/);
 }
 const nb={...reg,hostId:roles.node.hostId,nodeId:roles.node.nodeId};
 await register(nb,'node');assert.equal((await post('heartbeat',nb,'node')).status,200);
 const empty={...first,...nb,final:true,sessions:[]};
 assert.equal((await post('events',empty,'node')).status,403);
 await assert.rejects(lab.send('events',empty,roles.node),/HTTP 403/);
 console.log('PASS node-only, runtime default deny both layers, illegal row rejected before page, marker intentionally injected at ingress');
 await chain.fault('lost');
 await assert.rejects(post('events',first));
 const committed=db();assert.equal(committed.sources,100);
 const h=await post('heartbeat',reg);assert.equal(h.openScan.nextPage,2);assert(!h.fullComplete);
 await chain.stop();await chain.start();
 assert((await post('events',first)).duplicate);
 assert.deepEqual(db(),committed);
 assert.equal((await post('events',{...first,batchId:randomUUID()})).code,'BATCH_CONFLICT');
 assert.equal((await post('events',{...second,batchId:first.batchId})).code,'BATCH_CONFLICT');
 await lab.stop();assert.equal((await post('events',second)).status,503);
 await lab.start();
 assert.equal((await post('heartbeat',reg)).code,'REGISTER_REQUIRED');
 const reset={...reg,agentInstanceId:randomUUID()};
 const r=await register(reset);assert.equal(r.openScan.nextPage,2);
 assert((await post('events',{...first,...reset})).duplicate);
 assert.deepEqual(db(),committed);
 const ack=await post('events',{...second,...reset});assert(ack.fullComplete&&ack.nextSeq===3);
 assert.equal(db().sources,101);
 const page=await lab.api(),id=page.items[0].id;
 await lab.api({},{id,action:'favorite',value:true,revision:page.revision});
 assert.equal((await lab.api({view:'tree'})).counts.total,101);
 const full={...batch(3,100,'delta',false),...reset,sync:'full',sessions:first.sessions};
 const finish={...full,page:2,seq:4,final:true,sessions:second.sessions,batchId:randomUUID()};
 assert.equal((await post('events',full)).status,200);
 assert.equal(db().missing,0);
 assert.equal((await post('events',finish)).status,200);
 assert.equal(db().sources,101);assert.equal((await lab.api({tab:'favorite'})).items[0].id,id);
 const large={...batch(5,100,'delta'),...reset,sessions:[...first.sessions,...second.sessions]};
 assert.equal((await post('events',large)).status,413);
 for(let k=0;k<2;k++){
   const part={...large,seq:5+k,batchId:randomUUID(),page:1+k,final:k===1,sessions:k?second.sessions:first.sessions};
   assert.equal((await post('events',part)).status,200);
 }
 assert.equal((await post('release',reset)).status,200);
 assert(!(await lab.api()).origins.some(o=>o.online));
 await lab.stop();await lab.start();
 assert.equal((await lab.api({view:'tree'})).counts.total,101);
 assert.equal((await lab.api({tab:'favorite'})).items[0].id,id);
 chain.inspect(fs.readFileSync(lab.dir+'/portal-library.sqlite'));
 assert(marker());
 assert(chain.calls.every(r=>r.tls==='TLSv1.3'));
 console.log('PASS wire-level 100+1, committed ACK loss, gateway/relay restart, 503, busy, replay, out-of-order, conflicts, 413 manual split, full replay, user note, release, no marker downstream');
 console.log('PASS fixed Content-Length on v1 success and standard errors over mTLS');
}
run().catch(e=>{console.error('FAIL',e.name,e.code||'',e.stack?.split('\n').filter(s=>s.includes('protocol.cjs:')).slice(-2));process.exitCode=1;}).finally(()=>chain.close());
