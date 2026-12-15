'use strict';
const fs=require('node:fs'), {spawn}=require('node:child_process'), {once}=require('node:events');
const {randomUUID}=require('node:crypto');
const {setTimeout:wait}=require('node:timers/promises');
const assert=require('node:assert/strict');
const path=require('node:path');
const root=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'library-http-'));
const base='http://127.0.0.1:18787';
let relay,auth,other;
const hostId='lab-n1-demo-project',agentInstanceId=randomUUID();
let cred;
async function start(original=false){
  relay=spawn(process.execPath,['--max-old-space-size=128','apps/relay/server.js'],{
    cwd:original?path.resolve(process.env.BOOTSTRAP_TREE):path.resolve(__dirname,'../../..'),stdio:'ignore',
    env:{PATH:process.env.PATH,HOME:root,PORT:'18787',RELAY_STATE_ROOT:root,RELAY_LOCAL_AGENT_WATCHDOG_ENABLED:'false',RELAY_LOCAL_AGENT_START_ENABLED:'false',RELAY_AUTH_COOKIE_SECURE:'true'}});
  for(let i=0;i<120;i++){
    await wait(150);
    assert.equal(relay.exitCode,null,'test relay exited');
    try {if((await fetch(base+'/health')).ok) break;}catch{}
  }
  auth={Authorization:'Bearer '+fs.readFileSync(path.join(root,'relay-auth-token.txt'),'utf8').trim()};
}
async function stop(){
  if (relay&&relay.exitCode==null) {const p=once(relay,'exit');relay.kill('SIGTERM');await p;}
}
async function request(route,body,headers=auth,status=200){
 const r=await fetch(base+route,{headers:{'Content-Type':'application/json','X-Portal-Library':'1',...headers},
   method:body?'POST':'GET',body:body?JSON.stringify(body):undefined});
 assert.equal(r.status,status,'unexpected status '+r.status+' '+route.split('?')[0]);
 return r.json();
}
const list=(h=auth)=>request('/api/library',null,h);
async function register(){
 const reg={hostId,agentInstanceId,codexHome:'/synthetic/one',label:'Synthetic'};
 const r=await request('/api/agent/register',reg);
 cred={...auth,'x-remote-codex-agent-instance':agentInstanceId,'x-remote-codex-agent-lease':r.agentLeaseId};
 await request('/api/agent/heartbeat',{...reg,agentLeaseId:r.agentLeaseId},cred);
}
const post=(op,revision,h=auth,status=200)=>request('/api/library',{...op,revision},h,status);
async function test(){
 await start();
 await request('/api/library',null,{},401);
 await request('/api/library',{action:'bind'},{},401);
 await request('/api/library',{action:'bind'},{...auth,Origin:'https://untrusted.invalid'},403);
 await request('/api/library',{action:'bind'},{...auth,'X-Portal-Library':''},403);
 const password=randomUUID()+randomUUID();
 const setup=await fetch(base+'/api/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'testonly',password,confirmPassword:password})});
 assert.equal(setup.status,200);
 other={cookie:setup.headers.get('set-cookie').split(';')[0]};
 assert.equal((await list(other)).items.length,0);
 await register();
 const uuids=Array.from({length:5},()=>randomUUID());
 const sessions=uuids.map((id,i)=>({sessionId:id,nativeThreadId:id,threadEvidence:i===0?'session_meta':undefined,
   title:'Synthetic '+i+' title',updatedAt:new Date().toISOString(),source:'rollout',live:false}));
 await request('/api/agent/events',{event:{type:'session.discovery',hostId,sessions}},cred);
 let v=await list();
 assert.equal(v.items.length,5);assert(v.items.every(s=>s.pending));assert.equal(v.origins.length,1);
 const binding={action:'bind',id:v.origins[0].id,serverId:'test-lab',serverName:'Test Lab',profileId:'home-a',profileName:'Azure',projectId:'demo-project',projectName:'Demo',nodeId:'node-one'};
 await post(binding,v.revision);
 v=await list(other);
 assert.equal(v.items.filter(s=>s.pending).length,4);
 const delta=await list({...other,'X-Library-Snapshot':v.stamp});
 assert(delta.origins.length===1&&!delta.items);
 const target=v.items.find(g=>!g.pending), id=target.id;
 await post({action:'favorite',id,value:true},v.revision,other);
 await post({action:'archived',id,value:true},v.revision,auth,409);
 await post({action:'archived',id,value:true},(await list()).revision);
 await post({action:'edit',id,alias:'Personal',projectId:'other',projectName:'Other'},(await list()).revision,other);
 const read=async h=>(await list(h)).items.find(x=>x.id===id);
 assert.deepEqual(await read(auth),await read(other));
 assert((await read(auth)).archived);
 await post({action:'stop',id},(await list()).revision,other,400);
 const cmds=await request('/api/agent/commands?hostId='+hostId,null,cred);
 assert.equal(cmds.commands.length,0);
 await stop();await start();
 assert((await read(other)).archived&&!(await read(other)).running);
 assert.equal((await read(auth)).projectId,'other');
 assert.equal((await read(auth)).alias,'Personal');
 await register();
 assert.equal((await list()).items.length,5);
 console.log('PASS HTTP auth, origin, real test registration/heartbeat/event handling, cookie + second client, stale edit, zero queued commands, restart');
 await stop();
 // Only a generated, stopped test Relay can be seeded. Never inspect the live state directory.
 assert(root.startsWith(path.join(require('node:os').tmpdir(),'library-http-'))&&relay.exitCode!==null);
 const {PortalLibrary}=require('../../../apps/relay/portal-library');
 const db=new PortalLibrary(root,()=>null);
 for(let i=0;i<12;i++){
   const j=Math.floor(i/4), k=Math.floor(i/2)%2;
   const h='lab-'+i;
   const origin=db.heartbeat({hostId:h,codexHome:'/tmp/home-'+k},randomUUID());
   db.edit({action:'bind',revision:db.view().revision,id:origin,serverId:'site'+j,serverName:'Cluster '+j,profileId:'p'+k,profileName:'Profile '+k,nodeId:'g'+i%2,projectId:'demo-project',projectName:'Demo'});
   db.transaction(()=>{for(let n=0;n<50;n++){
     const sid=randomUUID();
     const s={sessionId:sid,title:'Research '+i+' · '+n,nativeThreadId:sid,threadEvidence:'session_meta',updatedAt:new Date(1700000000000+i*100+n).toISOString()};
     db.observe(h,s,s);
   }});
 }
 db.close();
 await start();await register();
 const full=await list(other);
 assert.equal(full.items.length,605);
 const sample=full.items.at(-1);
 await post({id:sample.id,action:'favorite',value:true},full.revision);
 assert((await list(other)).items.at(-1).favorite);
 await post({id:sample.id,action:'favorite',value:false},full.revision+1,other);
 assert(!(await list(auth)).items.at(-1).favorite);
 console.log('PASS 605 HTTP sessions read after restart, two clients share favourites');
 // One shared V1 thread displayed under two distinct project memberships.
 await stop();
 const md=new PortalLibrary(root,()=>null);
 const {fixture,policy}=require('../contract/test-contract.cjs');
 const sampleV1=fixture('full-1.request').sessions[0];
 for(const [index,projectId] of ['demo-project','zz-group'].entries()){
   const identity={hostId:'demo-n'+index,nodeId:'node-'+index,serverId:'site0',profileId:'p0'};
   const p={...policy,...identity,projectIds:['demo-project','zz-group']};
   const b={...fixture('register.request'),...identity,agentInstanceId:randomUUID()};
   md.metadata.ingest('register',b,p);
   md.metadata.ingest('events',{...fixture('full-1.request'),...b,final:true,
     sessions:[{...sampleV1,sessionId:randomUUID(),projectId}]},p);
 }
 md.close(); await start();
 const fresh=await list(other);
 assert.equal(fresh.items.length,606);
 const group=fresh.items.find(r=>r.thread===sampleV1.nativeThreadId);
 assert(group && group.sources.length===2 && !group.writerConflict && group.writerActive===null);
 assert.equal(fresh.origins.filter(o=>o.metadataOnly).length,2);
 if(process.env.BROWSER) await require('./ui.cjs')({root,base,other,thread:group.thread});
 const before=(await list(other)).items.length;
 await stop();
 const digest=()=>require('node:crypto').createHash('sha256').update(fs.readFileSync(path.join(root,'portal-library.sqlite'))).digest('hex');
 const oldHash=digest();
 await start(true);
 assert((await request('/api/hosts',null,other)).hosts);
 await request('/api/library',null,other,404);
 await stop();assert.equal(digest(),oldHash);
 await start();assert.equal((await list(other)).items.length,before);
 console.log('PASS isolated rollback into original Relay and reactivation, same cookie and metadata');
}
test().catch(e=>{
 console.error('FAIL',e.name,e.code||'',String(e.message).slice(0,105),String(e.stack).split('\n').filter(l=>l.includes('/tests/')).slice(-3));
 process.exitCode=1;
}).finally(stop);
