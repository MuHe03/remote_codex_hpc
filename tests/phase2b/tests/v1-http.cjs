'use strict';
// Use only inside the synthetic, loopback-only test unit created by the VM owner.
const fs=require('node:fs'),{spawn,execFileSync}=require('node:child_process');
const {once}=require('node:events'),{setTimeout:wait}=require('node:timers/promises');
const path=require('node:path'),assert=require('node:assert/strict');
const {randomUUID,X509Certificate}=require('node:crypto');
const http=require('node:http'),https=require('node:https');
const {badCases,fixture}=require('../contract/test-contract.cjs');
const m=require('../../../cloud/metadata-v1.cjs');
const {createGateway,loadPins}=require('../../../cloud/agent-gateway.cjs');
assert.deepEqual(execFileSync('ip',['-o','link','show'],{encoding:'utf8'}).trim().split('\n').map(l=>l.split(':')[1].trim()),['lo']);
const dir=fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'test-metadata-api-'));
const get=f=>fs.readFileSync(f);
const fingerprint=id=>new X509Certificate(get(id+'.crt')).fingerprint256.replaceAll(':','').toLowerCase();
const client='lab-g3-cir',old='lab-g1-cir',fp=fingerprint(client),policy=fixture('policy');
const reg=fixture('register.request');
policy[reg.hostId].fingerprint=fp;
policy[reg.hostId].allowRuntime=true; // This legacy test replays the runner delta fixture.
policy[old]=fingerprint(old);
const pins=loadPins(JSON.stringify(policy));
fs.writeFileSync(dir+'/pins.json',JSON.stringify(policy));
let secret,relay,gateway,port,mock,badGateway;
const bind=s=>new Promise((ok,bad)=>{s.once('error',bad);s.listen(0,'127.0.0.1',()=>ok(s.address().port));});
const gw=upstreamPort=>createGateway({cert:get('gateway.crt'),key:get('gateway.key'),ca:get('link-root.crt'),pins,token:secret,upstreamPort});
const v=m.prefix;
async function start(){
 relay=spawn(process.execPath,['--max-old-space-size=384','apps/relay/server.js'],{
  cwd:path.resolve(__dirname,'../../..'),stdio:'ignore',env:{
    PATH:process.env.PATH,HOME:dir,PORT:'8787',RELAY_STATE_ROOT:dir,
    RELAY_METADATA_POLICY_FILE:dir+'/pins.json',RELAY_LOCAL_AGENT_WATCHDOG_ENABLED:'false',
    RELAY_LOCAL_AGENT_START_ENABLED:'false',RELAY_AUTH_COOKIE_SECURE:'true'}});
 for(let i=0;i<120;i++){
   await wait(120);
   assert.equal(relay.exitCode,null);
   try {if((await fetch('http://127.0.0.1:8787/health')).ok)break;}catch{}
 }
 secret=get(dir+'/relay-auth-token.txt').toString().trim();
 gateway=gw(8787);
 port=await bind(gateway);
}
function send(layer,target,obj,extra={},id=client,method='POST',listen=port){
 const bytes=Buffer.from(obj===null?'':typeof obj==='string'?obj:JSON.stringify(obj));
 const tls=layer==='gateway';
 const headers={'host':tls?'127.0.0.1':'127.0.0.1:8787','content-type':'application/json','content-length':bytes.length,
   ...(layer==='relay'?{'x-metadata-pin':fp,'x-metadata-proof':m.proof(secret,fp,target,bytes)}:{}),
   ...(layer==='legacy'?{authorization:'Bearer '+secret}:{}),...extra};
 return new Promise((resolve,reject)=>{
  const r=(tls?https:http).request({host:'127.0.0.1',port:tls?listen:8787,agent:false,path:target,method,headers,
    ...(tls?{ca:get('link-root.crt'),...(id?{cert:get(id+'.crt'),key:get(id+'.key')}:{})}:{})},res=>{
      const chunks=[];res.on('data',c=>chunks.push(c));
      res.on('end',()=>{try{resolve({status:res.statusCode,data:JSON.parse(Buffer.concat(chunks))});}catch{reject(Error('non-JSON'));}});
    });
  r.setTimeout(7000,()=>r.destroy(Error('timed out')));
  r.on('error',reject);r.end(bytes);
 });
}
function denied(r,code){
 assert.equal(r.status,({INVALID:400,DENIED:403,PROTOCOL:422,TOO_LARGE:413,MEDIA:415,UNAVAILABLE:503}[code]||409));
 assert(r.data.ok===false&&r.data.code===code&&Object.keys(r.data).length===2);
}
function* invalidBodies(){
 for(const [where,k,val] of badCases){
    const action=where==='row'?'events':where;
    const b=fixture((action==='events'?'full-1':action)+'.request');
    (where==='row'?b.sessions[1]:b)[k]=val;
    let expected;
    try{m.validate(action,b,pins.get(fp));}catch(e){expected=e.code;}
    assert(expected);
    yield [action,b,expected];
 }
}
async function test(){
 await start();
 if(process.argv[2]==='--capacity'){
   return capacity(Number(process.argv[3]));
 }
 await assert.rejects(send('gateway',v+'register',reg,{},null));
 assert.equal((await send('gateway',v+'register',reg,{},old)).status,403);
 assert.equal((await send('anon','/api/library',null,{},null,'GET')).status,401);
 denied(await send('anon',v+'register',reg),'DENIED');
 denied(await send('relay',v+'register',reg,{'x-metadata-proof':'0'.repeat(64)}),'DENIED');
 denied(await send('relay',v+'register',reg,{'x-metadata-pin':fingerprint(old)}),'DENIED');
 const poll=await send('legacy','/api/agent/commands?hostId='+reg.hostId,null,{},null,'GET');
 assert.equal(poll.data.code,'DENIED');
 const getList=async()=> (await send('legacy','/api/library',null,{},null,'GET')).data;
 for(const layer of ['gateway','relay']){
  denied(await send(layer,v+'heartbeat',reg),'REGISTER_REQUIRED');
  for(const [action,b,expected] of invalidBodies())denied(await send(layer,v+action,b),expected);
  denied(await send(layer,v+'register',reg,{host:'192.0.2.2'}),'DENIED');
  for(const header of ['user-agent','authorization','x-remote-codex-agent-lease','cookie','x-debug','x-assistant-cursor']){
    denied(await send(layer,v+'register',reg,{[header]:'synthetic'}),'DENIED');
  }
  denied(await send(layer,v+'register',reg,{'content-type':'text/plain'}),'MEDIA');
  denied(await send(layer,v+'register','{"version":1,'+JSON.stringify(reg).slice(1)),'INVALID');
  denied(await send(layer,v+'register',{...reg,mode:undefined}),'PROTOCOL');
  const page=fixture('full-1.request');
  page.sessions=Array(101).fill(page.sessions[0]);
  denied(await send(layer,v+'events',page),'TOO_LARGE');
  for(const url of ['/',v+'register?x=1',v+'commands',v+'watch',v+'logs','/api/library','/api/auth/setup',
    '/api/agent/register','/api/agent/release','/api/agent/heartbeat','/api/agent/events',
    '/api/sessions/start','/api/sessions/resume','/api/sessions/stop','/api/sessions/input','/api/hosts/test/sessions/start']){
      denied(await send(layer,url,reg),'DENIED');
  }
  denied(await send(layer,'/api/agent/commands?hostId='+reg.hostId,null,{},client,'GET'),'DENIED');
 }
 for(const op of ['register','release','heartbeat','events']){
   const body=op==='events'?{events:[{type:'session.transcript',hostId:reg.hostId}]}:{hostId:reg.hostId};
   denied(await send('legacy','/api/agent/'+op,body),'DENIED');
 }
 assert.equal((await getList()).origins.length,0);
 for(const name of ['register','full-1','heartbeat','full-2','delta','release']){
    const op=['register','heartbeat','release'].includes(name)?name:'events';
    const b=fixture(name+'.request');
    const r=await send('gateway',v+op,b);
    assert.equal(r.status,200,name+' status '+r.status);
    assert.deepEqual(m.reply(op,r.status,r.data),fixture(name+'.response'));
    if(name==='register')denied(await send('gateway',v+op,{...b,agentInstanceId:randomUUID()}),'INSTANCE_BUSY');
    if(name==='full-1'){
      const echoed=await send('relay',v+op,b);
      assert(echoed.data.duplicate);
      const list=await getList();
      assert.equal(list.items.length,2);
      assert(list.origins[0].metadataOnly && list.origins[0].online);
      assert(list.items.every(i=>i.writerActive===null&&i.runtimeStatus==='unknown'));
      assert(!JSON.stringify(list).includes('synthetic'));
    }
 }
 const offline=await getList();
 assert.equal(offline.items.length,2);
 assert(!offline.origins[0].online);
 const legacy={hostId:old,agentInstanceId:randomUUID(),codexHome:'/synthetic/empty',label:'Synthetic'};
 const s=await send('gateway','/api/agent/register',legacy,{},old);
 assert(s.status===200&&s.data.agentLeaseId);
 const lease={'x-remote-codex-agent-instance':legacy.agentInstanceId,'x-remote-codex-agent-lease':s.data.agentLeaseId};
 const h=await send('gateway','/api/agent/heartbeat',{...legacy,agentLeaseId:s.data.agentLeaseId},lease,old);
 assert.equal(h.status,200);
 assert.equal((await getList()).origins.length,2);
 let count=0;
 mock=http.createServer((req,res)=>{
    count++;req.resume();assert(!req.headers.authorization);
    res.end(JSON.stringify({...fixture('register.response'),commands:[{payload:'synthetic'}]}));
 });
 badGateway=gw(await bind(mock));
 const badPort=await bind(badGateway);
 for(const [action,b,expected] of invalidBodies()){
    denied(await send('gateway',v+action,b,{},client,'POST',badPort),expected);
 }
 assert.equal(count,0);
 denied(await send('gateway',v+'register',{...reg,title:'synthetic'},{},client,'POST',badPort),'INVALID');
 assert.equal(count,0);
 denied(await send('gateway',v+'register',reg,{},client,'POST',badPort),'UNAVAILABLE');
 assert.equal(count,1);
 console.log('PASS V1 mTLS to test Relay, 45 schema rejections per layer, headers, mode isolation, no-cert, execution denied, fixed errors, H3 empty register/heartbeat, response allowlist');
}
test().catch(e=>{
 console.error('Failure',e.name,e.code||'-',e.stack?.split('\n').filter(x=>x.includes('v1-http.cjs:')).join(' '));
 process.exitCode=1;
}).finally(async()=>{
 for(const s of [gateway,mock,badGateway]){s?.close();s?.closeAllConnections();}
 if(relay&&relay.exitCode===null){const done=once(relay,'exit');relay.kill('SIGTERM');await done;}
});

async function capacity(n){
 assert([1000,5000,10000].includes(n));
 const peak=()=>Number(fs.readFileSync('/proc/'+relay.pid+'/status','utf8').match(/VmHWM:\s+(\d+)/)[1]);
 const base=peak();
 const scanId=randomUUID();
 const clock=performance.now.bind(performance);
 const row=fixture('full-1.request').sessions[0];
 const common=fixture('full-1.request');
 assert.equal((await send('gateway',v+'register',reg)).status,200);
 const start=clock();
 let high=0;
 for(let seq=1;seq<=n/100;seq++){
    const body={...common,seq,page:seq,scanId,batchId:randomUUID(),final:seq===n/100,
      sessions:Array.from({length:100},()=>({...row,sessionId:randomUUID(),nativeThreadId:randomUUID()}))};
    const t=clock();
    const r=await send('gateway',v+'events',body);
    assert(r.status===200 && r.data.ackSeq===seq && !r.data.duplicate);
    high=Math.max(high,clock()-t);
 }
 const imported=clock();
 const bulkPeak=peak();
 const res=await fetch('http://127.0.0.1:8787/api/library',{headers:{authorization:'Bearer '+secret}});
 assert.equal(res.status,200);
 let size=0,tail='',count=0,partial='';
 for await(const chunk of res.body){
   size+=chunk.length;
   const segment=partial+Buffer.from(chunk).toString();
   const fields=segment.split('"sessionId":');
   count+=fields.length-1;
   partial=fields.at(-1).slice(-16);
   tail=segment.slice(-180);
 }
 assert.equal(count,n);
 const stamp=tail.match(/"stamp":"([a-f0-9]{64})"/)[1];
 const full=clock();
 const delta=await send('legacy','/api/library',null,{'x-library-snapshot':stamp},null,'GET');
 assert(delta.status===200 && !delta.data.items && delta.data.stamp===stamp);
 const done=clock();
 const mib=k=>+(k/1024).toFixed(2);
 console.log('HTTP_CAPACITY '+JSON.stringify({n,pages:n/100,ingestMs:Math.round(imported-start),
   maxPageMs:Math.round(high),fullPollMs:Math.round(full-imported),fullMiB:mib(size/1024),
   unchangedPollMs:+(done-full).toFixed(2),relayBaselineHwmMiB:mib(base),relayIngestHwmMiB:mib(bulkPeak),
   relayPeakRSSMiB:mib(peak()),gatewayClientPeakRSSMiB:mib(process.resourceUsage().maxRSS)}));
}
