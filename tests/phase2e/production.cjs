'use strict';
// The real release and Portal run in an isolated Linux network namespace.
const {guard,reg,policy,wire,batch,wait,assert,randomUUID}=require('../phase2c/tests/lab.cjs');
guard();
const fs=require('node:fs'),https=require('node:https');
const {execFileSync,spawn}=require('node:child_process');
const {once}=require('node:events');
const {randomBytes,X509Certificate}=require('node:crypto');
const {resolve}=require('node:path');
const root=resolve(process.env.CANDIDATE||'.');
const pc=require(root+'/production/policy.cjs');
const {createGateway}=require(root+'/cloud/agent-gateway.cjs');
const temp=fs.mkdtempSync('/tmp/production-check-');
const dir=n=>temp+'/'+n;
const read=pc.fromDirectory(temp);
const save=(name,data)=>fs.writeFileSync(dir(name),data,{mode:0o600});
const origin='https://10.0.0.1',ip='192.0.2.49',legacy='reference-h3',index=reg.hostId,node='demo-g2-home';
const openssl=(...args)=>execFileSync('openssl',args,{cwd:temp,stdio:'ignore',timeout:20000});
const args=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1'];
const leaf=name=>new X509Certificate(read(name+'.crt'));
const fp=name=>pc.hash(leaf(name).raw);
const log=[];
function issue() {
  for(const [name,cn] of [['link-root','Codex Relay link-root'],['foreign','Synthetic Test Root']])
    openssl('req','-x509',...args,'-keyout',name+'.key','-out',name+'.crt','-subj','/CN='+cn,
      '-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign');
  for(const name of ['gateway',legacy,index,node,'lab-index-01','unexpected']) {
    const ca=name==='lab-index-01'?'foreign':'link-root';
    const server=name==='gateway';
    save('ext','basicConstraints=critical,CA:FALSE\nextendedKeyUsage='+(server?'serverAuth':'clientAuth')+
      '\nsubjectAltName='+(server?'IP:'+ip:'URI:urn:codex-host:'+name)+'\n');
    openssl('req','-new',...args.slice(0,-2),'-keyout',name+'.key','-out','request.csr','-subj','/CN='+name);
    openssl('x509','-req','-in','request.csr','-CA',ca+'.crt','-CAkey',ca+'.key','-set_serial',
      '0x'+randomBytes(16).toString('hex'),'-days','1','-extfile','ext','-out',name+'.crt');
  }
  const {hostId,...base}=policy;
  const meta=Object.fromEntries([index,node].map((id,i)=>[id,{...base,nodeId:'g'+(i+1),
    projectIds:[...base.projectIds,'unclassified'],nodeOnly:!!i,allowRuntime:false,fingerprint:fp(id)}]));
  save('hosts.json',JSON.stringify({[legacy]:fp(legacy)}));
  save('metadata.json',JSON.stringify(meta));
  save('metadata.key',randomBytes(32));
  const config={version:1,rootSha256:fp('link-root'),portalOrigin:origin,
    legacySha256:pc.hash(read('hosts.json')),metadataSha256:pc.hash(read('metadata.json'))};
  save('production.json',JSON.stringify(config));
  const candidate=pc.load(read);
  pc.checkServer(candidate,read('gateway.crt'),ip);
  assert.throws(()=>pc.checkServer(candidate,read('gateway.crt'),'192.0.2.50'));
  function replace(mapping) {
    return n=>mapping[n]||read(n);
  }
  assert.throws(()=>pc.load(replace({'link-root.crt':read('foreign.crt'),
    'production.json':Buffer.from(JSON.stringify({...config,rootSha256:fp('foreign')}))})));
  for(const change of [{fingerprint:fp(legacy)},{allowRuntime:true},{serverId:'lab-synthetic'},{nodeOnly:undefined}]) {
    const bytes=Buffer.from(JSON.stringify({...meta,[index]:{...meta[index],...change}}));
    assert.throws(()=>pc.load(replace({'metadata.json':bytes,'production.json':Buffer.from(JSON.stringify(
      {...config,metadataSha256:pc.hash(bytes)}))})));
  }
  assert.throws(()=>pc.load(replace({'metadata.json':Buffer.from('{}')})));
  const none=Buffer.from('{}');
  assert.equal(pc.load(replace({'metadata.json':none,'production.json':Buffer.from(JSON.stringify(
    {...config,metadataSha256:pc.hash(none)}))})).pins.size,1);
  return candidate;
}
let relay,gw,port;
const url='http://127.0.0.1:8787';
async function start(prod) {
  relay=spawn(process.execPath,[prod?'production/entry.cjs':'apps/relay/server.js',...(prod?['relay']:[])],
    {cwd:root,env:{HOME:temp,PATH:process.env.PATH,NODE_NO_WARNINGS:'1',PORT:'8787',
    RELAY_STATE_ROOT:temp,RELAY_LOCAL_AGENT_START_ENABLED:'false',RELAY_LOCAL_AGENT_WATCHDOG_ENABLED:'false',
    RELAY_AUTH_COOKIE_SECURE:'true',RELAY_CATALOG_ROOT:dir('catalog'),INVOCATION_ID:randomUUID(),
    RELAY_GATE_DIR:dir('gates'),CREDENTIALS_DIRECTORY:temp},stdio:['ignore','pipe','pipe']});
  if(prod) for(const stream of [relay.stdout,relay.stderr])stream.on('data',b=>log.push(b));
  for(let i=0;i<300;i++){
    await wait(100);
    if(relay.exitCode!==null)throw Error('startup');
    try {const r=await fetch(url+'/health');if(r.ok)return await r.json();}catch{}
  }
  throw Error('health');
}
async function stop(){
  if(relay?.exitCode===null){const done=once(relay,'exit');relay.kill('SIGTERM');await done;}
}
async function test(){
  const p=issue();
  fs.mkdirSync(dir('gates'));
  fs.mkdirSync(dir('catalog'));
  const access=pc.controls(p,read,dir('gates'));
  await start(false);
  const password=randomUUID()+randomUUID();
  const setup=await fetch(url+'/api/auth/setup',{method:'POST',body:JSON.stringify({
    username:'check',password,confirmPassword:password}),headers:{'Content-Type':'application/json'}});
  assert.equal(setup.status,200);
  const cookie=setup.headers.get('set-cookie').split(';')[0];
  await stop();
  const original=dir('portal-library.sqlite');
  fs.copyFileSync(original,dir('catalog/portal-library.sqlite'));
  const initial=pc.hash(fs.readFileSync(original));
  const token=read('relay-auth-token.txt').toString().trim();
  assert.equal((await start(true)).open,false);
  assert.equal((await fetch(url+'/api/library',{headers:{cookie}})).status,503);
  gw=createGateway({cert:read('gateway.crt'),key:read('gateway.key'),ca:read('link-root.crt'),
    pins:p.pins,admit:access.admit,metadataSecret:access.proof,publicIPv4:ip,token});
  gw.listen(0,'127.0.0.1');
  await once(gw,'listening');
  port=gw.address().port;
  await require(root+'/production/check.cjs').deniedWithoutLeaf(temp,'127.0.0.1',ip,port);
  const prefix=wire.prefix;
  function send(who,route,body,extra={},method='POST'){
    const bytes=Buffer.from(body?JSON.stringify(body):'');
    return new Promise((resolve,reject)=>{
      const r=https.request({host:'127.0.0.1',port,agent:false,method,path:route,
        ca:read('link-root.crt'),minVersion:'TLSv1.3',servername:'',
        checkServerIdentity:(_,x)=>require('node:tls').checkServerIdentity(ip,x),
        ...(who?{key:read(who+'.key'),cert:read(who+'.crt')} : {}),
        headers:{host:ip,'content-type':'application/json','content-length':bytes.length,...extra}},res=>{
        const chunks=[];
        res.on('data',b=>chunks.push(b));
        res.on('end',()=>{
          const raw=Buffer.concat(chunks);
          if(route.startsWith(prefix)){
            assert.equal(+res.headers['content-length'],raw.length);
            assert.equal(res.headers['transfer-encoding'],undefined);
          }
          resolve({status:res.statusCode,data:JSON.parse(raw)});
        });
      });
      r.on('error',reject);r.setTimeout(10000,()=>r.destroy(Error()));r.end(bytes);
    });
  }
  const indexCall=(op,b=reg)=>send(index,prefix+op,b);
  assert.equal((await indexCall('register')).status,403);
  save('gates/open','');
  assert(access.open());
  await assert.rejects(send(null,prefix+'register',reg));
  await assert.rejects(send('lab-index-01',prefix+'register',reg));
  assert.equal((await send('unexpected',prefix+'register',reg)).status,403);
  assert.equal((await send(legacy,prefix+'register',reg)).status,403);
  for(const route of ['/api/agent/register','/api/sessions/start','/api/library','/api/agent/events'])
    assert.equal((await send(index,route,reg)).status,403);
  assert.equal((await send(index,'/api/agent/commands?hostId='+index,null,{},'GET')).status,403);
  assert.equal((await send(index,prefix+'register',reg,{host:'wrong.test'})).status,400);
  assert.equal((await send(index,prefix+'register',reg,{host:'192.0.2.50'})).status,403);
  assert.equal((await send(index,prefix+'register',reg,{'x-extra':'PROBE-HIDDEN'})).status,403);
  assert.equal((await indexCall('register',{...reg,prompt:'PROBE-HIDDEN'})).status,400);
  assert.equal((await indexCall('register')).status,200);
  assert.equal((await indexCall('heartbeat')).status,200);
  const nreg={...reg,nodeId:'g2',hostId:node,agentInstanceId:randomUUID()};
  assert.equal((await send(node,prefix+'register',nreg)).status,200);
  const first=batch(1,100,'full',false);
  assert.equal((await send(node,prefix+'events',{...first,...nreg})).status,403);
  const bad=structuredClone(first);bad.sessions[0].writerActive=false;
  assert.equal((await indexCall('events',bad)).status,403);
  const old={hostId:legacy,agentInstanceId:randomUUID(),codexHome:'/fixture',label:'Reference'};
  const h3=await send(legacy,'/api/agent/register',old);
  assert.equal(h3.status,200);
  const lease={'x-remote-codex-agent-instance':old.agentInstanceId,'x-remote-codex-agent-lease':h3.data.agentLeaseId};
  assert.equal((await send(legacy,'/api/agent/heartbeat',old,lease)).status,200);
  const poll=await send(legacy,'/api/agent/commands?hostId='+legacy,null,lease,'GET');
  assert.equal(poll.status,200);assert.equal(poll.data.commands.length,0);
  const proof=wire.proof(token,fp(index),prefix+'heartbeat',Buffer.from(JSON.stringify(reg)));
  const forged=await fetch(url+prefix+'heartbeat',{method:'POST',body:JSON.stringify(reg),
    headers:{'content-type':'application/json','x-metadata-pin':fp(index),'x-metadata-proof':proof}});
  assert.equal(forged.status,403);
  console.log('PASS production trust, separate HMAC, mTLS denials, H3 observe, metadata and Node limits, exact framing');
  assert.equal((await indexCall('events',first)).data.ackSeq,1);
  const final=batch(2,1);
  assert.equal((await indexCall('events',final)).data.nextSeq,3);
  assert.equal((await indexCall('events',final)).data.duplicate,true);
  const tree=await (await fetch(url+'/api/library?view=tree',{headers:{cookie}})).json();
  assert.equal(tree.counts.total,101);
  assert.equal(tree.counts.running,0);
  const list=async()=> (await fetch(url+'/api/library',{headers:{cookie}})).json();
  const page=await list();
  assert.equal(page.items.length,50);
  assert(page.items.every(i=>i.runtimeStatus==='unknown' && i.writerActive===null));
  const body=JSON.stringify({action:'favorite',id:page.items[0].id,value:true,revision:page.revision});
  for(const [from,expected] of [['https://wrong.test',403],[origin,200]]){
    const r=await fetch(url+'/api/library',{method:'POST',headers:{origin:from,cookie,'x-portal-library':'1',
      'content-type':'application/json'},body});
    assert.equal(r.status,expected);
  }
  assert.equal((await fetch(url+'/api/library')).status,401);
  assert.equal((await fetch(url+'/api/hosts/'+legacy+'/sessions/start',{method:'POST',headers:{cookie}})).status,403);
  assert.equal((await indexCall('release')).status,200);
  await stop();
  await start(true);
  assert.equal((await indexCall('register')).data.nextSeq,3);
  assert((await list()).items.some(i=>i.favorite));
  save('gates/deny-'+index,'');
  assert.equal((await indexCall('heartbeat')).status,403);
  assert.equal((await list()).origins.find(o=>o.hostId===index).online,false);
  assert.equal((await send(node,prefix+'register',nreg)).status,200);
  assert.equal((await send(node,prefix+'release',nreg)).status,200);
  // H3 creates a fresh lease on its first heartbeat after a Relay restart.
  const renewed=await send(legacy,'/api/agent/heartbeat',old,lease);
  assert.equal(renewed.status,200);
  assert(renewed.data.agentLeaseId && renewed.data.agentLeaseId!==h3.data.agentLeaseId);
  assert.equal((await send(legacy,'/api/agent/heartbeat',old,lease)).status,409);
  assert.equal((await send(legacy,'/api/agent/register',old)).status,200);
  // Install the default empty policy at both ends. Old records stay visible
  // as offline history while no certificate can register a v1 source.
  await stop();
  await new Promise(done=>gw.close(done));
  save('metadata.json',fs.readFileSync(root+'/production/metadata.example.json'));
  save('production.json',JSON.stringify({...p.cfg,metadataSha256:pc.hash(read('metadata.json'))}));
  const fresh=pc.load(read);
  assert.equal(fresh.pins.size,1);
  const access0=pc.controls(fresh,read,dir('gates'));
  gw=createGateway({cert:read('gateway.crt'),key:read('gateway.key'),ca:read('link-root.crt'),
    pins:fresh.pins,admit:access0.admit,metadataSecret:access0.proof,publicIPv4:ip,token});
  gw.listen(0,'127.0.0.1');
  await once(gw,'listening');
  port=gw.address().port;
  assert.equal((await start(true)).open,true);
  assert.equal((await send(node,prefix+'register',nreg)).status,403);
  assert.equal((await send(legacy,'/api/agent/register',old)).status,200);
  const history=await list();
  assert.equal(history.items.length,50);
  assert(history.origins.filter(o=>o.metadataOnly).every(o=>!o.online));
  const ui=await fetch(url+'/',{headers:{cookie}});
  assert.equal(ui.status,200);
  const html=await ui.text();
  assert(html.includes('/library.js?v=4') && !/<script[^>]+src=["'](?:https?:)?\/\//i.test(html));
  console.log('PASS default empty metadata policy, H3 available, offline catalogue and local Portal scripts');
  assert.equal(pc.hash(fs.readFileSync(original)),initial);
  assert([password,token,cookie,'PROBE-HIDDEN'].every(x=>!Buffer.concat(log).includes(x)));
  console.log('PASS RC Portal origin, existing cookie, H4 off, ACK replay, restart, per-source revocation and unchanged original');
}
test().catch(e=>{
  console.error('FAIL',e.name,Number.isInteger(e.actual)?e.actual:'',e.stack.match(/production\.cjs:\d+/)?.[0]||'setup');
  process.exitCode=1;
}).finally(async()=>{gw?.close();await stop();fs.rmSync(temp,{recursive:true,force:true});});
