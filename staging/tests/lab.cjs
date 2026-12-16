'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const https=require('node:https');
const net=require('node:net');
const crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {execFileSync,spawn}=require('node:child_process');
const path=require('node:path');
const policy=require('../policy.cjs');
const {gateway,relay,portal}=require('../servers.cjs');
const {prefix}=require('../../cloud/metadata-v1.cjs');
const v=path.resolve(process.env.SENDER_ROOT||path.join(__dirname,'../..'),'apps/host-agent/metadata-only/v1');
const {generate,audit}=require(v+'/lab.cjs');
const uuid=crypto.randomUUID;
const index='lab-index-01', nodes=['lab-node-02','lab-node-03'];
const port=19443, relayPort=18787, vip='127.0.0.1', ui='127.0.0.3';
const senderConfig={port,hostId:index,nodeId:'node-01',serverId:'lab-synthetic',profileId:'profile-a',
  projects:[{id:'project-a',directory:'project'},{id:'project-b',directory:'nested'},{id:'unclassified'}]};
const info=msg=>console.log('PASS '+msg);
function routes(c) {
  // Non-local numeric fixtures are only compared in memory, never routed.
  const fake=i=>[40+i,0,0,7].join('.');
  const x={...c,vip:fake(1),portalIP:'10.0.0.1',peers:['10.0.0.2','10.0.0.3'],egress:[fake(2)]};
  const f={nat:fake(3),internal:'10.0.1.1',nic:['10.0.1.1'],addresses:['10.0.1.1'],local:[x.vip],
    targets:[x.vip],nonlocal:'0',returns:[{from:x.vip,dev:x.nic,dst:x.egress[0]}]};
  policy.checkConfig(x);
  policy.checkVIP(x,f);
  for(const change of [{vip:'0.0.0.0'},{vip:'::'},{vip:f.internal},{end:x.start+1800001},
    {requests:301},{sessions:1001},{sources:2},{heartbeatSeconds:29}])
    assert.throws(()=>policy.checkConfig({...x,...change}));
  for(const change of [{nat:x.vip},{addresses:[x.vip]},{local:[]},{targets:[]},{nonlocal:'1'},
    {returns:[{...f.returns[0],dev:x.wg}]},{returns:[{...f.returns[0],from:f.internal}]}])
    assert.throws(()=>policy.checkVIP(x,{...f,...change}));
  info('synthetic guest route, return source, wildcard, primary address and limit guards');
}
function seed(t) {
  const run=(...args)=>execFileSync('openssl',args,{cwd:t.dir,stdio:'ignore'});
  const key=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes'];
  run('req','-x509',...key,'-days','1','-subj','/CN=LabUI','-keyout','ui-ca.key','-out','ui-ca.crt');
  const portalName='catalog.test';
  for(const [i,name] of ['portal',...nodes,'other'].entries()) {
    const ca=i?'ca':'ui-ca';
    fs.writeFileSync(t.dir+'/ext','basicConstraints=CA:FALSE\nextendedKeyUsage='+
      (i?'clientAuth':'serverAuth\nsubjectAltName=DNS:'+portalName)+'\n');
    run('req','-new',...key,'-subj','/CN='+name,'-keyout',name+'.key','-out',name+'.csr');
    run('x509','-req','-in',name+'.csr','-CA',ca+'.crt','-CAkey',ca+'.key','-set_serial',String(i+10),
      '-days','1','-extfile','ext','-out',name+'.crt');
  }
  const aliases={'gateway.crt':'server.crt','gateway.key':'server.key','link-ca.crt':'ca.crt',
    [index+'.crt']:'client.crt'};
  for(const n of ['login','link','web'])
    fs.writeFileSync(t.dir+'/'+n+'-secret',crypto.randomBytes(32).toString('hex'));
  const files=n=>fs.readFileSync(t.dir+'/'+(aliases[n]||n));
  const fp=name=>policy.digest(new crypto.X509Certificate(files(name+'.crt')).raw);
  const clients=Object.fromEntries([index,...nodes].map(n=>[n,fp(n)]));
  const c={id:'lab-0123456789ab',vip,portalName,portalIP:ui,egress:[vip],peers:['127.0.0.4',vip],
    nic:'eth0',wg:'wg0',start:Date.now()-1000,end:Date.now()+1200000,sessions:101,requests:300,heartbeatSeconds:30,
    linkCA:fp('link-ca'),uiCA:fp('ui-ca'),linkLeaf:fp('gateway'),uiLeaf:fp('portal'),sources:3,clients};
  assert.throws(()=>policy.serverTLS({...c,vip:ui},files));
  assert.throws(()=>policy.serverTLS({...c,portalName:'other.test'},files,true));
  assert.throws(()=>policy.policies({...c,linkCA:c.uiCA},files));
  assert.throws(()=>policy.policies({...c,clients:{...clients,[index]:clients[nodes[0]]}},files));
  assert.equal(policy.policies({...c,clients:{[index]:clients[index]},sources:1},files).pins.size,1);
  info('pinned CAs, single-SAN servers, source certificate mapping and Index-only inventory');
  return {files,c};
}
function sender(t,op,observed) {
  return new Promise((resolve,reject)=>{
    const p=spawn(process.execPath,['main.cjs',op,t.dir],{cwd:v,stdio:'ignore',timeout:45000,
      env:{PATH:process.env.PATH,HOME:'/tmp',RELAY_SYNC_APPROVED:'false'}});
    let timer;
    if(observed) timer=setInterval(()=>{
      if(observed()) {clearInterval(timer);p.kill('SIGTERM');}
    },100);
    p.once('close',()=>clearInterval(timer));
    p.on('error',reject);
    p.on('close',code=>code===0?resolve():reject(Error('sender '+op+' failed')));
  });
}
function request(opts,body) {
  const data=body?Buffer.from(JSON.stringify(body)):null;
  return new Promise((resolve,reject)=>{
    const r=https.request({agent:false,minVersion:'TLSv1.3',...opts,method:body?'POST':'GET',
      headers:{...opts.headers,...(body?{'content-type':'application/json','content-length':data.length}:{})}},
      async res=>{
        const a=[];
        for await(const chunk of res) a.push(chunk);
        const raw=Buffer.concat(a);
        resolve({status:res.statusCode,h:res.headers,raw});
      });
    r.setTimeout(5000,()=>r.destroy());
    r.on('error',reject);
    r.end(data);
  });
}
const live=new Set();
async function listen(s,addr,n) {
  await new Promise((resolve,reject)=>s.once('error',reject).listen(n,addr,resolve));
  live.add(s);
  assert.equal(s.address().address,addr);
  return s;
}
async function stop(s) {
  await new Promise(resolve=>{s.close(resolve);s.closeAllConnections?.();});
  live.delete(s);
}
function row(file,sql) {
  const db=new DatabaseSync(file,{readOnly:true});
  try {return {...db.prepare(sql).get()};} finally {db.close();}
}
async function test(t) {
  const {files,c}=seed(t);
  routes(c);
  const db=t.dir+'/database', state=t.dir+'/gateway';
  fs.mkdirSync(state);
  const source=sql=>row(db+'/portal-library.sqlite',sql);
  const used=()=>row(state+'/budget.sqlite','SELECT used FROM budget').used;
  const primary=await listen(net.createServer(s=>s.destroy()),'127.0.0.2',port);
  let r=await listen(relay(c,files,db),vip,relayPort);
  let g=await listen(gateway(c,files,state,relayPort),vip,port);
  const web=await listen(portal(c,files,relayPort),ui,8443);
  assert.equal(primary.address().port,g.address().port);
  info('two specific listeners on same isolated port and independent Relay, Gateway and Portal');
  await sender(t,'init');
  await sender(t,'once');
  assert.deepEqual(source('SELECT count(*) n FROM sources'),{n:101});
  assert.deepEqual(source('SELECT nextSeq,fullComplete FROM meta_stream'),{nextSeq:3,fullComplete:1});
  await sender(t,'once');
  audit(t);
  assert.equal(source('SELECT count(*) n FROM meta_batch').n,2);
  info('original Sender init, 101 full, two ACKs, no-change rescan and private state audit');
  const host=c.portalName+':8443';
  const page=(path,body,cookie='',localAddress=c.peers[0],origin='https://'+host)=>request({
    hostname:ui,port:8443,servername:c.portalName,ca:files('ui-ca.crt'),path,localAddress,
    headers:{host,cookie,origin,'x-portal-library':'1'}},body);
  const api='/api/library?view=tree';
  assert.equal((await page(api)).status,401);
  assert.equal((await page(api,null,'production=unused')).status,401);
  assert.equal((await page('/',null,'','127.0.0.5')).status,403);
  const login={password:files('login-secret').toString()};
  assert.equal((await page('/login',login,'',c.peers[0],'https://wrong.test')).status,403);
  const result=await page('/login',login);
  assert.equal(result.status,200);
  const cookie=result.h['set-cookie'][0];
  assert(cookie.startsWith('__Host-') && cookie.includes('Secure; HttpOnly; SameSite=Strict') && !cookie.includes('Domain'));
  const auth=cookie.split(';')[0];
  assert.equal((await page(api,null,auth,c.peers[1])).status,401);
  const tree=async()=>JSON.parse((await page(api,null,auth)).raw);
  assert.equal((await tree()).counts.total,101);
  const items=JSON.parse((await page('/api/library',null,auth)).raw).items;
  assert.equal(items.length,50);
  assert(items.every(x=>x.runtimeStatus==='unknown' && x.writerActive===null));
  for(const asset of ['/','/library.js','/library.css','/lab.js','/lab.css']) {
    const a=await page(asset);
    assert.equal(a.status,200);
    assert(a.h['content-security-policy'].includes("connect-src 'self'"));
    assert(!/https:\/\/|@import|cdn\./i.test(a.raw.toString()));
  }
  for(const url of ['/api/agent','/api/execute','/api/messages'])
    assert.equal((await page(url,null,auth)).status,403);
  await stop(r);
  r=await listen(relay(c,files,db),vip,relayPort);
  assert.equal((await tree()).counts.total,101);
  assert.equal((await page('/logout',{},auth)).status,200);
  assert.equal((await page(api,null,auth)).status,401);
  info('TLS Portal peer, host cookie, origin, logout, local assets, no content APIs, 50/101 and SQLite restart');
  if(process.env.BROWSER) await require('./browser.cjs')(t.dir,c,login.password);
  const call=async(op,b,name='client',target=vip,localAddress=vip)=>{
    const response=await request({hostname:vip,port,ca:files('ca.crt'),localAddress,
      ...(name?{key:files(name+'.key'),cert:files(name+'.crt')}:{}),
      path:op.startsWith('/')?op:prefix+op,headers:{host:target}},b);
    assert.equal(response.h['transfer-encoding'],undefined);
    assert.equal(Number(response.h['content-length']),response.raw.length);
    return response.status;
  };
  const identity={version:1,mode:'metadata-only',serverId:senderConfig.serverId,
    profileId:senderConfig.profileId,hostId:index,nodeId:'node-01',agentInstanceId:uuid()};
  const event={...identity,type:'session.discovery',seq:3,page:1,batchId:uuid(),scanId:uuid(),sync:'delta',final:true,
    sessions:[{sessionId:uuid(),projectId:'project-a',observedAt:new Date().toISOString()}]};
  const register=()=>call('register',identity);
  await assert.rejects(call('register',identity,null));
  assert.equal(await call('register',identity,'other'),403);
  assert.equal(await call('register',identity,'client',ui),403);
  assert.equal(await call('register',identity,'client',vip,ui),403);
  assert.equal(await call('/api/agent/register',identity),403);
  assert.equal(await call('/api/execute',identity),403);
  assert.equal(await register(),200);
  assert.equal(await call('events',event),403);
  assert.equal(source('SELECT nextSeq FROM meta_stream').nextSeq,3);
  assert.equal(await call('events',{...event,sessions:[{...event.sessions[0],runtimeStatus:'running',
    runtimeEvidence:'local_runner',writerActive:true,evidenceAt:event.sessions[0].observedAt}]}),403);
  for (const [i,n] of nodes.entries()) {
    const node=generate(0,{...senderConfig,role:'node',hostId:n,nodeId:'node-0'+(i+2)});
    try {
      for(const [file,source] of [['ca.crt','ca.crt'],['client.crt',n+'.crt'],['client.key',n+'.key']])
        fs.writeFileSync(node.dir+'/'+file,files(source));
      const traffic=used();
      await sender(node,'init');
      const calls=[];
      const observe=req=>calls.push(req.url.slice(prefix.length));
      g.on('request',observe);
      await sender(node,'serve',()=>calls.includes('heartbeat'));
      g.off('request',observe);
      assert.deepEqual(calls,['register','heartbeat','release']);
      assert.equal(used()-traffic,3);
      assert.equal(source('SELECT count(*) n FROM meta_batch').n,2);
    } finally {node.cleanup();}
    const b={...identity,nodeId:'node-0'+(i+2),hostId:n,agentInstanceId:uuid()};
    assert.equal(await call('register',b,n),200);
    assert.equal(await call('heartbeat',b,n),200);
    assert.equal(await call('events',{...event,...b,sync:'full',seq:1,sessions:[]},n),403);
    assert.equal(await call('events',{...event,...b},n),403);
    assert.equal(await call('release',b,n),200);
  }
  info('two original Node senders control-only, no client, unknown leaf, wrong Host/source, H3, execution, session cap, runtime and two Node uploads denied');
  const end=c.end;
  c.end=Date.now();
  assert.equal(await register(),403);
  assert.equal((await page('/')).status,403);
  c.end=end;
  const prior=used();
  await stop(g);
  g=await listen(gateway(c,files,state,relayPort),vip,port);
  assert.equal(used(),prior);
  assert.equal(await register(),200);
  const spent=row(state+'/budget.sqlite','SELECT idx,n2,n3 FROM budget');
  for(const [i,host] of [index,...nodes].entries()) {
    const client=i?host:'client';
    const current=i?{...identity,hostId:host,nodeId:'node-0'+(i+1),agentInstanceId:uuid()}:identity;
    if(i) assert.equal(await call('register',current,client),200);
    const first=[spent.idx,spent.n2+1,spent.n3+1][i];
    for(let j=first;j<(i?89:119);j++) assert.equal(await call('heartbeat',current,client),200);
    assert.equal(await call('heartbeat',current,client),403);
    assert.equal(await call('release',current,client),200);
    assert.equal(await call('release',current,client),403);
  }
  assert.equal(used(),300);
  await stop(g);
  await listen(gateway(c,files,state,relayPort),vip,port);
  assert.equal(await register(),403);
  assert.equal(source('SELECT count(*) n FROM sources').n,101);
  info('expiry denied, shared 300 request budget durable across restarts, retained sources');
}
async function main() {
  assert.equal(process.getuid()===0,false);
  assert.deepEqual(Object.keys(require('node:os').networkInterfaces()),['lo']);
  assert.deepEqual(JSON.parse(execFileSync('ip',['-j','link'])).map(r=>r.ifname),['lo']);
  const t=generate(101,senderConfig);
  try {await test(t);} finally {
    for(const s of live) await stop(s);
    t.cleanup();
  }
  assert(!fs.existsSync(t.dir) && !live.size);
  info('all listeners closed and synthetic temporary root removed');
}
main().catch(e=>{
  console.error('FAIL',e.code||e.name,e.stack?.match(/staging\/[a-z0-9/.-]+:\d+:\d+/g)?.join(','));
  process.exitCode=1;
});
