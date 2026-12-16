'use strict';
process.umask(0o077);
const fs=require('node:fs'),crypto=require('node:crypto'),https=require('node:https');
const assert=require('node:assert/strict');
const {execFileSync,spawn,spawnSync}=require('node:child_process');
const {setTimeout:delay}=require('node:timers/promises');
const {api}=require('../protocol.cjs');
const {load,target,sha,plan}=require('./approval.cjs');
const {budget,create}=require('./resources.cjs');
const {run}=require('./run.cjs');
const {clean}=require('../lab.cjs');
const {tag}=require('../../fixtures.cjs');
const index='lab-index-01',node='lab-node-02';
const pin=x=>sha(x.publicKey.export({type:'spki',format:'der'}));
function material(tmp,host,ip){
  const openssl=(...args)=>execFileSync('openssl',args,{cwd:tmp,stdio:'ignore'});
  const key=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes'];
  openssl('req','-x509',...key,'-days','1','-subj','/CN=Synthetic Test Root','-keyout','ca.key','-out','ca.crt');
  for(const name of ['server','client']){
    const client=name==='client';
    fs.writeFileSync(tmp+'/ext','basicConstraints=CA:FALSE\nextendedKeyUsage='+
      (client?'clientAuth':'serverAuth\nsubjectAltName=IP:'+ip)+'\n');
    openssl('req','-new',...key,'-subj','/CN='+(client?host:'mock'),'-keyout',name+'.key','-out',name+'.csr');
    openssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key','-set_serial',client?'3':'2',
      '-days','1','-extfile','ext','-out',name+'.crt');
  }
}
async function fixture(options,fn){
  const host=options.host||index,dir=create(host,options.count),tmp=fs.mkdtempSync('/tmp/test-authority-');
  const read=name=>fs.readFileSync(tmp+'/'+name);
  const save=(name,data)=>fs.writeFileSync(dir+'/'+name,data,{mode:0o600});
  let server;
  try{
    material(tmp,host,options.san||'127.0.0.1');
    for(const name of ['ca.crt','client.crt','client.key'])save(name,read(name));
    const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
    const pub=publicKey.export({format:'pem',type:'spki'});
    save('approver.pub',pub);
    const anchor=sha(pub),request=JSON.parse(fs.readFileSync(dir+'/request.json'));
    const cert=name=>new crypto.X509Certificate(read(name+'.crt'));
    const calls=[],pages=[],r={calls,pages,dir,anchor,errors:0};
    let nextSeq=1,openScan=null,fullComplete=false,instance,last;
    server=https.createServer({ca:read('ca.crt'),key:read('server.key'),cert:read('server.crt'),
      minVersion:'TLSv1.3',maxVersion:'TLSv1.3',requestCert:true,rejectUnauthorized:true},async(req,res)=>{
      try{
        assert.equal(req.socket.getPeerCertificate().fingerprint256,cert('client').fingerprint256);
        api.headers(req);assert.equal(req.headers.host,'127.0.0.1');
        const action=api.route(req.method,req.url),raw=await api.read(req);
        clean(raw,dir);clean(req.rawHeaders.join(' '),dir);
        const b=api.parse(raw);api.validate(action,b,r.g.policy);
        calls.push(action);
        const reply=(data,status=200)=>{
          const body=JSON.stringify(data);
          res.writeHead(status,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)});
          res.end(body);
        };
        const progress=()=>({...api.base,nextSeq,openScan,fullComplete});
        if(action==='register'){
          instance=b.agentInstanceId;
          if(r.onRegister)r.onRegister();
          return reply({...progress(),capabilities:[api.capability],...api.limits});
        }
        assert.equal(instance,b.agentInstanceId);
        if(action==='release')return reply({...api.base,released:true});
        if(action==='heartbeat')return reply(progress());
        assert.equal(host,index);
        for(const x of b.sessions)for(const k of ['writerActive','runtimeStatus','runtimeEvidence','runningNode','evidenceAt'])
          assert(!Object.hasOwn(x,k));
        if(b.seq===nextSeq-1){
          assert.deepEqual(last,b);
          return reply({...progress(),ackSeq:b.seq,duplicate:true});
        }
        assert.equal(b.seq,nextSeq++);
        pages.push(b.sessions.length);
        openScan=b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1};
        fullComplete=b.final;last=b;
        if(r.drop){r.drop=false;return req.socket.destroy();}
        reply({...progress(),ackSeq:b.seq,duplicate:false});
      }catch{r.errors++;req.socket.destroy();}
    });
    await new Promise((ok,no)=>server.once('error',no).listen(0,'127.0.0.1',ok));
    const grant={...request,approval:'synthetic-selftest-v1',ip:'127.0.0.1',host:'127.0.0.1',
      port:server.address().port,start:Date.now()-1000,end:Date.now()+120000,
      caSha256:sha(cert('ca').raw),clientSha256:sha(cert('client').raw),serverSpkiSha256:pin(cert('server'))};
    function sign(change={}){
      const raw=Buffer.from(JSON.stringify({...grant,...change}));
      save('approval.json',raw);save('approval.sig',crypto.sign(null,raw,privateKey));
    }
    function open(){
      r.g=load(dir,anchor,true);
      return r.g;
    }
    sign();open();
    await fn({...r,open,sign,grant,save,read,control:r});
    assert.equal(r.errors,0);
    for(const path of ['budget.sqlite',...fs.readdirSync(dir+'/'+host).map(s=>host+'/'+s)])
      clean(fs.readFileSync(dir+'/'+path),dir);
  }finally{
    if(server){server.closeAllConnections();server.close();}
    for(const path of [dir,tmp])fs.rmSync(path,{recursive:true,force:true});
  }
}
const tests=[];
const test=(name,fn)=>tests.push([name,fn]);
test('closed capabilities, no fallback or arbitrary target',async()=>{
  for(const ip of ['localhost','https://example.invalid','127.0.0.1','0.0.0.0','192.0.2.1','10.0.0.1','::1'])
    assert.throws(()=>target({approval:'synthetic-remote-v1',ip,host:ip,port:443}));
  assert.throws(()=>load('/outside/'+tag,''));
  assert.throws(()=>create(index,1001));assert.throws(()=>create(node,101));
  assert.equal([index,node,'lab-node-03'].reduce((n,x)=>n+plan(x).requests,0),300);
  const out=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',__dirname+'/run.cjs','once','/outside/'+tag,'bad'],
    {env:{RELAY_SYNC_APPROVED:'true',CODEX_HOME:tag},encoding:'utf8'});
  assert.equal(out.status,1);assert(!out.stdout&&out.stderr.trim()==='ROOT');
});
test('signature, time, Host, CA, client and worker grant isolation',()=>fixture({},t=>{
  assert.throws(()=>load(t.dir,t.anchor));assert.throws(()=>load(t.dir,'0'.repeat(64),true));
  assert.throws(()=>require('../sandbox.cjs').load(t.dir));
  assert.throws(()=>require('../transport.cjs').transport(t.g));
  assert.throws(()=>require('../state.cjs').state(t.g,true));
  assert.throws(()=>require('../state.cjs').syntheticState({...t.g},true));
  for(const change of [{host:'127.0.0.2'},{end:Date.now()-1},{end:Date.now()+1800001},
    {ip:'127.0.0.2',host:'127.0.0.2'},{path:tag},{caSha256:'0'.repeat(64)},
    {clientSha256:'0'.repeat(64)},{source:{...t.grant.source,requests:121}}]){
    t.sign(change);assert.throws(t.open);
  }
  t.sign();t.save('approval.json','{}');assert.throws(t.open);
  fs.unlinkSync(t.dir+'/approval.sig');assert.throws(t.open);
  t.sign();t.save('client.key',t.read('server.key'));assert.throws(t.open);
  assert.equal(t.calls.length,0);
}));
test('different issuing authority and wrong client leaf',()=>fixture({},async t=>{
  const tmp=fs.mkdtempSync('/tmp/test-authority-');
  try{
    material(tmp,node,'127.0.0.1');
    const read=name=>fs.readFileSync(tmp+'/'+name);
    t.save('ca.crt',read('ca.crt'));
    t.sign({caSha256:sha(new crypto.X509Certificate(read('ca.crt')).raw)});
    assert.throws(t.open,{code:'CERT'});
    t.save('client.crt',read('client.crt'));t.save('client.key',read('client.key'));
    t.sign({caSha256:sha(new crypto.X509Certificate(read('ca.crt')).raw),
      clientSha256:sha(new crypto.X509Certificate(read('client.crt')).raw)});
    assert.throws(t.open,{code:'CERT'});assert(!t.calls.length);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
}));
test('outbound synthetic records and route restrictions',()=>fixture({},async t=>{
  const sender=require('./transport.cjs').transport(t.g,{reserve(){throw Error('unexpected reservation');}},new AbortController().signal);
  await assert.rejects(sender.post('commands',{}),{code:'ROUTE'});
  const body={...require('../protocol.cjs').common(t.g.policy,crypto.randomUUID()),type:'session.discovery',
    batchId:crypto.randomUUID(),scanId:crypto.randomUUID(),seq:1,sync:'full',page:1,final:true,
    sessions:[{projectId:'project-a',sessionId:crypto.randomUUID(),observedAt:new Date().toISOString(),threadEvidence:'unknown'}]};
  await assert.rejects(sender.post('events',body),{code:'DATA'});
  assert.equal(t.calls.length,0);
}));
test('generated data equality, link denial, directory traversal',()=>fixture({},async t=>{
  const file=t.dir+'/generated.ndjson';
  fs.linkSync(file,t.dir+'/second');await assert.rejects(run(t.g));fs.unlinkSync(t.dir+'/second');
  fs.renameSync(file,t.dir+'/backup');fs.symlinkSync('backup',file);
  await assert.rejects(run(t.g));fs.unlinkSync(file);fs.renameSync(t.dir+'/backup',file);
  fs.appendFileSync(file,tag);await assert.rejects(run(t.g));
  assert.throws(()=>load(t.dir+'/../',t.anchor,true));
  assert.equal(t.calls.length,0);
}));
test('101, lost ACK, recovery, stable immutable worker policy, restart',()=>fixture({},async t=>{
  t.control.drop=true;
  t.control.onRegister=()=>t.save('approval.json','{}');
  const first=await run(t.g);
  assert.equal(first.duplicates,1);assert.equal(first.requests,t.calls.length);
  assert.deepEqual(t.pages,[100,1]);assert.throws(t.open);
  t.sign();const second=await run(t.open());assert.equal(second.pages,0);
  assert.equal(second.requests,t.calls.length);assert.equal(t.calls.filter(x=>x==='release').length,2);
}));
test('1000, ten pages, no writer or runtime evidence',()=>fixture({count:1000},async t=>{
  const result=await run(t.g);assert.equal(result.requests,13);assert.deepEqual(t.pages,Array(10).fill(100));
}));
test('node skips history, renews and releases',()=>fixture({host:node},async t=>{
  assert(!fs.existsSync(t.dir+'/generated.ndjson'));
  await run(t.g);assert.deepEqual(t.calls,['register','heartbeat','release']);
}));
test('wrong IP SAN',()=>fixture({san:'127.0.0.2'},async t=>{
  await assert.rejects(run(t.g),{code:'ERR_TLS_CERT_ALTNAME_INVALID'});assert(!t.calls.length);
}));
test('wrong SPKI',()=>fixture({},async t=>{
  t.sign({serverSpkiSha256:'0'.repeat(64)});await assert.rejects(run(t.open()));assert(!t.calls.length);
}));
test('quota persists and reserves release',()=>fixture({host:node},async t=>{
  let q=budget(t.g);
  try{
    assert.throws(()=>budget(t.g));
    for(let i=0;i<89;i++)q.reserve('heartbeat');
    assert.throws(()=>q.reserve('events'),{code:'BUDGET'});
  }finally{q.close();}
  q=budget(t.open());
  try{
    assert.equal(q.used(),89);q.reserve('release');assert.throws(()=>q.reserve('release'));
  }finally{q.close();}
  t.sign({end:t.grant.end+1});assert.throws(()=>budget(t.open()));
}));
test('expired grant cannot reopen or dispatch',()=>fixture({host:node},async t=>{
  t.sign({end:Date.now()+200});const g=t.open();await delay(230);
  assert.throws(t.open);await assert.rejects(run(g));assert(!t.calls.length);
}));
async function child(t,kind){
  const proc=spawn(process.execPath,['--disable-warning=ExperimentalWarning',__dirname+'/test-child.cjs',kind,t.dir,t.anchor],
    {env:{RELAY_SYNC_APPROVED:'false',CODEX_HOME:tag,HTTPS_PROXY:'http://invalid.invalid',NODE_USE_ENV_PROXY:'1'},
      stdio:['ignore','pipe','pipe'],timeout:40000,killSignal:'SIGKILL'});
  let out='';
  for(const stream of [proc.stdout,proc.stderr])stream.on('data',b=>{out+=b;});
  const done=new Promise(ok=>proc.once('close',(code,signal)=>ok({code,signal})));
  if(kind==='signal'){
    for(let i=0;i<350&&t.calls.length<3;i++)await delay(100);
    proc.kill('SIGTERM');
  }
  const status=await done;
  clean(out,t.dir);
  assert.equal(status.signal,null);
  assert.equal(status.code,kind==='worker-failure'?1:0);
  if(kind!=='worker-failure')assert(out.includes('RELEASED'));
  assert.equal(t.calls.at(-1),'release');
  const count=t.calls.length;await delay(100);assert.equal(t.calls.length,count);
}
test('worker startup failure releases without events',()=>fixture({},async t=>{
  await child(t,'worker-failure');
  assert.deepEqual(t.calls,['register','release']);
}));
test('time limit releases before expiry',()=>fixture({host:node},async t=>{
  t.sign({end:Date.now()+2200});await child(t,'timeout');
  assert.deepEqual(t.calls,['register','heartbeat','release']);
}));
test('real 30s renewal, trapped SIGTERM, no surviving worker',()=>fixture({host:'lab-node-03'},async t=>{
  const start=performance.now();
  await child(t,'signal');assert(performance.now()-start>=30000);
  assert.deepEqual(t.calls,['register','heartbeat','heartbeat','release']);
}));
async function main(){
  for(const [name,body] of tests){
    try{await body();console.log('PASS',name);}
    catch(e){console.error('FAIL',name,e.name,e.code==='ERR_ASSERTION'?'assertion':'stopped');process.exitCode=1;return;}
  }
  console.log('PASS',tests.length,'groups');
}
main();
