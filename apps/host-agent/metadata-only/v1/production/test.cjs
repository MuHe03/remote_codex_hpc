'use strict';
process.umask(0o077);
const assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),crypto=require('node:crypto');
const https=require('node:https'),{once}=require('node:events');
const {execFileSync,spawnSync}=require('node:child_process');
const {api}=require('../protocol.cjs');
const {execute,audit,preview,publish,hash}=require('./guard.cjs');
const base=fs.mkdtempSync('/tmp/metadata-production-test-');
const control=base+'/control', state=base+'/state', archive=base+'/backup', home=base+'/history';
const sessions=home+'/sessions',marker='CANARY_PRIVATE_DO_NOT_TRANSMIT',project=base+'/'+marker;
const request=https.request;
let attempts=0,server,groups=0;
function pass(name){console.log('PASS',name);groups++;}
function write(file,obj){fs.writeFileSync(file,typeof obj==='object'&&!Buffer.isBuffer(obj)?JSON.stringify(obj):obj);}
const get=file=>fs.readFileSync(file);
const read=file=>JSON.parse(get(file));
const head=()=>read(control+'/head.json');
const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
const key=publicKey.export({format:'pem',type:'spki'});
const anchor=hash(key);
const config={serverId:'test-server',profileId:'test-profile',nodeId:os.hostname().split('.')[0].toLowerCase(),
  hostId:'catalog-test-index',role:'index',home,state,archive,projects:[{root:project,projectId:'example'}],
  maxFiles:200,maxBytes:1048576,maxSeconds:60,readBlock:1,activity:'omit',deltaSeconds:1,fullSeconds:86400};
const action=mode=>execute(mode,control,anchor,new AbortController().signal);
function grant(scope,changes={}){
  const t={version:1,scope,history:[audit,preview].includes(scope),network:scope===publish,start:Date.now()-100,end:Date.now()+90000,nonce:crypto.randomBytes(32).toString('hex'),
    control:hash(control),config:hash(get(control+'/config.json')),
    head:changes.head??([audit,'provision'].includes(scope)?null:hash(get(control+'/head.json'))),
    preview:scope===publish?head().preview:null,endpoint:scope===publish?hash(get(control+'/endpoint.json')):null,...changes};
  const raw=Buffer.from(JSON.stringify(t));
  write(control+'/grant.json',raw);write(control+'/grant.sig',crypto.sign(null,raw,privateKey));
}
function run(mode,changes){grant(mode,changes);return action(mode);}
function cli(mode){
  return spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',__dirname+'/index.cjs',mode,control,anchor],
    {encoding:'utf8',env:{RELAY_SYNC_APPROVED:'false'}});
}
function history(i,id,cwd=project){
  const header={type:'session_meta',payload:{id,cwd,timestamp:'2024-01-01T00:00:00Z',title:marker,
    instructions:marker,tools:[{input:marker}],environment:{secret:marker}}};
  const line=JSON.stringify(header)+'\n';
  write(sessions+'/rollout-'+i+'.jsonl',line+JSON.stringify({prompt:marker,assistant:marker})+'\n');
  return Buffer.byteLength(line);
}
function safe(bytes){
  for(const token of [marker,base,'rollout-','session_meta.payload','prompt','assistant','cwd','CODEX_HOME','writerActive','runtimeStatus'])
    assert(!Buffer.from(bytes).includes(token));
}
function tlsSetup(){
  function ssl(...args){execFileSync('openssl',args,{cwd:control,stdio:'ignore'});}
  ssl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN=Disposable Root',
    '-keyout','root.key','-out','ca.crt','-days','1','-addext','basicConstraints=critical,CA:TRUE');
  for(const [name,cn,ext] of [['client',config.hostId,'clientAuth'],['server','test','serverAuth\nsubjectAltName=IP:127.0.0.1']]){
    ssl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-subj','/CN='+cn,
      '-keyout',name+'.key','-out',name+'.csr');
    write(control+'/extensions','extendedKeyUsage='+ext+'\nbasicConstraints=CA:FALSE\n');
    ssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','root.key','-CAcreateserial','-days','1',
      '-out',name+'.crt','-extfile','extensions');
  }
  const crt=n=>new crypto.X509Certificate(get(control+'/'+n+'.crt'));
  write(control+'/endpoint.json',{purpose:'production-metadata-v1',hostId:config.hostId,ip:'127.0.0.1',
    caDer:hash(crt('ca').raw),clientDer:hash(crt('client').raw),
    serverSpki:hash(crt('server').publicKey.export({format:'der',type:'spki'}))});
}
async function main(){
  assert.equal(process.env.RELAY_SYNC_APPROVED,'false');
  https.request=()=>{attempts++;throw Error('Unexpected request');};
  for(const dir of [control,state,archive,home,sessions,project])fs.mkdirSync(dir);
  write(control+'/approver.pub',key);write(control+'/config.json',config);
  const native=crypto.randomUUID();
  let total=history(0,undefined,base);
  for(let i=1;i<=100;i++)total+=history(i,i===1?native:crypto.randomUUID());
  let touches=0;
  const saved=[];
  for(const name of ['openSync','lstatSync','statSync','opendirSync','readFileSync']){
    const fn=fs[name];saved.push(()=>fs[name]=fn);
    fs[name]=function(p,...a){if(String(p).startsWith(home))touches++;return fn(p,...a);};
  }
  const real=fs.realpathSync.native;
  fs.realpathSync.native=p=>{if(String(p).startsWith(home))touches++;return real(p);};
  await assert.rejects(action(audit));
  grant(audit);
  await assert.rejects(action(publish));await assert.rejects(action(preview));
  await assert.rejects(execute(audit,control,hash('wrong')));
  await assert.rejects(run(audit,{end:Date.now()-1}));
  await assert.rejects(run(audit,{network:true}));
  await assert.rejects(run(preview,{history:false,head:hash('test')}));
  grant(audit);fs.appendFileSync(control+'/grant.json','\n');
  await assert.rejects(action(audit));
  write(control+'/config.json',{...config,nodeId:'wrong-'+config.nodeId});
  await assert.rejects(run(audit));
  write(control+'/config.json',config);
  await run('provision');
  await assert.rejects(run('provision'));
  assert.equal(touches,0);assert.equal(attempts,0);
  pass('unauthorized and wrong-node paths never access history or transport');
  const a=await run(audit);
  assert(touches>0);
  for(const restore of saved)restore();
  fs.realpathSync.native=real;
  assert.equal(a.fields.lastActivityAt,undefined);
  assert.equal(a.confirmed,100);assert.equal(a.bytes,total);assert.equal(a.overread,0);
  assert.equal(a.projects.example,100);assert.equal(a.projects.unclassified,1);
  safe(JSON.stringify(a));await assert.rejects(action(audit));
  grant(audit);const output=cli(audit);assert.equal(output.status,0);safe(output.stdout);safe(output.stderr);
  assert(!output.stdout.includes(native));
  grant(audit);
  const fg=spawnSync('/bin/bash',[__dirname+'/foreground.sh',audit,control,anchor,'30'],
    {encoding:'utf8',env:{RELAY_SYNC_APPROVED:'false',PATH:require('node:path').dirname(process.execPath)+':/usr/bin:/bin'}});
  assert.equal(fg.status,0);safe(fg.stdout);safe(fg.stderr);
  pass('strict LF boundary, aggregate-only CLI, independent single-use audit');
  for(const overrides of [{maxFiles:100},{maxBytes:1}]){
    write(control+'/config.json',{...config,...overrides});await assert.rejects(run(preview));
    assert.equal(head().preview,null);
  }
  write(control+'/config.json',{...config,readBlock:256,activity:'mtime'});
  const buffered=await run(audit);assert.equal(buffered.fields.lastActivityAt,101);assert(buffered.overread>0&&buffered.overread<=255*101);
  write(control+'/config.json',config);
  const bad=sessions+'/rollout-bad.jsonl',source=sessions+'/rollout-1.jsonl';
  for(const make of [()=>fs.symlinkSync(source,bad),()=>fs.linkSync(source,bad),
    ()=>write(bad,'{"type":"session_meta"'),()=>write(bad,'{"type":"message","text":"'+marker+'"}\n'),
    ()=>write(bad,'{"type":"session_meta","payload":null}\n'),()=>history('bad',native)]){
    make();await assert.rejects(run(preview));fs.unlinkSync(bad);assert.equal(head().preview,null);
  }
  pass('budgets, links, truncation, non-header and conflicting UUID cannot finalize');
  const initial=head();
  const staged=await run(preview);
  assert.equal(staged.pages,2);assert.equal(staged.changed,101);assert.equal(attempts,0);
  await assert.rejects(run(preview));
  write(control+'/exclusive','locked');await assert.rejects(run(audit));fs.unlinkSync(control+'/exclusive');
  const latest=head(),db=state+'/'+latest.image+'.sqlite',snap=archive+'/'+latest.image+'.snapshot';
  safe(get(db));safe(get(snap));safe(get(control+'/head.json'));
  fs.unlinkSync(db);await assert.rejects(run(preview));
  const backup=get(snap);
  write(snap,get(archive+'/'+initial.image+'.snapshot'));
  await assert.rejects(run('restore'));
  write(snap,backup);
  await assert.rejects(run('restore',{head:hash('stale')}));
  assert((await run('restore')).restored);
  assert.equal(hash(get(db)),latest.image);await assert.rejects(run('restore'));
  pass('exclusive writer, exact snapshot restore, stale and missing state fail closed');
  tlsSetup();
  await assert.rejects(run(publish,{preview:hash('unreviewed')}));
  await assert.rejects(run(publish,{endpoint:hash('wrong')}));
  assert.equal(attempts,0);
  // Test adapter only: change the privileged port to an ephemeral local port.
  // The TLS identity, pinned IP, Host, headers, wire bytes and responses are real.
  const p={...config,mode:'metadata-only',projectIds:['example','unclassified']};
  let remote={nextSeq:1,openScan:null,fullComplete:false},wrong=false,lost=true,repeat=0;
  const events=[],routes=[];
  server=https.createServer({cert:get(control+'/server.crt'),key:get(control+'/server.key'),ca:get(control+'/ca.crt'),
    requestCert:true,rejectUnauthorized:true,minVersion:'TLSv1.3'},async(req,res)=>{
    assert(req.socket.authorized);api.headers(req);
    const route=api.route(req.method,req.url),raw=await api.read(req);
    safe(raw);safe(JSON.stringify(req.rawHeaders));
    const b=api.parse(raw);api.validate(route,b,p);
    routes.push(route);
    let reply={...api.base,...remote};
    if(route==='register')reply={...reply,...api.limits,capabilities:[api.capability],nextSeq:wrong?999:remote.nextSeq};
    if(route==='release')reply={...api.base,released:true};
    if(route==='events'){
      const {agentInstanceId,...body}=b;
      const duplicate=b.seq<remote.nextSeq;
      if(duplicate){assert.deepEqual(body,events.at(-1));repeat++;}
      else{
        assert.equal(b.seq,remote.nextSeq);
        events.push(body);
        remote={nextSeq:b.seq+1,fullComplete:remote.fullComplete||b.final,
          openScan:b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1}};
      }
      if(lost){lost=false;res.writeHead(200,{'Content-Type':'application/json','Content-Length':2});res.end('{}');return;}
      reply={...api.base,...remote,ackSeq:b.seq,duplicate};
    }
    const data=JSON.stringify(reply);
    res.writeHead(200,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(data)});res.end(data);
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  https.request=(options,callback)=>{
    attempts++;
    assert.equal(options.hostname,'127.0.0.1');assert.equal(options.port,443);
    return request({...options,port:server.address().port},callback);
  };
  fs.renameSync(home,home+'.offline');
  wrong=true;await assert.rejects(run(publish));wrong=false;
  assert.equal(events.length,0);
  await assert.rejects(run(publish));assert.equal(head().cursor,0);
  assert.equal(events.length,1);
  const delivered=await run(publish);
  assert.equal(delivered.acks,2);assert(delivered.released);
  assert.equal(events.length,2);assert.equal(repeat,1);assert.equal(routes.at(-1),'release');
  await assert.rejects(run(publish));assert.equal(events.length,2);
  pass('review pin, TLS 1.3 mTLS, inconsistent remote, invalid ACK, exact replay and release without history');
  fs.renameSync(home+'.offline',home);
  const wait=()=>new Promise(done=>setTimeout(done,Math.max(0,head().scanTime+1050-Date.now())));
  await wait();
  assert.equal((await run(preview)).changed,0);
  const prior=events.flatMap(e=>e.sessions).find(s=>s.threadEvidence==='unknown');
  history(0,crypto.randomUUID());
  await wait();assert.equal((await run(preview)).changed,1);
  await run(publish);
  assert.equal(events[2].sync,'delta');assert.equal(events[2].sessions[0].sessionId,prior.sessionId);
  assert.equal(events[2].sessions[0].threadEvidence,'session_meta');
  await wait();
  const old=get(source);
  fs.renameSync(source,base+'/previous');
  write(source,old);
  await assert.rejects(run(preview));
  fs.unlinkSync(source);fs.renameSync(base+'/previous',source);
  history(1,crypto.randomUUID());await assert.rejects(run(preview));
  assert.equal(head().preview,null);
  pass('unchanged delta, stable upgrade, physical replacement and UUID conflict');
}
main().then(()=>console.log('PASS',groups,'production groups')).catch(e=>{
  console.error('FAIL group',groups+1,e.code||'TEST',e.stack?.match(/test\.cjs:\d+/)?.[0]||'');
  process.exitCode=1;
}).finally(()=>{
  https.request=request;
  server?.close();
  fs.rmSync(base,{recursive:true,force:true});
});
