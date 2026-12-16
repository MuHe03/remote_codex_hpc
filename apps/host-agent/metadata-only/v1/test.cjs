'use strict';
process.umask(0o077);
const assert=require('node:assert/strict'),fs=require('node:fs');
const {spawnSync,spawn}=require('node:child_process');
const {lab,generate,clean,example}=require('./lab.cjs');
const {sender}=require('./sender.cjs'),{load}=require('./sandbox.cjs');
const {api,response,encode}=require('./protocol.cjs');
const {state,fit}=require('./state.cjs');
const {transport}=require('./transport.cjs');
const {uuid,tag,row}=require('../fixtures.cjs');
const wait=ms=>new Promise(ok=>setTimeout(ok,ms));
const tests=[];
function test(name,run){tests.push([name,run]);}
async function using(n,run,options,ip){
  const t=await lab(n,options,ip);
  try{await run(t);}finally{t.end();}
}
async function session(t,run){
  const c=sender(t.c);
  try{await c.start();await run(c);}finally{await c.close();}
}
const go=t=>session(t,c=>c.cycle());
function cli(...args){
  return spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',...args],
    {cwd:__dirname,env:{TEST_CANARY:tag},encoding:'utf8'});
}
function sample(name,data){
  if(process.argv[2]==='samples')fs.writeFileSync(name+'.json',JSON.stringify(data,null,2)+'\n',{flag:'wx'});
}
test('strict negotiation, validation and byte boundaries',async()=>{
  const r=require('./contract/register.response.json');
  for(const k of Object.keys(r)){
    for(const v of [undefined,k==='version'?2:k==='capabilities'?['metadata.discovery.v2']:'unexpected'])
      assert.throws(()=>response('register',200,Buffer.from(JSON.stringify({...r,[k]:v}))));
  }
  for(const [status,code] of [[400,'INVALID'],[415,'MEDIA'],[403,'DENIED'],[422,'PROTOCOL'],[503,'UNAVAILABLE']]){
    const raw=Buffer.from(JSON.stringify({ok:false,code}));
    assert.throws(()=>response('events',status,raw),{code});
    assert.throws(()=>response('events',302,raw),{code:'BAD_RESPONSE'});
  }
  assert.equal(fit([1,2],a=>a.length*131072),2);
  assert.equal(fit([1,2],a=>a.length*131072+1),1);
  assert.throws(()=>fit([1],()=>262145));
  assert.equal(fit(Array(101),()=>1),100);
  const exact=Buffer.from('{}'+' '.repeat(262142));
  api.parse(exact);assert.throws(()=>api.parse(Buffer.concat([exact,Buffer.from(' ')])));
  const policy=[...api.pins(fs.readFileSync(__dirname+'/contract/policy.json')).values()][0];
  const b=require('./contract/full-1.request.json');
  for(const item of [{candidateUUID:uuid(9)},{title:tag},{writerActive:null},{threadEvidence:{raw:tag}}]){
    const bad={...b,sessions:[{...b.sessions[0],...item}]};
    assert.throws(()=>encode('events',bad,policy));
  }
  for(const file of Object.keys(require.cache))assert(!/\/(tailer|assistantCursor|commands|runner|agent)\.[cm]?js$/.test(file));
});
test('actual four HTTPS requests, privacy, cold restart and project change',()=>using(1,async t=>{
  await session(t,async c=>{
    await c.cycle();await c.cycle();await wait(280);
    assert.equal(t.commits,1);
  });
  for(const k of ['register','heartbeat','events','release']){assert(t.samples[k]);sample(k,t.samples[k]);}
  sample('example.config',example);
  const x=t.events[0].sessions[0];assert.equal(x.nativeThreadId,uuid(1));assert.notEqual(x.sessionId,uuid(1));
  assert.equal(x.projectId,'analysis');
  await go(t);assert.equal(t.commits,1);
  t.write(1,'nested');await go(t);const b=t.events.at(-1);
  assert.equal(b.sync,'delta');assert.equal(b.sessions[0].projectId,'nested');
  assert.equal(b.sessions[0].sessionId,x.sessionId);assert(b.sessions[0].observedAt>x.observedAt);
  fs.renameSync(t.file(1),t.file(1).replace('rollout-','rollout-moved-'));
  await session(t,c=>c.cycle(true));assert.equal(t.events.at(-1).sessions[0].sessionId,x.sessionId);
}));
test('100+1, non-empty delta, lost ACK, relay lease loss and resumable split',()=>using(101,async t=>{
  t.faults.push('lost','restart');
  await session(t,async c=>{
    await c.cycle();
    assert.equal(c.stats.duplicates,1);
    assert.equal(t.commits,2);
    assert.deepEqual(t.events.map(e=>[e.page,e.seq,e.sessions.length,e.final]),[[1,1,100,false],[1,1,100,false],[2,2,1,true]]);
    t.write(1,'nested');t.write(2,'nested');t.faults.push([413,'TOO_LARGE']);
    await c.cycle();assert.equal(t.commits,4);assert.equal(t.events.at(-1).sync,'delta');
    assert.equal(t.events.at(-1).sessions.length,1);
  });
}));
test('empty full and no empty delta',()=>using(0,async t=>{
  await session(t,async c=>{await c.cycle();await c.cycle();});
  assert.equal(t.commits,1);assert(t.events[0].final);assert.equal(t.events[0].sessions.length,0);
}));
test('unknown upgrades, conflicting evidence and blocked replacement',()=>using(1,async t=>{
  t.write(1,'project',null);await go(t);
  const x=t.events[0].sessions[0];assert.equal(x.threadEvidence,'unknown');
  assert(!('nativeThreadId' in x));assert(!JSON.stringify(t.events).includes(uuid(1)));
  t.write(1);await go(t);assert.equal(t.events[1].sessions[0].sessionId,x.sessionId);
  t.write(1,'project',uuid(8));await assert.rejects(go(t),{code:'IDENTITY_CONFLICT'});
  fs.renameSync(t.file(1),t.dir+'/old');t.write(1,'project',null);
  await assert.rejects(go(t),{code:'REPLACEMENT_REVIEW'});
  assert.equal(t.commits,2);
}));
test('time quarantine and malformed/incomplete scans',()=>using(1,async t=>{
  const a=row(uuid(1),t.dir+'/other');a.timestamp='2026-01-01T00:00:00Z';
  fs.writeFileSync(t.file(1),JSON.stringify(a)+'\n');await go(t);
  const x=t.events[0].sessions[0];assert.equal(x.projectId,'unclassified');assert(!('createdAt'in x));
  fs.writeFileSync(t.file(2),'{"invalid":"'+tag);
  await assert.rejects(go(t),{code:'INCOMPLETE'});
  fs.unlinkSync(t.file(2));fs.symlinkSync(t.file(1),t.file(2));
  await assert.rejects(go(t),{code:'INCOMPLETE'});assert.equal(t.commits,1);
}));
test('exclusive source, out-of-order ACK, progress conflict, lost/corrupt state',()=>using(1,async t=>{
  const store=state(t.c);const f=store.file;
  try{
    assert.throws(()=>state(t.c));assert.throws(()=>state(t.c,true));
    assert.throws(()=>store.reconcile({nextSeq:4,openScan:null,fullComplete:false}));
  }finally{store.close();}
  t.faults.push([403,'DENIED']);await assert.rejects(go(t),{code:'DENIED'});
  const db=state(t.c);
  try{
    assert.equal(db.get('progress').nextSeq,1);assert(db.get('page').sent);
    assert.throws(()=>db.ack({ackSeq:2}),{code:'ACK_CONFLICT'});
  }finally{db.close();}
  await go(t);assert.equal(t.commits,1);
  fs.writeFileSync(f,'damaged');assert.throws(()=>state(t.c));
  fs.unlinkSync(f);assert.throws(()=>state(t.c));assert.throws(()=>state(t.c,true));
}));
test('busy, invalid capabilities and unsafe server progress',()=>using(0,async t=>{
  t.busy=true;await assert.rejects(go(t),{code:'INSTANCE_BUSY'});t.busy=false;
  t.negotiation={capabilities:[]};await assert.rejects(go(t),{code:'BAD_RESPONSE'});
  t.negotiation={nextSeq:9};await assert.rejects(go(t),{code:'PROGRESS_CONFLICT'});
  assert.deepEqual(t.calls,['register','register','register']);
}));
test('TLS IP SAN mismatch',()=>using(0,async t=>{
  await assert.rejects(go(t),{code:'ERR_TLS_CERT_ALTNAME_INVALID'});assert.equal(t.calls.length,0);
},{},'127.0.0.2'));
test('node heartbeat with history missing',()=>using(1,async t=>{
  fs.renameSync(t.dir+'/history',t.dir+'/unused');
  await session(t,async c=>{await c.cycle(true);await wait(310);assert.equal(c.stats.rounds.length,0);});
  assert(t.calls.includes('heartbeat'));assert.equal(t.commits,0);
},{role:'node'}));
test('synthetic grants, no fallback, redacted CLI, no external resource',async()=>{
  assert.throws(()=>load('/outside/'+tag));assert.throws(()=>transport({}));assert.throws(()=>sender({}));
  const t=generate(1);
  try{
    assert.equal(cli('policy.cjs',t.dir).status,0);
    assert.equal(api.pins(fs.readFileSync(t.dir+'/test-pins.json')).size,1);
    for(const denied of ['real-scan','real-sync','body','execute','resume']){
      t.o.approval=denied;t.save();assert.throws(()=>load(t.dir));
    }
    t.o.approval='synthetic-dry-v1';t.save();
    const dry=load(t.dir,true);assert.throws(()=>transport(dry));assert.throws(()=>state(dry,true));
    assert.equal(cli('dry.cjs',t.dir).status,0);
    const out=cli('main.cjs','once',t.dir);assert.equal(out.status,1);clean(out.stdout+out.stderr,t.dir);
    t.o.approval=example.approval;t.o.history='../'+tag;t.save();assert.throws(()=>load(t.dir));
    t.o.history='history';t.o.remote=tag;t.save();assert.throws(()=>load(t.dir));
  }finally{t.cleanup();}
});
test('separate source queues, same profile x3 and other profile',async()=>{
  const ids=new Set(),keys=new Set(),shared=generate(1);
  try{
  for(const [nodeId,profileId] of [['g1','home'],['g2','home'],['g3','home'],['g1','second']]){
    await using(0,async t=>{
      // One inode, one directory, three distinct test credentials and stores.
      fs.rmdirSync(t.dir+'/history/sessions');fs.rmdirSync(t.dir+'/history');
      fs.renameSync(shared.dir+'/history',t.dir+'/history');
      try{await go(t);}finally{fs.renameSync(t.dir+'/history',shared.dir+'/history');}
      const b=t.events[0],x=b.sessions[0];
      assert.equal(b.nodeId,nodeId);assert.equal(b.seq,1);
      keys.add([b.serverId,b.profileId,x.nativeThreadId].join('/'));ids.add(x.sessionId);
    },{nodeId,profileId,hostId:'demo-'+nodeId+'-'+profileId});
  }
  assert.equal(ids.size,4);assert.equal(keys.size,2);
  }finally{shared.cleanup();}
});
test('restart before ACK after remote commit via SIGKILL',()=>using(101,async t=>{
  t.faults.push('lost');
  const p=spawn(process.execPath,['--disable-warning=ExperimentalWarning','main.cjs','once',t.dir],
    {cwd:__dirname,env:{TEST_CANARY:tag},stdio:['ignore','pipe','pipe']});
  let output='';for(const stream of [p.stdout,p.stderr])stream.on('data',x=>{output+=x;});
  const ended=new Promise(ok=>p.once('close',(_,sig)=>ok(sig)));
  try{for(let i=0;i<300&&!t.commits;i++)await wait(10);}finally{p.kill('SIGKILL');}
  assert.equal(await ended,'SIGKILL');assert.equal(t.commits,1);clean(output,t.dir);
  await go(t);assert.equal(t.commits,2);
  assert.notEqual(t.events[0].agentInstanceId,t.events[1].agentInstanceId);
  assert.equal(t.events[0].batchId,t.events[1].batchId);
}));
test('disconnect, ordering, protocol refusal and recovery',()=>using(1,async t=>{
  t.faults.push('disconnect',[409,'OUT_OF_ORDER'],[422,'PROTOCOL']);
  await assert.rejects(go(t),{code:'PROTOCOL'});assert.equal(t.commits,0);
  await go(t);assert.equal(t.commits,1);
}));
test('heartbeat refusal is terminal, no discovery',()=>using(1,async t=>{
  t.rejectBeat=[403,'DENIED'];
  await assert.rejects(session(t,async c=>{await wait(350);await c.cycle();}),{code:'DENIED'});
  assert.equal(t.commits,0);
}));
test('bad CA and no alternate transport',()=>using(1,async t=>{
  const other=generate(0);
  try{
    fs.copyFileSync(other.dir+'/ca.crt',t.dir+'/ca.crt');
    await assert.rejects(go(t));
    assert.equal(t.calls.length,0);
  }finally{other.cleanup();}
}));
test('incomplete budget prevents final and overlapping scans refused',()=>using(2,async t=>{
  await session(t,async c=>{
    const attempt=c.cycle();await assert.rejects(c.cycle(),{code:'NOT_READY'});
    await assert.rejects(attempt);
  });
  assert.equal(t.commits,0);
},{maxFiles:1}));
test('resuming locally committed page with open remote scan',()=>using(101,async t=>{
  t.faults.push(null,[409,'BATCH_CONFLICT']);
  await assert.rejects(go(t),{code:'BATCH_CONFLICT'});
  const db=state(t.c);
  try{
    assert.equal(db.get('progress').openScan.nextPage,2);
    assert.throws(()=>db.reconcile({nextSeq:2,fullComplete:false,openScan:null}));
  }finally{db.close();}
  await go(t);
  assert.equal(t.commits,2);assert.equal(t.events[0].scanId,t.events[1].scanId);
}));
test('trusted event projection is explicit and candidate never confirms',()=>using(0,async t=>{
  const cfg=require('../config.cjs').configure({serverId:'demo',hostSuffix:'catalog',
    profiles:[{profileId:'home',home:t.c.home,projects:t.c.projects}]},'g1');
  const event={method:'thread/started',params:{thread:{id:uuid(123),cwd:t.dir+'/project',
    createdAt:1730000000,updatedAt:1730000020,title:tag}}};
  const r=require('../model.cjs').trustedThreadStarted(cfg,cfg.profiles[0],'a'.repeat(32),event);
  const out=require('./protocol.cjs').row(cfg,t.c.policy,r,uuid(9),{omitted:0});
  clean(JSON.stringify(out),t.dir);
  assert.equal(out.threadEvidence,'thread.id');assert.equal(out.activitySource,'thread.id');
  assert.equal(out.nativeThreadId,uuid(123));
}));
test('heartbeat activity during a busy cycle is not worker shutdown',()=>using(1,async t=>{
  const client=sender(t.c);
  try{
    await client.start();t.faults.push('lost');await client.cycle();
  }finally{
    const stats=await client.close();
    assert(stats.heartbeat.count>0&&Number.isFinite(stats.heartbeat.delay));
  }
}));
test('index without stable identity cannot be assigned by position',()=>using(0,async t=>{
  fs.writeFileSync(t.dir+'/history/session_index.jsonl','{}\n');
  await assert.rejects(go(t),{code:'INCOMPLETE'});
  assert.equal(t.commits,0);
}));
test('five consecutive failures pause, explicit resume',()=>using(1,async t=>{
  t.faults.push(...Array(5).fill([503,'UNAVAILABLE']));
  await assert.rejects(go(t),{code:'PAUSED'});
  assert.equal(t.calls.filter(a=>a==='events').length,5);
  await assert.rejects(go(t),{code:'PAUSED'});
  assert.equal(cli('main.cjs','resume',t.dir).status,0);
  await go(t);assert.equal(t.commits,1);
}));
(async()=>{
  for(const [name,run] of tests){
    try{await run();console.log('PASS',name);}
    catch(e){console.error('FAIL',name,e.name,e.code==='ERR_ASSERTION'?'assertion':'stopped');process.exitCode=1;return;}
  }
  console.log('PASS',tests.length,'groups');
})();
