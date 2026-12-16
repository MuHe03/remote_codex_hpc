'use strict';
const {Suite,setup,local,main,assert,wait,emit,inspectDisk,checkFile}=require('./suite.cjs'),fs=require('fs');
main(async()=>{
 const t=setup(101),s=new Suite(t);
 const sql=q=>checkFile(s.db,d=>d.prepare(q).all());
 const stamps=()=>new Map(sql('SELECT sourceId,lastObservedAt FROM meta_observation').map(x=>[x.sourceId,x.lastObservedAt]));
 const latest=()=>sql('SELECT instanceId FROM origins')[0].instanceId;
 const online=async()=> (await s.lab.api()).origins.some(x=>x.online);
 const interrupt=async op=>{
  await s.chain.fault('hold');const off=s.chain.calls.length;
  const work=s.run(op,t,{fail:true,trace:'held-'+op});
  for(let i=0;i<1500&&!s.chain.calls.slice(off).some(r=>r.op==='events');i++)await wait(10);
  s.proc.kill('SIGKILL');const x=await work;assert.equal(x.summary.signal,'SIGKILL');
  assert.equal(x.events[0].status,200);
  inspectDisk(t.dir+'/state');inspectDisk(s.lab.dir);
  emit('crash',{local:local(t),remote:s.remote(),online:await online()});
  return x.events[0];
 };
 try{
  await s.start();await s.run('init');
  const a=await interrupt('once'),before=s.remote(),instance=latest(),snapshot=stamps();
  assert.equal(before.open,2);assert.equal(before.n,100);assert.equal(local(t).committed,0);
  assert(await online());
  await s.chain.stop();await s.chain.start();
  const busy=await s.run('once',t,{fail:true,trace:'busy'});
  assert.equal(busy.summary.reason,'INSTANCE_BUSY');assert.equal(busy.trace[0].status,409);
  await s.lab.stop();await s.lab.start();
  assert.deepEqual(before,s.remote());assert(!(await online()));
  const first=await s.run('once',t,{trace:'resume'});
  assert(first.events[0].duplicate&&first.events[0].batch===a.batch&&instance!==latest());
  const after=stamps();for(const [k,v] of snapshot)assert.equal(after.get(k),v);
  emit('recovered',{...s.compare(),sameStamp:snapshot.size,instanceChanged:true,leaseCleared:true});
  const id=(await s.lab.api()).items[0].id;
  await s.annotate(id);
  await s.chain.fault('413');
  const split=await s.run('full',t,{trace:'split'});
  assert.deepEqual(split.events.map(x=>[x.n,x.seq,x.status]),[[100,3,413],[50,3,200],[50,4,200],[1,5,200]]);
  assert.notEqual(split.events[0].batch,split.events[1].batch);
  s.compare();await s.saved(id);
  fs.renameSync(t.file(1),t.dir+'/parked');t.write(102);t.write(103);
  await interrupt('full');assert.equal(s.remote().missing,0);assert.equal(local(t).committed,101);
  fs.renameSync(t.dir+'/parked',t.file(1));
  await s.lab.stop();await s.lab.start();await s.run('once',t,{trace:'restore'});
  assert.equal(s.remote().missing,0);assert.equal(s.remote().n,103);
  emit('restored',{...s.compare()});await s.saved(id);
  const old=s.remote();t.write(3,'nested');
  await s.chain.fault('repeat503');
  const paused=await s.run('once',t,{fail:true,trace:'503'});
  assert.equal(paused.summary.reason,'PAUSED');assert.equal(paused.events.length,5);
  assert(paused.events.every(x=>x.status===503)&&local(t).paused);
  await s.chain.fault('');
  assert.equal((await s.run('once',t,{fail:true})).trace.length,0);
  assert.deepEqual(old,s.remote());
  await s.run('resume');await s.run('once',t,{trace:'unpause'});s.compare();
  assert.equal(sql("SELECT count(*) n FROM meta_observation WHERE projectId='nested'")[0].n,1);
  fs.renameSync(t.fileDB,t.fileDB+'.safe');
  for(const mode of ['missing','corrupt']){
   if(mode==='corrupt')fs.writeFileSync(t.fileDB,'unreadable synthetic database');
   const err=await s.run('once',t,{fail:true,trace:mode});assert.equal(err.trace.length,0);
  }
  fs.renameSync(t.fileDB+'.safe',t.fileDB);
  await s.saved(id);
  assert.equal((await s.lab.api({view:'tree'})).counts.total,103);
  emit('verified',{...s.compare(),annotations:true,logical:103});
 }finally{await s.stop();}
});
