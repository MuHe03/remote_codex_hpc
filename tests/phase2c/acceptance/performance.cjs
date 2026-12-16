'use strict';
const {Suite,setup,main,assert,mem,now,round,emit,inspectDisk,filter}=require('./suite.cjs');
const fs=require('fs');
main(async()=>{
 const n=Number(process.argv[2]);assert([101,1000,5000,10000].includes(n));
 const t=setup(n),s=new Suite(t);
 try{
  await s.start();
  const trace=name=>n===101?{trace:name}:{};
  const init=await s.run('init',t,trace('init'));
  const full=await s.run('once',t,trace('full'));
  assert.equal(full.events.length,Math.ceil(n/100));
  if(n===101)assert.deepEqual(full.events.map(x=>x.n),[100,1]);
  assert(full.events.at(-1).full&&full.events.at(-1).open===null);
  const gw=mem(s.chain.child.pid),ingestPeak=mem(s.lab.proc.pid);
  const times=fs.readFileSync(s.lab.dir+'/times.jsonl','utf8').trim().split('\n').map(JSON.parse);
  assert.equal(times.length,Math.ceil(n/100));
  const sum=k=>round(times.reduce((s,r)=>s+r[k],0));
  const a=now(),page=await s.lab.api(),pageMs=round(now()-a),bytes=s.lab.bytes;
  const tree=await s.lab.api({view:'tree'});
  assert.equal(tree.counts.total,n);assert(page.origins.every(o=>!o.online));
  assert(page.items.every(i=>i.runtimeStatus==='unknown'&&i.writerActive===null&&i.runningNode===null));
  const synced=s.compare();
  const second=await s.run('once',t,trace('unchanged'));assert.equal(second.events.length,0);
  t.write(1,'nested');
  const delta=await s.run('once',t,trace('delta'));
  assert.equal(delta.events.length,1);assert.equal(delta.events[0].n,1);assert.equal(delta.events[0].kind,'delta');
  assert.equal((await s.lab.api({project:'nested'})).items.length,1);
  s.compare();
  t.write(2,'nested');await s.chain.fault('lost');
  const recovered=await s.run('once',t,trace('lost'));
  assert.equal(recovered.events.length,2);assert(recovered.events[1].duplicate);
  assert.equal(recovered.events[0].batch,recovered.events[1].batch);
  const final=s.compare();
  emit('performance',{n,initMs:init.summary.elapsed,full:full.summary,txMs:sum('tx'),tempMs:sum('temp'),relayMs:sum('ms'),
   gwKiB:gw,relayIngestKiB:ingestPeak,relayKiB:mem(s.lab.proc.pid),pageMs,bytes,logical:tree.counts.total,
   senderDB:fs.statSync(t.fileDB).size,relayDB:fs.statSync(s.db).size,
   unchanged:second.summary,delta:delta.summary,recovery:recovered.summary,synced,final});
  if(n===101){
   const id=page.items[0].id;
   await s.annotate(id);const forced=await s.run('full',t,trace('forced'));
   assert.equal(forced.events.length,2);
   await s.saved(id);
   await s.lab.stop();await s.lab.start();await s.saved(id);
   assert.equal((await s.lab.api({view:'tree'})).counts.total,101);
   emit('restart',{...s.compare(),saved:true,logical:101});
  }
  inspectDisk(t.dir+'/state');inspectDisk(s.lab.dir);
 }finally{await s.stop();}
});
