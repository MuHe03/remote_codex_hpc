'use strict';
process.umask(0o077);
const {Lab,guard,assert,wait,base}=require('./lab.cjs'),{Chain}=require('./chain.cjs');
const fs=require('fs'),{spawn,execFileSync}=require('child_process'),{once}=require('events');
const {DatabaseSync}=require('node:sqlite'),{createHash}=require('crypto');
guard();
const v=require('../paths.cjs').sender();
const {generate}=require(v+'/lab.cjs'),{uuid,tag}=require(v+'/../fixtures.cjs');
const now=()=>performance.now(),round=x=>+x.toFixed(2);
const mem=(pid,k='VmHWM')=>{try{return +fs.readFileSync('/proc/'+pid+'/status','utf8').match(new RegExp(k+':\\s+(\\d+)'))[1];}catch{return 0;}};
const cg='/sys/fs/cgroup'+fs.readFileSync('/proc/self/cgroup','utf8').trim().split('::')[1];
const cpu=()=>{try{return +fs.readFileSync(cg+'/cpu.stat','utf8').match(/usage_usec (\d+)/)[1]/1000;}catch{return 0;}};
const memory=()=>{try{return Math.ceil(+fs.readFileSync(cg+'/memory.current')/1024);}catch{return 0;}};
const checkFile=(f,cb)=>{const db=new DatabaseSync(f,{readOnly:true});try{return cb(db);}finally{db.close();}};
const hash=b=>createHash('sha256').update(b).digest('hex');
const emit=(test,info)=>console.log(JSON.stringify({test,...info}));
const scan=(b,where)=>{if(b.includes('SYNTH_PRIVATE_')||b.includes('/tmp/catalog-v1-')||b.includes('rollout-'))throw Error('privacy-'+where);};
const filter=(a,k)=>a.filter(r=>r.op===k);
function setup(n,options={}){
 const t=generate(n,{port:19443,...options});
 execFileSync(process.execPath,[v+'/policy.cjs',t.dir],{stdio:'ignore'});
 t.pin=JSON.parse(fs.readFileSync(t.dir+'/test-pins.json'));
 t.fileDB=t.dir+'/state/'+t.o.hostId+'.sqlite';
 return t;
}
function inspectDisk(dir){
 for(const file of fs.readdirSync(dir)){
  const p=dir+'/'+file;
  if(fs.statSync(p).isFile())scan(fs.readFileSync(p),'disk');
 }
}
function local(t){
 return checkFile(t.fileDB,d=>{
  const get=k=>JSON.parse(d.prepare('select value from kv where name=?').get(k).value);
  const count=k=>d.prepare('select count(*) n from '+k).get().n;
  return {next:get('progress').nextSeq,open:get('progress').openScan?.nextPage??null,complete:get('progress').fullComplete,
    pending:count('pending'),committed:count('committed'),acknowledged:count('acknowledged'),paused:get('paused'),inFlight:get('page')?.body.seq??null};
 });
}
class Suite{
 constructor(t){
  this.t=t;
  this.lab=new Lab(fs.mkdtempSync('/tmp/isolated-relay-'),t.dir+'/test-pins.json');
  this.db=this.lab.dir+'/portal-library.sqlite';
  this.chain=new Chain(this.lab,{ca:t.dir+'/ca.crt',cert:t.dir+'/server.crt',key:t.dir+'/server.key'});
  this.chain.inspect=bytes=>scan(bytes,'service-api');
 }
 async start(){await this.lab.start();await this.chain.start();}
 async stop(){await this.chain.close();}
 remote(t=this.t){
  return checkFile(this.db,d=>{
   const r=d.prepare('select * from meta_stream where hostId=?').get(t.o.hostId);
   const row=d.prepare("select count(*) n,max(lastObservedAt) latest,sum(presence='not_seen') missing from meta_observation where origin=?").get(r.origin);
   return {next:r.nextSeq,complete:!!r.fullComplete,open:r.nextPage,...row};
  });
 }
 compare(t=this.t){
  const l=local(t),r=this.remote(t);assert.equal(l.next,r.next);assert.equal(l.open,r.open);assert.equal(l.complete,r.complete);
  assert.equal(l.pending,0);assert.equal(l.committed,r.n);
  checkFile(t.fileDB,d=>checkFile(this.db,server=>{
   const rows=server.prepare('SELECT s.sessionId,s.confirmed,m.projectId,m.lastObservedAt FROM sources s JOIN meta_observation m ON m.sourceId=s.id JOIN meta_stream a ON a.origin=s.origin WHERE a.hostId=?').all(t.o.hostId);
   const set=new Map(d.prepare('SELECT s.*,c.digest FROM source s JOIN committed c ON c.id=s.id').all().map(x=>[x.id,x]));
   for(const x of rows){
    const a=set.get(x.sessionId);assert(a&&a.stamp===x.lastObservedAt&&(a.native||'')===x.confirmed);
    const found=this.snap?.get(x.sessionId);if(found)assert(found===a.digest);
    set.delete(x.sessionId);
   }
   assert.equal(set.size,0);
  }));
  return {local:l,remote:r};
 }
 run(op='once',t=this.t,options={}){
  const start=now(),startCpu=cpu(),calls=this.chain.calls,offset=calls.length;
  const proc=spawn(process.execPath,['--disable-warning=ExperimentalWarning','main.cjs',op,t.dir],{
   cwd:v,stdio:['ignore','pipe','pipe'],env:{PATH:process.env.PATH,HOME:'/tmp',RELAY_SYNC_APPROVED:'false',TEST_ONLY:tag+'env'}});
  this.proc=proc;let out='',err='',peak=0,total=0,rss=0;
  proc.stdout.on('data',c=>out+=c);proc.stderr.on('data',c=>err+=c);
  const meter=setInterval(()=>{
   peak=Math.max(peak,mem(proc.pid));total=Math.max(total,memory());
   rss=Math.max(rss,[proc.pid,this.chain.child.pid,this.lab.proc.pid].reduce((s,p)=>s+mem(p,'VmRSS'),0));
  },40);
  return once(proc,'close').then(async([code,signal])=>{
   clearInterval(meter);const elapsed=round(now()-start);
   await wait(40);
   scan(out+err,'sender-output');
   const trace=calls.slice(offset),events=filter(trace,'events');
   assert(trace.every(x=>!x.marker&&!x.claim&&x.op!=='denied'&&x.framing==='length'&&x.tls==='TLSv1.3'));
   for(const x of events)if(x.snap){
    this.snap??=new Map();
    if(x.status===200)for(const [k,h] of x.snap)this.snap.set(k,h);
    delete x.snap;
   }
   let stats={};try{stats=JSON.parse(out.trim());}catch{}
   const reason=err.match(/^[A-Z_]+$/m)?.[0];
   const summary={op,code,signal,reason,elapsed,peak,total,rss,cgroupCpuMs:round(cpu()-startCpu),
    req:trace.reduce((s,r)=>s+r.reqBytes,0),res:trace.reduce((s,r)=>s+r.responseBytes,0),
    calls:trace.length,pages:events.length,gwMs:round(trace.reduce((s,r)=>s+r.ms,0)),scan:stats.rounds?.[0]?.scanMs,
    stage:stats.rounds?.[0]?.stageMs,send:stats.rounds?.[0]?.deliveryMs,encode:stats.encodeMs,recovery:stats.recoveryMs};
   if(options.trace)emit(options.trace,{summary,trace});
   if(options.fail)assert(code!==0);else if(code!==0)throw Error('SENDER_'+(reason||signal||code));
   return {summary,trace,events};
  });
 }
 async edit(id,action,args){const d=await this.lab.api({view:'detail',id});await this.lab.api({},{id,action,revision:d.revision,...args});}
 async annotate(id){
  await this.edit(id,'edit',{alias:'Saved',projectId:'manual',projectName:'Private group'});
  await this.edit(id,'favorite',{value:true});await this.edit(id,'archived',{value:true});
 }
 async saved(id){
  const {item:i}=await this.lab.api({view:'detail',id});
  assert(i.alias==='Saved'&&i.projectId==='manual'&&i.favorite&&i.archived);
 }
}
async function main(fn){
 try{await fn();}catch(e){console.error('FAIL',e.code||e.name,/^SENDER_|^privacy-/.test(e.message)?e.message:'',e.stack?.split('\n').filter(x=>x.includes('/acceptance/')).slice(-4));process.exitCode=1;}
}
module.exports={Suite,setup,local,scan,inspectDisk,main,assert,wait,now,round,mem,emit,base,uuid,tag,v,filter,checkFile,hash};
