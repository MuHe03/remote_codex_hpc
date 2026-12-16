'use strict';
const {guard,assert,reg,first,row,policy}=require('./lab.cjs'),fs=require('fs'),{createHash}=require('crypto');
guard();
const [variant,count,trial]=process.argv.slice(2),n=Number(count);
assert(['source','baseline'].includes(variant)&&[1000,10000].includes(n)&&/^[12]$/.test(trial));
const rootDir=variant==='source'?require('./lab.cjs').source:fs.realpathSync(process.env.BASELINE_ROOT);
const {PortalLibrary}=require(rootDir+'/apps/relay/portal-library');
const root=fs.mkdtempSync('/tmp/paired-');
const db=new PortalLibrary(root,()=>null);
const now=()=>performance.now(),round=x=>+x.toFixed(3);
const io=()=>+fs.readFileSync('/proc/self/io','utf8').match(/^write_bytes: (\d+)/m)[1];
let tx=0,projection=0,groups=0,changes=0,queries=0;
const txfn=db.transaction.bind(db);
db.transaction=fn=>{const t=now();const r=txfn(fn);tx+=now()-t;return r;};
if(db.pages){
 const sync=db.pages.sync.bind(db.pages),rebuild=db.pages.rebuild.bind(db.pages);
 db.pages.rebuild=(ctx,set)=>{groups+=set.size;return rebuild(ctx,set);};
 db.pages.sync=()=>{
   const t=now();changes+=db.stmt('select count(*) as n from dirty').get().n;
   const r=sync();projection+=now()-t;return r;
 };
}
const calls=db.view.bind(db);
db.view=(...a)=>{if(!a[1])queries++;return calls(...a);};
const uuid=(i,code)=>code+'0000000-0000-4000-8000-'+String(i).padStart(12,'0');
const gen=k=>({...first,seq:k,page:k,batchId:uuid(k,4),final:k*100===n,sessions:Array.from({length:100},(_,i)=>({
 ...row,sessionId:uuid(k*100+i,1),nativeThreadId:uuid(k*100+i,2),projectId:i%3?'demo-project':'analysis'}))});
const bench=[],hash=createHash('sha256');
db.metadata.ingest('register',reg,policy);
const init=now(),cpu=process.cpuUsage(),bytes=io();
for(let k=1;k<=n/100;k++){
 if(now()-init>25000&&k%20===0)db.metadata.ingest('heartbeat',reg,policy);
 const batch=gen(k);hash.update(JSON.stringify(batch));tx=projection=groups=changes=0;
 const start=now(),w=io(),u=process.cpuUsage();
 const r=db.metadata.ingest('events',batch,policy);
 const dt=now()-start,c=process.cpuUsage(u);
 assert.equal(r.ackSeq,k);
 bench.push([k,round(dt),round(tx),round(projection),changes,groups,round((c.user+c.system)/1000),io()-w]);
}
const elapsed=now()-init,d=process.cpuUsage(cpu);
const t=now(),page=db.pages?db.pages.request(new URLSearchParams()):db.poll();
const size=Buffer.byteLength(JSON.stringify(page)),read=now()-t;
assert.equal(page.items.length,db.pages?50:n);
const treeTime=now();
if(db.pages)assert.equal(db.pages.request(new URLSearchParams({view:'tree'})).counts.total,n);
const total=i=>round(bench.reduce((s,r)=>s+r[i],0));
const q=bench.length/5,avg=a=>round(a.reduce((s,r)=>s+r[1],0)/a.length);
const record={variant,n,trial,hash:hash.digest('hex'),wall:round(elapsed),ingest:total(1),tx:total(2),projection:total(3),dirty:total(4),groups:total(5),fullViewsDuringImport:queries-(db.pages?0:1),cpu:round((d.user+d.system)/1000),writes:io()-bytes,first20:avg(bench.slice(0,q)),last20:avg(bench.slice(-q)),read:round(read),size,treeMs:db.pages?round(now()-treeTime):null,peakKiB:process.resourceUsage().maxRSS};
console.log(JSON.stringify(record));
fs.writeFileSync(require('../paths.cjs').output()+'/ab-'+variant+'-'+n+'-'+trial+'.json',JSON.stringify({record,columns:['page','ingestMs','txMs','projectionMs','dirty','groups','cpuMs','writeBytes'],bench}));
db.close();
