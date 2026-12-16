'use strict';
const {Suite,setup,main,assert,wait,emit,inspectDisk,filter,local,v,scan,tag}=require('./suite.cjs');
const fs=require('fs'),{execFileSync}=require('child_process');
function roots(rows){
 const a=rows.map(([serverId,profileId,nodeId,role='index'])=>setup(1,{hostId:[serverId,nodeId,profileId].join('-'),serverId,profileId,nodeId,role,heartbeatMs:350}));
 const t=a[0];
 const pins={...t.pin};
 for(const [n,u] of a.entries()){
  if(!n)continue;
  fs.copyFileSync(t.dir+'/ca.crt',u.dir+'/ca.crt');
  execFileSync('openssl',['x509','-req','-in','client.csr','-CA','ca.crt','-CAkey',t.dir+'/ca.key','-set_serial',String(n+10),'-days','1','-extfile','ext','-out','client.crt'],{cwd:u.dir,stdio:'ignore'});
  fs.renameSync(u.dir+'/test-pins.json',u.dir+'/unused.json');
  execFileSync(process.execPath,[v+'/policy.cjs',u.dir],{stdio:'ignore'});
  const pin=JSON.parse(fs.readFileSync(u.dir+'/test-pins.json'))[u.o.hostId];
  if(u.o.role==='node')pin.nodeOnly=true;
  pins[u.o.hostId]=pin;
 }
 assert.equal(new Set(Object.values(pins).map(p=>p.fingerprint)).size,a.length);
 fs.writeFileSync(t.dir+'/test-pins.json',JSON.stringify(pins));
 return a;
}
module.exports={roots};
if(require.main===module)main(async()=>{
 const all=roots([['demo','home','g1'],['demo','home','g2'],['demo','home','g3'],['demo','second','g1'],['other','home','g1'],['shared','home','a1'],['shared','home','a2','node'],['shared','home','a3','node']]);
 const [t,b,c,d,e,i,j,k]=all;
 const s=new Suite(t);
 const totals=async n=>{const x=(await s.lab.api({view:'tree'})).counts;emit('counts',x);assert.equal(x.total,n);assert.equal(x.running+x.conflict,0);};
 const send=async u=>{const x=await s.run('once',u);s.compare(u);return x;};
 try{
  await s.start();for(const u of all)await s.run('init',u);
  t.write(1,'project',null);b.write(1,'project',null);
  await send(t);await send(b);await totals(2);
  const pending=(await s.lab.api({tab:'pending',node:'g1'})).items[0];assert(pending.pending);await s.annotate(pending.id);
  await send(c);await totals(3);
  t.write(1);await send(t);await totals(2);
  const id=(await s.lab.api({tab:'archived'})).items[0].id;
  assert.notEqual(id,pending.id);await s.saved(id);
  b.write(1,'nested');await send(b);await totals(1);
  const {item:x}=await s.lab.api({view:'detail',id});
  assert(x.sources.length===3&&x.projectIds.length===2&&!x.pending&&!x.writerConflict&&x.runtimeStatus==='unknown'&&x.writerActive===null&&x.runningNode===null);
  await s.saved(id);
  emit('merge',{nodes:3,projects:2,annotation:true,unknown:true});
  await send(d);await totals(2);await send(e);await totals(3);
  await send(i);await totals(4);
  for(const u of [j,k]){
   const at=s.chain.calls.length;
   const proc=s.run('serve',u);
   for(let n=0;n<300&&!filter(s.chain.calls.slice(at),'heartbeat').length;n++)await wait(50);
   s.proc.kill('SIGTERM');
   const {trace}=await proc;
   assert(trace.every(x=>x.status===200&&['register','heartbeat','release'].includes(x.op)));
   assert(trace[0].op==='register'&&trace.at(-1).op==='release'&&filter(trace,'heartbeat').length>0);
   assert.equal(local(u).committed,0);assert.equal(s.remote(u).n,0);
   emit('node',{actions:trace.map(x=>x.op),local:local(u),remote:s.remote(u)});
  }
  await totals(4);s.compare(i);await s.saved(id);
  assert.equal((await s.lab.api({server:'shared'})).items.length,1);
  for(const u of all)inspectDisk(u.dir+'/state');inspectDisk(s.lab.dir);
  emit('pass',{origins:8,index:1,node:2});
 }finally{await s.stop();}
});
