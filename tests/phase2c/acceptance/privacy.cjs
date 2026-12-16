'use strict';
const {Suite,setup,local,main,assert,wait,emit,inspectDisk,v,scan,filter,checkFile}=require('./suite.cjs');
const fs=require('fs'),{randomUUID}=require('crypto');
function seed(t){
 const mark=k=>'SYNTH_PRIVATE_'+k+randomUUID();
 const [header]=fs.readFileSync(t.file(1),'utf8').split('\n');
 const h=JSON.parse(header);
 Object.assign(h.payload,{thread_name:mark('title'),env:mark('env'),credentials:mark('credential'),path:mark('path'),skills:[mark('skill')]});
 const data=[h,{type:'response_item',payload:{role:'user',text:mark('prompt')}},
 {type:'response_item',payload:{role:'assistant',text:mark('assistant')}},
 {type:'event_msg',payload:{input:mark('toolin'),output:mark('toolout'),source:mark('code')}}];
 fs.writeFileSync(t.file(1),data.map(x=>JSON.stringify(x)).join('\n')+'\n');
 assert.throws(()=>scan(fs.readFileSync(t.file(1)),'positive'));
}
module.exports={seed};
if(require.main===module)main(async()=>{
 const t=setup(101),s=new Suite(t);seed(t);
 const c=require(v+'/sandbox.cjs').load(t.dir);
 const cfg=require(v+'/../config.cjs').configure({serverId:c.policy.serverId,hostSuffix:'catalog',
   profiles:[{profileId:c.policy.profileId,home:c.home,projects:c.projects}]},c.policy.nodeId);
 const raw=require(v+'/../collector.cjs').createCollector(cfg,{strict:true,roots:c.projects.map(x=>x.root),maxFiles:c.maxFiles,maxBytes:c.maxBytes}).scan();
 assert.equal(raw.records.length,101);
 scan(JSON.stringify([raw.records,raw.changed,[...raw.identities]]),'collector');
 for(const row of raw.records)scan(JSON.stringify(require(v+'/protocol.cjs').row(cfg,c.policy,row,randomUUID(),{omitted:0})),'project');
 try{
  await s.start();await s.run('init');
  await s.chain.fault('lost');
  const running=s.run('serve',t,{trace:'serve'});
  for(let i=0;i<1500&&!filter(s.chain.calls,'events').length;i++)await wait(20);
  try{
   const l=local(t);assert.equal(l.pending,101);
   checkFile(t.fileDB,d=>scan(JSON.stringify(d.prepare('select * from pending').all()),'pending'));
   inspectDisk(t.dir+'/state');inspectDisk(s.lab.dir);
   emit('durable',{pending:l.pending,relay:s.remote().n,collector:raw.records.length,markers:0});
   for(let i=0;i<550&&!filter(s.chain.calls,'heartbeat').length;i++)await wait(100);
   const list=await s.lab.api({size:100});
   assert.equal(list.items.length,100);assert(list.origins.some(x=>x.online));
   assert(list.items.every(x=>x.runtimeStatus==='unknown'&&x.writerActive===null&&!x.conflict));
   const second=await s.lab.api({size:100,cursor:list.next});assert.equal(second.items.length,1);
   await s.lab.api({view:'detail',id:list.items[0].id});
  }finally{s.proc.kill('SIGTERM');}
  const result=await running;
  assert(filter(result.trace,'heartbeat').some(x=>x.status===200));
  assert(result.trace.at(-1).op==='release'&&result.events[1].duplicate);
  assert(!(await s.lab.api()).origins.some(x=>x.online));s.compare();
  t.write(1,'project',null);fs.renameSync(t.file(1),t.dir+'/replaced');t.write(1,'project',null);seed(t);
  const error=await s.run('once',t,{fail:true,trace:'error'});
  assert.equal(error.events.length,0);
  inspectDisk(t.dir+'/state');inspectDisk(s.lab.dir);
  const artifacts=d=>fs.readdirSync(d).filter(x=>/sqlite|mutex/.test(x)).map(x=>x.split('.').at(-1));
  emit('privacy',{sender:artifacts(t.dir+'/state'),relay:artifacts(s.lab.dir),hits:s.chain.leaks,logical:(await s.lab.api({view:'tree'})).counts.total});
  assert.equal(s.chain.leaks,0);
 }finally{if(s.proc?.exitCode===null)s.proc.kill('SIGKILL');await s.stop();}
});
