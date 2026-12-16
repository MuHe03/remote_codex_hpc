'use strict';
const {Suite,setup,main,assert,emit,scan,inspectDisk,wait}=require('./suite.cjs');
const {seed}=require('./privacy.cjs'),fs=require('fs');
main(async()=>{
 const t=setup(101);seed(t);
 const s=new Suite(t),audit={sender:{},relay:{}};
 const watch=(dir,side)=>fs.watch(dir,(event,name)=>{
  const ext=name?.match(/-(journal|shm|wal)$/)?.[1];
  if(!ext)return;
  try{
   const b=fs.readFileSync(dir+'/'+name);
   scan(b,'transient-'+side);
   if(b.length)audit[side][ext]=Math.max(audit[side][ext]||0,b.length);
  }catch(e){if(e.code!=='ENOENT')throw e;}
 });
 const monitors=[watch(t.dir+'/state','sender'),watch(s.lab.dir,'relay')];
 try{
  await s.start();await s.run('init');await s.run('once');
  for(let i=0;i<3;i++){
   await s.run('full');await wait(100);
   if(audit.sender.journal&&audit.relay.journal)break;
  }
  inspectDisk(t.dir+'/state');inspectDisk(s.lab.dir);s.compare();
  emit('observed-journal-max-bytes',audit);assert(audit.sender.journal&&audit.relay.journal);
 }finally{for(const m of monitors)m.close();await s.stop();}
});
