'use strict';
process.umask(0o077);
const {load}=require('./sandbox.cjs');
const {sender}=require('./sender.cjs');
const {state}=require('./state.cjs');
const {api,must}=require('./protocol.cjs');
async function main(){
  const [cmd,dir]=process.argv.slice(2);
  must(process.argv.length===4&&['init','once','full','resume','serve'].includes(cmd),'DENIED');
  const c=load(dir);
  if(cmd==='init'||cmd==='resume'){
    const store=state(c,cmd==='init');
    if(cmd==='resume')store.paused(false);
    store.close();return;
  }
  const client=sender(c);
  let exit=false;
  for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{exit=true;});
  try{
    await client.start();
    do {
      await client.cycle(cmd==='full');
      if(cmd!=='serve')break;
      const deadline=Date.now()+c.intervalMs;
      while(!exit&&Date.now()<deadline){
        await new Promise(r=>setTimeout(r,Math.min(1000,deadline-Date.now())));
        await client.health();
      }
    }while(!exit);
  }finally{
    const result=await client.close();
    console.log(JSON.stringify(result));
  }
}
main().catch(e=>{
  const safe=['DENIED','INVALID','PAUSED','NOT_READY','BAD_RESPONSE','ACK_CONFLICT','HEARTBEAT',
    'PROGRESS_CONFLICT','STATE_INVALID','STATE_EXISTS','STATE_UNSAFE','INCOMPLETE','REPLACEMENT_REVIEW',
    'MOVE_REVIEW','SCAN_LIMIT','CLOCK','UNSPLITTABLE','INSTANCE_BUSY','IDENTITY_CONFLICT','REGISTER_REQUIRED',
    'BATCH_CONFLICT','OUT_OF_ORDER','PROTOCOL','MEDIA','TOO_LARGE','UNAVAILABLE'];
  console.error(safe.includes(e.code)?e.code:'OFFLINE_SENDER_STOPPED');process.exitCode=1;
});
