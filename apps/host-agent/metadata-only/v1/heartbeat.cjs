'use strict';
const {workerData:d,parentPort:port}=require('node:worker_threads');
const {load}=require('./sandbox.cjs');
const {transport}=require('./transport.cjs');
const {common}=require('./protocol.cjs');
const c=load(d.dir);
if(d.port!==c.port||!require('node:util').isDeepStrictEqual(d.policy,c.policy))throw Error('DENIED');
const net=transport(c);
let due=performance.now()+c.heartbeatMs,delay=0,count=0,active=false,done=false,timer;
function stop(){
  done=true;clearTimeout(timer);
  if(!active){
    net.close();
    port.postMessage({count,delay,...net.metrics});
    port.close();
  }
}
async function beat(){
  active=true;let retry=false;
  delay=Math.max(delay,performance.now()-due);
  try{
    await net.post('heartbeat',common(c.policy,d.instance));count++;port.postMessage({healthy:true});
  }catch(e){retry=true;port.postMessage({fault:e.code||'HEARTBEAT'});}
  finally{
    active=false;
    if(done)stop();
    else if(!retry){due=performance.now()+c.heartbeatMs;timer=setTimeout(beat,c.heartbeatMs);}
  }
}
port.on('message',msg=>{
  if(msg==='stop')stop();
  else if(!done&&!active){due=performance.now()+c.heartbeatMs;timer=setTimeout(beat,c.heartbeatMs);}
});
timer=setTimeout(beat,c.heartbeatMs);
port.postMessage({ready:true});
