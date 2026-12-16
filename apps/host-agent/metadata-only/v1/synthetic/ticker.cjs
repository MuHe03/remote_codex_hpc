'use strict';
// The timer has no network, certificate, filesystem or policy inputs.
const {parentPort:port,workerData:d}=require('node:worker_threads');
const {must}=require('../protocol.cjs');
must(Number.isSafeInteger(d.end)&&d.end>Date.now()&&/^[a-f0-9]{64}$/.test(d.hash),'EXPIRED');
let timer;
function tick(){
  if(Date.now()>=d.end){port.postMessage({type:'expired',hash:d.hash});return;}
  port.postMessage({type:'tick',hash:d.hash});
}
port.on('message',msg=>{
  if(msg==='stop'){clearTimeout(timer);port.close();}
  else if(msg==='next')timer=setTimeout(tick,Math.min(30000,Math.max(0,d.end-Date.now())));
});
tick();
