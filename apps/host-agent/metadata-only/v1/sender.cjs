'use strict';
const {Worker}=require('node:worker_threads');
const {randomUUID}=require('node:crypto');
const {statSync}=require('node:fs');
const {configure}=require('../config.cjs');
const {createCollector}=require('../collector.cjs');
const {common,fail,must}=require('./protocol.cjs');
const {state}=require('./state.cjs');
const {transport}=require('./transport.cjs');
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const temporary=new Set(['UNAVAILABLE','ECONNRESET','ECONNREFUSED','EPIPE','ETIMEDOUT','ERR_STREAM_PREMATURE_CLOSE']);
function sender(c){
  const db=state(c),instance=randomUUID(),header=common(c.policy,instance);
  let net;
  try{net=transport(c);}catch(e){db.close();throw e;}
  let worker,fault,resolveStop,scanner,cfg,busy=false,registered=false,replay=false,failures=0;
  const stopped=new Promise(resolve=>{resolveStop=resolve;});
  const stats={batches:0,retries:0,registers:0,duplicates:0,maxQueueBytes:0,rounds:[],recoveryMs:0};
  async function backoff(e){
    if(!temporary.has(e.code))throw e;
    if(++failures>=5){db.paused(true);fail('PAUSED');}
    stats.retries++;
    await sleep(Math.min(120000,2000*2**(failures-1)*(1+Math.random()*0.2)));
  }
  async function register(){
    for(;;){
      try{
        const r=await net.post('register',header);
        replay=db.reconcile(r);stats.registers++;registered=true;return;
      }catch(e){await backoff(e);}
    }
  }
  async function start(){
    must(!registered&&!db.get('paused'),'PAUSED');
    await register();
    failures=0;
    worker=new Worker(require.resolve('./heartbeat.cjs'),{env:{},workerData:{dir:c.dir,instance,port:c.port,policy:c.policy}});
    await new Promise((resolve,reject)=>{
      worker.on('message',msg=>{
        if(msg.ready)resolve();
        else if(msg.fault)fault=msg.fault;
        else if(msg.healthy){if(!busy)failures=0;}
        else resolveStop(msg);
      });
      worker.on('error',()=>{fault='HEARTBEAT';resolveStop({});reject(Error('HEARTBEAT'));});
    });
  }
  async function health(){
    if(!fault)return;
    const code=fault;fault=null;
    if(code!=='REGISTER_REQUIRED')await backoff({code});
    await register();
    worker.postMessage('resume');
  }
  function disk(){
    const st=statSync(db.file);
    stats.maxQueueBytes=Math.max(stats.maxQueueBytes,st.size);
    stats.maxAllocated=Math.max(stats.maxAllocated||0,st.blocks*512);
  }
  async function drain(){
    let recovering=0,conflicts=0;
    while(db.get('scan')){
      await health();
      const body=db.page(instance);
      disk();db.sent();
      try{
        const ack=await net.post('events',body);
        db.ack(ack,replay);disk();
        if(recovering){stats.recoveryMs+=performance.now()-recovering;recovering=0;}
        if(ack.duplicate)stats.duplicates++;
        replay=false;failures=0;conflicts=0;stats.batches++;
      }catch(e){
        if(!recovering)recovering=performance.now();
        if(e.code==='TOO_LARGE'){
          await register();
          must(!replay,'PROGRESS_CONFLICT');
          db.split();continue;
        }
        if(['BATCH_CONFLICT','IDENTITY_CONFLICT','OUT_OF_ORDER','REGISTER_REQUIRED'].includes(e.code)){
          await register();
          if(++conflicts>1||['BATCH_CONFLICT','IDENTITY_CONFLICT'].includes(e.code))throw e;
          continue;
        }
        await backoff(e);await register();
      }
    }
  }
  async function cycle(force=false){
    must(registered&&!busy&&!db.get('paused'),'NOT_READY');
    busy=true;
    try{
      await health();
      if(c.role==='node')return;
      await drain();
      if(!scanner){
        cfg=configure({serverId:c.policy.serverId,hostSuffix:'catalog',
          profiles:[{profileId:c.policy.profileId,home:c.home,projects:c.projects}]},c.policy.nodeId);
        scanner=createCollector(cfg,{key:Buffer.from(db.get('salt'),'hex'),strict:true,roots:c.projects.map(r=>r.root),maxFiles:c.maxFiles,maxBytes:c.maxBytes});
      }
      const full=force||Date.now()-db.get('fullTime')>=c.fullMs;
      if(full)scanner.invalidate();
      const start=performance.now(),result=scanner.scan(),scanned=performance.now();
      await new Promise(ok=>setImmediate(ok));
      await health();
      const counts=db.prepare(cfg,result,full);
      const prepared=performance.now();
      disk();
      await drain();
      stats.rounds.push({...result.metrics,...counts,scanMs:scanned-start,stageMs:prepared-scanned,
        deliveryMs:performance.now()-prepared});
      if(stats.rounds.length>16)stats.rounds.shift();
    }finally{busy=false;}
  }
  async function close(){
    try{
      if(worker){worker.postMessage('stop');stats.heartbeat=await stopped;}
      if(registered)await net.post('release',header);
      if(fault)fail('HEARTBEAT');
    }finally{net.close();db.close();}
    return {...stats,...net.metrics};
  }
  return {start,cycle,close,stats,health,snapshot:()=>({...net.metrics})};
}
module.exports={sender};
