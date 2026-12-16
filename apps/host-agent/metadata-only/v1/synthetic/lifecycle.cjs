'use strict';
const {Worker}=require('node:worker_threads');
const {randomUUID}=require('node:crypto');
const {setTimeout:delay}=require('node:timers/promises');
const {must,common}=require('../protocol.cjs');
const {transport}=require('./transport.cjs');
const temporary=new Set(['UNAVAILABLE','ETIMEDOUT','ECONNREFUSED','ECONNRESET','EPIPE','ERR_STREAM_PREMATURE_CLOSE']);

async function lifecycle(g,budget,db,prepare,hold=false){
  const controller=new AbortController(),{signal}=controller;
  const net=transport(g,budget,signal),instance=randomUUID(),header=common(g.policy,instance);
  const result={pages:0,duplicates:0,released:false};
  let worker,registered=false,closing=false,replay=false,active,failures=0;
  let orderly=false;
  const stop=()=>{orderly=true;controller.abort(Error('STOPPED'));};
  process.once('SIGINT',stop);process.once('SIGTERM',stop);
  const timer=setTimeout(stop,Math.max(0,budget.left(false)));
  async function backoff(e){
    if(!temporary.has(e.code)||++failures>=5)throw e;
    const ms=Math.ceil(2000*2**(failures-1)*(1+Math.random()*0.2));
    must(ms<budget.left(false),'EXPIRED');
    await delay(ms,undefined,{signal});
  }
  async function register(){
    for(;;){
      try{
        const reply=await net.post('register',header);
        registered=true;
        replay=db.reconcile(reply);return;
      }catch(e){await backoff(e);}
    }
  }
  async function heartbeats(){
    worker=new Worker(require.resolve('./ticker.cjs'),{env:{},execArgv:[],
      workerData:{end:g.end,hash:g.approvalHash}});
    await new Promise((resolve,reject)=>{
      const broken=()=>{if(!closing){controller.abort(Error('WORKER'));reject(Error('WORKER'));}};
      worker.on('error',broken);
      worker.on('exit',broken);
      signal.addEventListener('abort',()=>reject(Error('STOPPED')),{once:true});
      worker.on('message',msg=>{
        if(closing)return;
        if(msg.type!=='tick'||msg.hash!==g.approvalHash||active)return broken();
        active=net.post('heartbeat',header).then(()=>{
          if(!closing)worker.postMessage('next');
          resolve();
        },broken).finally(()=>{active=null;});
      });
    });
  }
  async function drain(){
    let conflicts=0;
    while(db.get('scan')){
      signal.throwIfAborted();
      const page=db.page(instance);
      db.sent();
      try{
        const ack=await net.post('events',page);
        db.ack(ack,replay);
        result.pages++;if(ack.duplicate)result.duplicates++;
        replay=false;failures=0;conflicts=0;
      }catch(e){
        if(e.code==='TOO_LARGE'){
          await register();must(!replay,'CONFLICT');db.split();continue;
        }
        if(['REGISTER_REQUIRED','OUT_OF_ORDER'].includes(e.code)&&++conflicts===1){
          await register();continue;
        }
        await backoff(e);await register();
      }
    }
  }
  try{
    must(budget.left(false)>0&&!db.get('paused'),'EXPIRED');
    await register();
    failures=0;
    await heartbeats();
    signal.throwIfAborted();
    if(g.role==='index'){
      if(!db.get('scan')&&!db.get('progress').fullComplete)prepare();
      await drain();
    }
    if(hold){
      try{await delay(Math.max(0,budget.left(false)),undefined,{signal});}
      catch(e){if(!orderly)throw e;}
    }
    if(!orderly)signal.throwIfAborted();
  }finally{
    closing=true;clearTimeout(timer);
    controller.abort();
    try{
      if(worker)await worker.terminate();
      if(active)await active;
      if(registered&&budget.left(true)>0){
        await net.post('release',header);result.released=true;
      }
    }finally{
      process.removeListener('SIGINT',stop);process.removeListener('SIGTERM',stop);
    }
  }
  must(result.released,'UNRELEASED');
  return {...result,requests:budget.used()};
}
module.exports={lifecycle};
