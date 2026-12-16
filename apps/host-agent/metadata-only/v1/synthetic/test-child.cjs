'use strict';
// Isolated test driver. It only accepts the loopback self-test grant.
process.umask(0o077);
const {load}=require('./approval.cjs');
const {Worker}=require('node:worker_threads');
const [kind,dir,anchor]=process.argv.slice(2);
if(kind==='worker-failure'){
  // Start the real timer with a stale deadline, leaving the client's grant intact.
  require('node:worker_threads').Worker=class extends Worker{
    constructor(file,options){super(file,{...options,workerData:{...options.workerData,end:0}});}
  };
}
const {run}=require('./run.cjs');
(async()=>{
  const result=await run(load(dir,anchor,true),true);
  if(!result.released)throw Error('LEASE');
  console.log('RELEASED');
})().catch(()=>{process.exitCode=1;});
