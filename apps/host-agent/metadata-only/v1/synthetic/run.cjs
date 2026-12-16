'use strict';
const {must}=require('../protocol.cjs');
const {load,authorized}=require('./approval.cjs');
const {create,records,budget}=require('./resources.cjs');
const {syntheticState}=require('../state.cjs');
const {lifecycle}=require('./lifecycle.cjs');

async function run(g,hold=false){
  must(authorized(g),'DENIED');
  const data=records(g);
  const quota=budget(g);
  try{
    const db=syntheticState(g,quota.first);
    try{
      return await lifecycle(g,quota,db,()=>db.prepare(data.cfg,data.result,true),hold);
    }finally{db.close();}
  }finally{quota.close();}
}
module.exports={run};
if(require.main===module){
  process.umask(0o077);
  (async()=>{
    const [mode,dir,arg,...extra]=process.argv.slice(2);
    must(!extra.length,'ARGS');
    if(mode==='prepare'){
      console.log(create(dir,arg===undefined?undefined:Number(arg)));
      return;
    }
    must(['once','hold'].includes(mode)&&arg,'DENIED');
    const g=load(dir,arg);
    console.log(JSON.stringify(await run(g,mode==='hold')));
  })().catch(e=>{
    const safe=['EXPIRED','BUDGET','DENIED','ROOT','IDENTITY','TARGET','HOST','PLAN','PATH',
      'ANCHOR','SIGNATURE','BINDING','DATA','RESOURCE','CERT','KEY','UNRELEASED','BAD_RESPONSE',
      'INSTANCE_BUSY','PROGRESS_CONFLICT','STATE_INVALID','UNAVAILABLE','PROTOCOL'];
    console.error(safe.includes(e.code)?e.code:'SYNTHETIC_STOPPED');
    process.exitCode=1;
  });
}
