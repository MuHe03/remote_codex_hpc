'use strict';
// Isolated capability only. The upstream CLI remains remote-only.
const {syn}=require('./fixture.cjs');
const {load}=require(syn+'/approval.cjs');
const {run}=require(syn+'/run.cjs');
const [dir,anchor,mode]=process.argv.slice(2);
(async()=>{
  const g=load(dir,anchor,true);
  const result=await run(g,mode==='hold');
  console.log(JSON.stringify(result));
})().catch(e=>{
  console.error(/^[A-Z_]{2,36}$/.test(e.code)?e.code:'REFUSED');
  process.exitCode=1;
});
