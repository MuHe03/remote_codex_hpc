'use strict';
const {Lab,guard,assert}=require('../tests/lab.cjs'),{Chain}=require('./chain.cjs');
const {execFileSync,spawn}=require('child_process'),{once}=require('events');
guard();
const cwd=require('../paths.cjs').sender();
const call=(...a)=>execFileSync(process.execPath,a,{cwd,encoding:'utf8',stdio:['ignore','pipe','ignore']});
const root=call('lab.cjs','101','19443').trim();
call('policy.cjs',root);
const lab=new Lab(root+'/database',root+'/test-pins.json');
const chain=new Chain(lab,{ca:root+'/ca.crt',cert:root+'/server.crt',key:root+'/server.key'});
(async()=>{
 await lab.start();await chain.start();
 for(const op of ['init','once']){
   const p=spawn(process.execPath,['main.cjs',op,root],{cwd,stdio:['ignore','ignore','pipe']});
   let err='';p.stderr.on('data',b=>err+=b);
   const [code]=await once(p,'close');
   console.log(JSON.stringify({op,code,reason:err.match(/^(BAD_RESPONSE|PROTOCOL|DENIED|PAUSED|UNAVAILABLE|OFFLINE_SENDER_STOPPED)$/m)?.[1],calls:chain.calls.map(({snap,...r})=>r)}));
   assert.equal(code,0);
 }
 assert.equal((await lab.api({view:'tree'})).counts.total,101);
 console.log('PASS original sender full 101');
})().finally(()=>chain.close());
