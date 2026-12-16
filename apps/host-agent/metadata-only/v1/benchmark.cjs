'use strict';
// Separate receiver event loop so sender CPU time cannot starve the mock.
const {fork}=require('node:child_process');
const assert=require('node:assert/strict');
const {lab,clean}=require('./lab.cjs');
const {sender}=require('./sender.cjs');
const {load}=require('./sandbox.cjs');

async function child(){
  process.umask(0o077);
  const c=load(process.argv[3]),client=sender(c);
  try{
    await client.start();
    const start=performance.now();
    await client.cycle();
    const importMs=performance.now()-start;
    const full=client.snapshot();process.send('full');
    await client.cycle();
    await new Promise(ok=>{process.once('message',ok);process.send('change');});
    await client.cycle();
    const stats=await client.close();
    process.send({...stats,full,importMs,rssKiB:process.resourceUsage().maxRSS});
  }finally{process.disconnect();}
}
async function bench(n){
  assert([1000,5000,10000].includes(n));
  const t=await lab(n);
  try{
    let result,fullWire;
    const p=fork(__filename,['child',t.dir],{silent:true,env:{PATH:process.env.PATH}});
    let output='';
    for(const stream of [p.stdout,p.stderr])stream.on('data',b=>{output+=b;});
    p.on('message',msg=>{
      if(msg==='full'){fullWire=t.requestBytes;return;}
      if(msg==='change'){
        t.write(1,'nested');t.faults.push('lost');p.send('ready');
      }else result=msg;
    });
    const code=await new Promise(resolve=>p.once('close',resolve));
    clean(output,t.dir);
    assert(code===0&&result&&result.duplicates===1&&result.retries===1&&result.heartbeat.count>0);
    assert.equal(t.commits,n/100+1);
    assert.deepEqual(result.rounds.map(r=>r.changed),[n,0,1]);
    assert.equal(result.rounds[1].bytesRead,0);
    assert.equal(result.rounds[2].opened,1);
    console.log(JSON.stringify({n,fullWire,allWire:t.requestBytes,...result},(k,v)=>typeof v==='number'?Math.round(v*100)/100:v));
  }finally{t.end();}
}
(process.argv[2]==='child'?child():bench(Number(process.argv[2]))).catch(e=>{
  console.error('BENCHMARK_FAILED',e.name);process.exitCode=1;
});
