'use strict';
// Driver for an externally reviewed, byte-identical Sender lab. A deployment
// adapter must supply the names of the lab resources after manifest review.
// No fallback to a synthetic HTTP client. No production paths are accepted.
const fs=require('fs'),path=require('path'),{spawn}=require('child_process'),{once}=require('events');
const {Lab,guard,assert,wait,base}=require('../tests/lab.cjs');
const {Chain}=require('./chain.cjs');
const {DatabaseSync}=require('node:sqlite');
const crypto=require('crypto');
function under(dir,p){
 const result=fs.realpathSync(p);
 assert(result.startsWith(dir+'/'));
 return result;
}
function brief(chain,offset){
 const calls=chain.calls.slice(offset);
 return {count:calls.length,events:calls.filter(r=>r.op==='events').length,
  reqBodyBytes:calls.reduce((s,r)=>s+r.bytes,0),resBodyBytes:calls.reduce((s,r)=>s+r.out,0),
  gatewayWallMs:+calls.reduce((s,r)=>s+r.ms,0).toFixed(2),calls};
}
async function command(chain,entry,mode,root){
 const t=performance.now(),offset=chain.calls.length;
 const sender=spawn(process.execPath,['--disable-warning=ExperimentalWarning',entry,mode,root],{
  cwd:path.dirname(entry),stdio:['ignore','pipe','pipe'],env:{PATH:process.env.PATH,HOME:'/tmp'}});
 let rssKiB=0,output=0;
 const poll=setInterval(()=>{
   try{rssKiB=Math.max(rssKiB,+fs.readFileSync('/proc/'+sender.pid+'/status','utf8').match(/VmHWM:\s+(\d+)/)[1]);}catch{}
 },40);
 for(const stream of [sender.stdout,sender.stderr]){
   let tail=Buffer.alloc(0);
   stream.on('data',b=>{const bytes=Buffer.concat([tail,b]);chain.inspect(bytes);tail=bytes.subarray(-64);output+=b.length;});
 }
 const [code,signal]=await once(sender,'exit');clearInterval(poll);
 await wait(60);
 const record={mode,code,signal,wallMs:Math.round(performance.now()-t),rssKiB,output,...brief(chain,offset)};
 console.log(JSON.stringify(record));
 assert.equal(chain.leaks,0);assert.equal(code,0);
 return record;
}
async function run(conf){
 guard();
 assert.equal(conf.port,19443);
 const root=under('/tmp',conf.root);
 const local=k=>under(root,conf[k]);
 const entry=under(require('../paths.cjs').sender(),conf.main);
 assert.equal(path.basename(entry),'main.cjs');
 assert.equal(crypto.createHash('sha256').update(fs.readFileSync(entry)).digest('hex'),conf.reviewedMainSha256);
 const lab=new Lab(local('relay'),local('pins'));
 const chain=new Chain(lab,{cert:local('cert'),key:local('key'),ca:local('ca')});
 const sender=mode=>command(chain,entry,mode,root);
 const check=async()=>{
  const d=await lab.api({view:'tree'});
  assert.equal(d.counts.total,conf.n);
  const sql=new DatabaseSync(lab.dir+'/portal-library.sqlite',{readOnly:true});
  try{
    const snapshot=sql.prepare('SELECT count(*) n FROM sources').get();
    assert.equal(snapshot.n,conf.n);
    console.log(JSON.stringify({sources:snapshot.n,logical:d.counts.total,
      streams:sql.prepare('SELECT nextSeq,fullComplete,nextPage FROM meta_stream').all()}));
  }finally{sql.close();}
 };
 try{
   await lab.start();await chain.start();
   await sender('init');
   const imported=await sender('once');
   assert.equal(imported.events,Math.ceil(conf.n/100));
   if(conf.n===101)assert.deepEqual(imported.calls.filter(r=>r.op==='events').map(r=>r.n),[100,1]);
   await check();
   assert.equal((await sender('once')).events,0);
   const page=await lab.api();assert(!page.origins.some(o=>o.online));
   const id=page.items[0].id;
   await lab.api({},{action:'favorite',id,value:true,revision:page.revision});
   await sender('full');await check();
   await lab.stop();await lab.start();await check();
   assert((await lab.api({view:'detail',id})).item.favorite);
   for(const file of [local('senderDB'),lab.dir+'/portal-library.sqlite'])chain.inspect(fs.readFileSync(file));
   assert.equal(chain.leaks,0);
 }finally{await chain.close();}
}
if(require.main===module)run(JSON.parse(fs.readFileSync(process.argv[2]))).catch(e=>{
 console.error('STOP',e.name,e.code||'',e.stack?.split('\n').filter(x=>x.includes('original.cjs:')).slice(-2));process.exitCode=1;
});
module.exports={command,run};
