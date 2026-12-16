'use strict';
const fs=require('fs'),path=require('path'),{spawn,execFileSync}=require('child_process'),{once}=require('events');
const {randomUUID}=require('crypto'),assert=require('assert/strict'),wait=require('timers/promises').setTimeout;
const source=path.resolve(__dirname,'../../..');
const wire=require(source+'/cloud/metadata-v1.cjs');
const {policy,fixture}=require('../../phase2b/contract/test-contract.cjs');
const reg=fixture('register.request'),first=fixture('full-1.request'),row=first.sessions[0];
const base='http://127.0.0.1:18787';
function guard(){
 assert(process.getuid()!==0 && process.env.RELAY_SYNC_APPROVED==='false');
 assert.deepEqual(execFileSync('ip',['-o','link','show'],{encoding:'utf8'}).trim().split('\n').map(x=>x.split(':')[1].trim()),['lo']);
 assert.equal(process.env.HOME,'/tmp');
}
function config(p){const {hostId,...other}=p;return {[hostId]:other};}
class Lab{
 constructor(dir,configFile){
   guard();this.dir=dir||fs.mkdtempSync('/tmp/cat-');this.config=configFile||this.dir+'/pins.json';
   if(!configFile)fs.writeFileSync(this.config,JSON.stringify(config({...policy,projectIds:[...policy.projectIds,'unclassified']})));
 }
 async start(){
   this.proc=spawn(process.execPath,['--require',__dirname+'/meter.cjs','--max-old-space-size=180','apps/relay/server.js'],{
    cwd:source,stdio:['ignore','pipe','pipe'],env:{PATH:process.env.PATH,HOME:this.dir,PORT:'18787',
    RELAY_STATE_ROOT:this.dir,RELAY_METADATA_POLICY_FILE:this.config,RELAY_LOCAL_AGENT_WATCHDOG_ENABLED:'false',RELAY_LOCAL_AGENT_START_ENABLED:'false',RELAY_AUTH_COOKIE_SECURE:'true'}});
   for(const stream of [this.proc.stdout,this.proc.stderr]){let tail=Buffer.alloc(0);stream.on('data',b=>{const bytes=Buffer.concat([tail,b]);this.inspect?.(bytes);tail=bytes.subarray(-48);});}
   for(let i=0;i<600;i++){
    await wait(100);assert.equal(this.proc.exitCode,null);
    try{if((await fetch(base+'/health')).ok)break;}catch{}
   }
   this.token=fs.readFileSync(this.dir+'/relay-auth-token.txt','utf8').trim();
   this.auth={authorization:'Bearer '+this.token};
 }
 async stop(){
   if(this.proc?.exitCode===null&&!this.proc.signalCode){const end=once(this.proc,'exit');this.proc.kill('SIGTERM');await end;}
 }
 async cookie(){
   const password=this.loginPass=randomUUID()+randomUUID();
   const r=await fetch(base+'/api/auth/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'testonly',password,confirmPassword:password})});
   assert.equal(r.status,200);
   return {cookie:r.headers.get('set-cookie').split(';')[0]};
 }
 async api(params={},body=null,headers=this.auth,status=200){
   const r=await fetch(base+'/api/library?'+new URLSearchParams(params),{headers:{...headers,'X-Portal-Library':'1','Content-Type':'application/json'},
    method:body?'POST':'GET',body:body?JSON.stringify(body):undefined});
   assert.equal(r.status,status);
   const b=await r.text();this.bytes=Buffer.byteLength(b);this.inspect?.(Buffer.from(b));return JSON.parse(b);
 }
 send(action,b,p=policy){
   const target=wire.prefix+action,bytes=Buffer.from(JSON.stringify(b));
   return new Promise((ok,bad)=>{
    const req=require('http').request(base+target,{method:'POST',headers:{'content-type':'application/json','content-length':bytes.length,
      'x-metadata-pin':p.fingerprint,'x-metadata-proof':wire.proof(this.token,p.fingerprint,target,bytes)}},r=>{
       let data='';r.on('data',c=>data+=c);r.on('end',()=>{if(r.statusCode!==200)return bad(Error('HTTP '+r.statusCode));ok(JSON.parse(data));});
    });req.on('error',bad);req.end(bytes);
   });
 }
}
function batch(seq,count=100,sync='full',final=true){
 return {...first,seq,batchId:randomUUID(),scanId:sync==='full'?first.scanId:randomUUID(),sync,page:sync==='full'?seq:1,final,
 sessions:Array.from({length:count},(_,i)=>({...row,sessionId:randomUUID(),nativeThreadId:randomUUID(),
   projectId:i%7===0?'analysis':i%9===0?'unclassified':'demo-project',
   lastActivityAt:new Date(1793500000000+(seq*100+i)*1000).toISOString(),observedAt:new Date().toISOString()}))};
}
async function fill(lab,n){
 await lab.send('register',reg);
 let start=Date.now();
 for(let k=1;k<=Math.ceil(n/100);k++){
   if(Date.now()-start>25000){await lab.send('heartbeat',reg);start=Date.now();}
   await lab.send('events',batch(k,Math.min(100,n-(k-1)*100),'full',k*100>=n));
 }
}
module.exports={Lab,base,guard,source,wire,config,reg,policy,first,row,batch,fill,wait,assert,randomUUID};
