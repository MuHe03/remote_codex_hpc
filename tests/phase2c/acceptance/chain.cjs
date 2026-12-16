'use strict';
const fs=require('fs'),{fork,execFileSync}=require('child_process'),{once}=require('events'),{X509Certificate}=require('crypto');
const {Lab,guard,assert,wait}=require('../tests/lab.cjs');
class Chain{
 constructor(lab,files){
  guard();this.lab=lab;this.files=files;this.calls=[];this.leaks=0;
  this.lab.inspect=b=>this.inspect(b);
 }
 inspect(b){if(b.includes('SYNTH_PRIVATE_'))this.leaks++;}
 async start(){
  const {cert,key,ca}=this.files;
  const child=this.child=fork(__dirname+'/gateway.cjs',[cert,key,ca,this.lab.config,this.lab.dir],{
   silent:true,env:{PATH:process.env.PATH,HOME:'/tmp',RELAY_SYNC_APPROVED:'false'}});
  for(const s of [child.stdout,child.stderr]){let tail=Buffer.alloc(0);s.on('data',b=>{const bytes=Buffer.concat([tail,b]);this.inspect(bytes);tail=bytes.subarray(-48);});}
  child.on('message',({record})=>{if(record){this.calls.push(record);if(record.marker)this.leaks++;}});
  const ok=await Promise.race([once(child,'message').then(([r])=>r.ready),once(child,'exit').then(()=>false)]);
  assert(ok);
 }
 async fault(name){
   const armed=new Promise(resolve=>{const f=m=>{if(m.armed){this.child.off('message',f);resolve();}};this.child.on('message',f);});
   this.child.send(name);await armed;
 }
 async stop(){
  if(this.child?.exitCode===null&&!this.child.signalCode){const done=once(this.child,'exit');this.child.kill('SIGTERM');await done;}
 }
 async close(){await this.stop();await this.lab.stop();}
}
function temporary(){
 guard();
 const d=execFileSync('bash',[__dirname+'/pki.sh'],{encoding:'utf8'}).trim();
 assert(/^\/tmp\/test-chain-[a-z0-9]+$/i.test(d));
 const file=(name,ext='crt')=>d+'/'+name+'.'+ext;
 return {dir:d,file,fp:name=>new X509Certificate(fs.readFileSync(file(name))).fingerprint256.replaceAll(':','').toLowerCase(),
 files:name=>({cert:file(name),key:file(name,'key'),ca:file('root')})};
}
module.exports={Chain,temporary};
