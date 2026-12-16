'use strict';
// Separate from the offline CLI. Only the signed synthetic-selftest-v1
// capability and numeric loopback are accepted in the measurement child.
process.umask(0o077);
const fs=require('node:fs');
const assert=require('node:assert/strict');
const {load}=require('../approval.cjs');
async function child(){
  const [dir,anchor]=process.argv.slice(3);
  const g=load(dir,anchor,true);
  assert.equal(g.ip,'127.0.0.1');
  assert.equal(g.count,101);
  const result=await require('../run.cjs').run(g);
  const {userCPUTime,systemCPUTime,maxRSS}=process.resourceUsage();
  console.log(JSON.stringify({userMs:userCPUTime/1000,systemMs:systemCPUTime/1000,
    peakRssKiB:maxRSS,requests:result.requests,released:result.released}));
}
function disk(dir){
  let bytes=0;
  for(const f of [dir,...fs.readdirSync(dir,{recursive:true}).map(s=>dir+'/'+s)]){
    const info=fs.lstatSync(f,{throwIfNoEntry:false});
    // SQLite deletes rollback journals between directory enumeration and stat.
    if(!info&&f.endsWith('-journal'))continue;
    assert(info);bytes+=info.blocks*512;
  }
  return bytes;
}
async function measure(){
  const https=require('node:https');
  const {execFile}=require('node:child_process');
  const {promisify}=require('node:util');
  const {api}=require('../../protocol.cjs');
  const {installMaterials}=require('./inspect.cjs');
  const t=require('./fixture.cjs').fixture();
  let tls=0,peak=0,errors=0,seq=1,instance;
  const calls=[],pages=[];
  const sample=()=>{peak=Math.max(peak,disk(t.dir));};
  let server,timer;
  try{
    const ca=t.read('ca.crt'),cert=t.read('server.crt'),key=t.read('server.key');
    server=https.createServer({ca,cert,key,requestCert:true,rejectUnauthorized:true,
      minVersion:'TLSv1.3',maxVersion:'TLSv1.3'},async(req,res)=>{
      try{
        sample();
        assert(req.socket.authorized);
        assert.equal(req.socket.getPeerCertificate().fingerprint256,t.cert('client').fingerprint256);
        assert.equal(req.headers.host,'127.0.0.1');
        api.headers(req);
        const action=api.route(req.method,req.url),raw=await api.read(req);
        require('../../lab.cjs').clean(raw,t.dir);
        const b=api.parse(raw);
        api.validate(action,b,load(t.dir,t.anchor,true).policy);
        calls.push(action);
        if(action==='register')instance=b.agentInstanceId;
        assert.equal(instance,b.agentInstanceId);
        let data={...api.base,nextSeq:seq,openScan:null,fullComplete:false};
        if(action==='register')Object.assign(data,api.limits,{capabilities:[api.capability]});
        if(action==='events'){
          assert.equal(b.seq,seq++);
          pages.push(b.sessions.length);
          Object.assign(data,{ackSeq:b.seq,duplicate:false,nextSeq:seq,fullComplete:b.final,
            openScan:b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1}});
        }
        if(action==='release')data={...api.base,released:true};
        const body=JSON.stringify(data);
        res.writeHead(200,{'Content-Type':'application/json','Content-Length':Buffer.byteLength(body)});
        res.end(body);
      }catch{errors++;req.socket.destroy();}
    });
    server.on('secureConnection',()=>{tls++;});
    await new Promise((ok,no)=>server.once('error',no).listen(0,'127.0.0.1',ok));
    t.sign({port:server.address().port});
    installMaterials(t.dir,t.anchor,t.work,true);
    const before=disk(t.dir),issuer=disk(t.work);
    timer=setInterval(()=>{try{sample();}catch{errors++;}},5);
    const start=performance.now();
    const {stdout,stderr}=await promisify(execFile)(process.execPath,
      ['--disable-warning=ExperimentalWarning','--max-old-space-size=128',__filename,'child',t.dir,t.anchor],
      {timeout:30000,env:{RELAY_SYNC_APPROVED:'false'}});
    const wallMs=performance.now()-start;
    assert.equal(stderr,'');assert.equal(errors,0);
    const result=JSON.parse(stdout);
    assert.deepEqual(pages,[100,1]);
    assert.deepEqual(calls,['register','heartbeat','events','events','release']);
    assert.equal(tls,5);assert(result.released&&result.requests===5);
    sample();
    const cpuMs=result.userMs+result.systemMs;
    console.log(JSON.stringify({...result,wallMs,cpuMs,oneCorePercent:100*cpuMs/wallMs,
      tls,beforeBytes:before,rootPeakBytes:peak,afterBytes:disk(t.dir),issueBytes:issuer},
      (k,v)=>typeof v==='number'?Math.round(v*100)/100:v));
  }finally{
    clearInterval(timer);
    if(server){server.closeAllConnections();server.close();}
    t.close();
  }
}
(process.argv[2]==='child'?child():measure()).catch(()=>{
  console.error('MEASUREMENT_FAILED');process.exitCode=1;
});
