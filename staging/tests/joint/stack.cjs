'use strict';
const fs=require('node:fs');
const https=require('node:https');
const {spawn}=require('node:child_process');
const {once}=require('node:events');
const {performance}=require('node:perf_hooks');
const assert=require('node:assert/strict');
const {setTimeout:sleep}=require('node:timers/promises');
const {fixture,env,tag,vip,ui}=require('./fixture.cjs');
const {prefix}=require('../../../cloud/metadata-v1.cjs');
const {relay,gateway,portal}=require('../../servers.cjs');

function clean(raw) {
  for(const needle of [tag,'privateMarker','prompt-reply-tool-skills','base_instructions','/tmp/synthetic-v1-'])
    assert(!raw.includes(needle),'privacy marker');
}
function audit(t) {
  const inspect=dir=>{
    for(const name of fs.readdirSync(dir,{withFileTypes:true})) {
      const f=dir+'/'+name.name;
      if(name.isDirectory()) inspect(f);
      else if(/\.(sqlite|mutex|log)(-journal|-wal|-shm)?$/.test(name.name)) clean(fs.readFileSync(f));
    }
  };
  for(const dir of [t.dir+'/catalog',t.dir+'/counter',...t.subjects.map(s=>s.dir)]) inspect(dir);
}
function request(options,body) {
  const payload=body && Buffer.from(JSON.stringify(body));
  return new Promise((resolve,reject)=>{
    const req=https.request({agent:false,minVersion:'TLSv1.3',rejectUnauthorized:true,...options,
      method:body?'POST':'GET',headers:{...options.headers,...(body?{
        'content-type':'application/json','content-length':payload.length}:{})}},async res=>{
      try {
        const parts=[];
        for await(const b of res) parts.push(b);
        const raw=Buffer.concat(parts);
        clean(raw);
        resolve({status:res.statusCode,headers:res.headers,data:JSON.parse(raw)});
      } catch(e) {reject(e);}
    });
    req.on('error',reject);
    req.setTimeout(5000,()=>req.destroy(Error('timeout')));
    req.end(payload);
  });
}
async function listen(s,address,port) {
  s.listen(port,address);
  await once(s,'listening');
  assert.equal(s.address().address,address);
  return s;
}
async function close(s) {
  if(!s?.listening) return;
  const done=once(s,'close');
  s.close();
  s.closeAllConnections();
  await done;
}
function observe(t,s) {
  const sockets=new WeakMap();
  const opened=new Map();
  s.on('connection',sock=>opened.set(sock.remotePort,performance.now()));
  s.on('secureConnection',sock=>{
    assert.equal(sock.getProtocol(),'TLSv1.3');
    assert(sock.authorized);
    t.tls++;
    t.handshakes.push(performance.now()-opened.get(sock.remotePort));
    opened.delete(sock.remotePort);
    sockets.set(sock,t.tls);
  });
  s.prependListener('request',(req,res)=>{
    const op=req.url.slice(prefix.length);
    const a={op,host:req.socket.getPeerCertificate().subject.CN,time:Date.now(),socket:sockets.get(req.socket)};
    t.calls.push(a);
    const chunks=[];
    clean(req.rawHeaders.join(' '));
    assert.equal(req.headers.connection,'close');
    req.on('data',chunk=>{clean(chunk);chunks.push(chunk);});
    const write=res.writeHead;
    res.writeHead=function(status,h) {
      assert(!h['Transfer-Encoding']);
      a.length=Number(h['Content-Length']);
      return write.apply(this,arguments);
    };
    const send=res.end;
    res.end=function(bytes,...args) {
      clean(bytes);
      assert.equal(a.length,bytes.length);
      a.status=res.statusCode;
      a.reply=JSON.parse(bytes);
      const raw=Buffer.concat(chunks);
      clean(raw);
      if(raw.length) a.body=JSON.parse(raw);
      if(op==='events' && a.status===200) {
        audit(t);
        if(t.drop) {
          const fn=t.drop;
          t.drop=null;
          fn(a);
          req.socket.destroy();
          return;
        }
      }
      return send.call(this,bytes,...args);
    };
    if(t.tick && op==='heartbeat') t.tick(a);
  });
}
async function campaign(options,fn) {
  const t=fixture(options.sources,options.ttl,options.laptop);
  const {c,subjects,files,dir}=t;
  const host=c.portalName+':8443';
  const children=new Set();
  t.calls=[];
  t.tls=0;
  t.handshakes=[];
  t.startRelay=async()=>{t.relay=await listen(relay(c,files,dir+'/catalog'),vip,18787);};
  t.startGateway=async()=>{
    const g=gateway(c,files,dir+'/counter',18787);
    observe(t,g);
    t.gateway=await listen(g,vip,19443);
  };
  t.post=(s,op,body,header=vip)=>request({hostname:vip,port:19443,headers:{Host:header},
    key:s.read('client.key'),cert:s.read('client.crt'),ca:s.read('ca.crt'),path:prefix+op},body);
  t.page=(path,body,cookie='',peer=vip)=>request({hostname:ui,localAddress:peer,port:8443,
    ca:files('ui-ca.crt'),servername:c.portalName,path,headers:{host,origin:'https://'+host,cookie,'x-portal-library':'1'}},body);
  t.login=async(peer=vip)=>{
    const r=await t.page('/login',{password:files('login-secret').toString()},'',peer);
    assert.equal(r.status,200);
    const raw=r.headers['set-cookie'][0];
    assert(raw.startsWith('__Host-') && raw.includes('Secure; HttpOnly; SameSite=Strict') && !raw.includes('Domain='));
    return raw.split(';')[0];
  };
  t.send=async(s=subjects[0],mode='once',fail=false)=>{
    const proc=spawn(process.execPath,['--disable-warning=ExperimentalWarning',__dirname+'/driver.cjs',
      s.dir,s.anchor,mode],{env,stdio:['ignore','pipe','pipe']});
    children.add(proc);
    t.last=proc;
    const timer=setTimeout(()=>proc.kill('SIGKILL'),options.laptop?95000:65000);
    const out=[],err=[];
    proc.stdout.on('data',b=>out.push(b));
    proc.stderr.on('data',b=>err.push(b));
    const [code,signal]=await once(proc,'close');
    children.delete(proc);
    clearTimeout(timer);
    const stdout=Buffer.concat(out),stderr=Buffer.concat(err);
    clean(stdout);clean(stderr);
    if(fail) {
      assert(code!==0);
      return {code,signal,error:stderr.toString().trim()};
    }
    if(code!==0) throw Error('Client refused '+(stderr.toString().match(/^[A-Z_]+$/m)?.[0]||'unknown'));
    return JSON.parse(stdout);
  };
  try {
    if(options.laptop) assert(options.authority);
    if(options.authority) await options.authority(t);
    else for(const s of subjects) s.approve(19443);
    await t.startRelay();
    await t.startGateway();
    t.portal=await listen(portal(c,files,18787),ui,8443);
    await fn(t);
    audit(t);
  } finally {
    for(const child of children) child.kill('SIGKILL');
    await Promise.all([t.gateway,t.portal,t.relay].map(close));
    try { t.disposeIssuer?.(); } finally { t.cleanup(); }
    assert(!fs.existsSync(t.dir) && subjects.every(s=>!fs.existsSync(s.dir)));
  }
}
function report(e) {
  const message=/^Client refused [A-Z_]+$/.test(e.message)?e.message:'';
  console.error('FAIL',e.code||e.name,message,e.stack?.match(/(?:staging|synthetic)\/[a-z0-9/.-]+:\d+:\d+/g)?.join(','));
  process.exitCode=1;
}
module.exports={campaign,close,clean,audit,report,sleep};
