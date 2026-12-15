'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs'), crypto=require('node:crypto'),https=require('node:https'),http=require('node:http');
const {loadPins,createGateway}=require('../../../cloud/agent-gateway.cjs');
const get=f=>fs.readFileSync(f);
const hostId='lab-g3-cir';
const token=crypto.randomBytes(32).toString('hex');
const pins=loadPins(JSON.stringify({[hostId]:new crypto.X509Certificate(get(hostId+'.crt')).fingerprint256}));
const bind=s=>new Promise((ok,bad)=>{s.once('error',bad);s.listen(0,'127.0.0.1',()=>ok(s.address().port));});
let count=0;
const up=http.createServer((req,res)=>{
  assert.equal(req.headers.authorization,'Bearer '+token);
  assert.equal(req.headers['x-remote-codex-agent-instance'],'abc');
  assert.equal(req.headers['x-relay-control-token'],undefined);
  count++;req.resume();res.end('{"ok":true}');
});
(async()=>{
 const gw=createGateway({cert:get('gateway.crt'),key:get('gateway.key'),ca:get('link-root.crt'),pins,token,upstreamPort:await bind(up)});
 try {
 const port=await bind(gw);
 function request(path,b,id=hostId) {
  const data=b?JSON.stringify(b):'';
  return new Promise((ok,bad)=>{
   const r=https.request({hostname:'127.0.0.1',port,agent:false,path,method:b?'POST':'GET',
     ca:get('link-root.crt'),...(id?{cert:get(id+'.crt'),key:get(id+'.key')}:{}),
     headers:{'content-type':'application/json','content-length':Buffer.byteLength(data),
       'x-remote-codex-agent-instance':'abc','x-relay-control-token':'blocked'}},res=>{res.resume();res.on('end',()=>ok(res.statusCode));});
   r.on('error',bad);r.end(data);
  });
 }
 const agent='/api/agent/';
 for(const s of ['register','heartbeat','release'])assert.equal(await request(agent+s,{hostId}),200);
 assert.equal(await request(agent+'events',{events:[{hostId,type:'session.discovery'}]}),200);
 assert.equal(await request(agent+'events',{event:{hostId,type:'session.transcript'}}),200);
 const url=agent+'commands?hostId='+hostId+'&lane=normal&ack=0&after=1&relayInstanceId=xyz';
 assert.equal(await request(url),200);
 for(const target of ['/','/api/hosts',url+'&hostId=other',url+'&key=x',url.replace(hostId,'lab-g1-cir')])
  assert.equal(await request(target),403);
 assert.equal(await request(agent+'events',{events:[{hostId,type:'test'},{hostId:'bad',type:'test'}]}),403);
 assert.equal(await request(agent+'register',{hostId:'other'}),403);
 assert.equal(await request('/api/auth/setup',{hostId}),403);
 assert.equal(await request(url,null,'lab-g1-cir'),403);
 await assert.rejects(request(url,null,null));
 assert.equal(count,6);
 console.log('PASS mTLS ingress: 6 accepted requests, 10 refused. Mock upstream only.');
 }finally{gw.close();up.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
