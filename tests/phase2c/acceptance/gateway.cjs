'use strict';
// Dedicated child process. Use only after checking that the namespace has lo alone.
const {guard,source}=require('../tests/lab.cjs');
guard();
const fs=require('fs'),{createGateway,loadPins}=require(source+'/cloud/agent-gateway.cjs');
const get=p=>fs.readFileSync(p);
const [cert,key,ca,pins,root]=process.argv.slice(2);
const gw=createGateway({cert:get(cert),key:get(key),ca:get(ca),pins:loadPins(get(pins)),
 token:get(root+'/relay-auth-token.txt').toString().trim(),upstreamPort:18787});
const [handle]=gw.listeners('request');
gw.removeListener('request',handle);
let fault='';
const instances=new Map();
process.on('message',f=>{fault=f;process.send({armed:true});});
gw.on('request',(req,res)=>{
 const t=performance.now(),chunks=[],response=[];
 const op=req.url.split('/').pop();
 const pathOK=req.method==='POST'&&req.url===require(source+'/cloud/metadata-v1.cjs').prefix+op&&['events','register','heartbeat','release'].includes(op);
 const mode=op==='events'?fault:'';
 if(mode&&!mode.startsWith('repeat'))fault='';
 let marker=false;
 req.on('data',c=>{if(pathOK)chunks.push(c);});
 const end=res.end.bind(res);
 res.end=function(chunk,...args){
  const bytes=Buffer.concat(chunks);
  const raw=JSON.stringify(req.rawHeaders);
  const headers='POST '+req.url+' HTTP/1.1\r\n'+req.rawHeaders.reduce((s,v,i)=>s+v+(i%2?'\r\n':': '),'')+'\r\n';
  let b={},r={};
  try{b=JSON.parse(bytes);}catch{}
  try{r=JSON.parse(chunk);}catch{}
  const record={op:pathOK?op:'denied',status:res.statusCode,ms:+(performance.now()-t).toFixed(2),
    framing:res.chunkedEncoding?'chunked':'length',bytes:bytes.length,out:Buffer.byteLength(chunk||''),marker:/SYNTH_PRIVATE_|\/tmp\/catalog-v1-|rollout-/.test(raw+bytes.toString()),reqBytes:Buffer.byteLength(headers)+bytes.length,
    tls:req.socket.getProtocol(),mem:process.resourceUsage().maxRSS};
  if(!instances.has(b.agentInstanceId))instances.set(b.agentInstanceId,instances.size+1);
  record.instance=instances.get(b.agentInstanceId);
  if(r?.code)record.code=r.code;
  if(op==='events'&&b?.type==='session.discovery'){
    record.snap=b.sessions.map(({observedAt,...row})=>[row.sessionId,require("crypto").createHash("sha256").update(JSON.stringify(row)).digest("hex")]);
    record.kind=b.sync;record.claim=b.sessions?.some(s=>['runtimeStatus','writerActive','evidenceAt','runtimeEvidence'].some(k=>Object.hasOwn(s,k)));
    record.seq=Number.isSafeInteger(b.seq)?b.seq:null;
    record.batch=/^[a-f0-9-]{36}$/.test(b.batchId)?b.batchId:null;
    record.n=Array.isArray(b.sessions)?b.sessions.length:null;
  }
  if(typeof r?.fullComplete==='boolean')Object.assign(record,{full:r.fullComplete,open:r.openScan?.nextPage??null,next:r.nextSeq,duplicate:r.duplicate});
  record.responseBytes=Buffer.byteLength(res._header||'')+record.out;
  process.send({record});
  if(mode==='hold'&&record.status===200)return;
  if(mode==='lost'&&record.status===200)return res.destroy();
  return end(chunk,...args);
 };
 if(['413','503','repeat503'].includes(mode)){
  req.on('end',()=>{const data=JSON.stringify({ok:false,code:mode==='413'?'TOO_LARGE':'UNAVAILABLE'});
    res.writeHead(mode==='413'?413:503,{'content-type':'application/json','content-length':Buffer.byteLength(data)});
    res.end(data);});
  return;
 }
 handle.call(gw,req,res);
});
gw.listen(19443,'127.0.0.1',()=>process.send({ready:true}));
