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
process.on('message',f=>{fault=f;process.send({armed:true});});
gw.on('request',(req,res)=>{
 const t=performance.now(),chunks=[],response=[];
 const op=req.url.split('/').pop();
 const pathOK=['events','register','heartbeat','release'].includes(op);
 const mode=op==='events'?fault:'';
 if(mode&&!mode.startsWith('repeat'))fault='';
 let marker=false;
 req.on('data',c=>{if(pathOK)chunks.push(c);});
 const end=res.end.bind(res);
 res.end=function(chunk,...args){
  const bytes=Buffer.concat(chunks);
  let b={},r={};
  try{b=JSON.parse(bytes);}catch{}
  try{r=JSON.parse(chunk);}catch{}
  const record={op:pathOK?op:'denied',status:res.statusCode,ms:+(performance.now()-t).toFixed(2),
    bytes:bytes.length,out:Buffer.byteLength(chunk||''),marker:bytes.includes('SYNTH_PRIVATE_'),
    tls:req.socket.getProtocol(),mem:process.resourceUsage().maxRSS};
  if(op==='events'&&b?.type==='session.discovery'){
    record.seq=Number.isSafeInteger(b.seq)?b.seq:null;
    record.batch=/^[a-f0-9-]{36}$/.test(b.batchId)?b.batchId:null;
    record.n=Array.isArray(b.sessions)?b.sessions.length:null;
  }
  if(typeof r?.fullComplete==='boolean')Object.assign(record,{full:r.fullComplete,open:r.openScan?.nextPage??null,next:r.nextSeq,duplicate:r.duplicate});
  process.send({record});
  if(mode==='lost'&&record.status===200)return res.destroy();
  return end(chunk,...args);
 };
 if(['413','503','repeat503'].includes(mode)){
  req.on('end',()=>{
    const bytes=Buffer.from(JSON.stringify({ok:false,code:mode==='413'?'TOO_LARGE':'UNAVAILABLE'}));
    res.writeHead(mode==='413'?413:503,{'content-type':'application/json','content-length':bytes.length});
    res.end(bytes);
  });
  return;
 }
 handle.call(gw,req,res);
});
gw.listen(19443,'127.0.0.1',()=>process.send({ready:true}));
