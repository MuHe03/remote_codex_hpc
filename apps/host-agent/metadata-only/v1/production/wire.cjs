'use strict';
const https=require('node:https');
const tls=require('node:tls');
const {isIPv4}=require('node:net');
const {randomUUID,X509Certificate,createPrivateKey}=require('node:crypto');
const {isDeepStrictEqual:same}=require('node:util');
const {setTimeout:pause}=require('node:timers/promises');
const {api,common,encode,response,must}=require('../protocol.cjs');
const {read,hash,hex,exact,publish,requireMode}=require('./guard.cjs');

function client(g){
  requireMode(g,publish);
  const endpoint=read(g.dir+'/endpoint.json');
  must(hash(endpoint)===g.t.endpoint,'PIN');
  const e=api.parse(endpoint);
  exact(e,'purpose hostId ip caDer clientDer serverSpki');
  must(e.purpose==='production-metadata-v1'&&e.hostId===g.p.hostId&&isIPv4(e.ip)&&
    [e.caDer,e.clientDer,e.serverSpki].every(hex),'PIN');
  function cert(name,pin){
    const pem=read(g.dir+'/'+name+'.crt');
    must(/^-----BEGIN CERTIFICATE-----\r?\n[a-zA-Z0-9+/=\r\n]+-----END CERTIFICATE-----\s*$/.test(pem.toString()),'PIN');
    const x=new X509Certificate(pem);
    must(hash(x.raw)===pin&&Date.parse(x.validFrom)<=Date.now()&&Date.parse(x.validTo)>=g.t.end,'PIN');
    return x;
  }
  const ca=cert('ca',e.caDer),leaf=cert('client',e.clientDer);
  must(ca.ca&&ca.subject!=='CN=Synthetic Test Root'&&ca.verify(ca.publicKey)&&
    !leaf.ca&&leaf.subject==='CN='+g.p.hostId&&leaf.issuer===ca.subject&&leaf.verify(ca.publicKey)&&
    leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.2'),'PIN');
  const key=read(g.dir+'/client.key');
  must(leaf.checkPrivateKey(createPrivateKey(key)),'PIN');
  function checkServerIdentity(host,peer){
    const x=new X509Certificate(peer.raw);
    if(host!==e.ip||tls.checkServerIdentity(e.ip,peer)||!x.checkIP(e.ip)||
      hash(x.publicKey.export({format:'der',type:'spki'}))!==e.serverSpki)return Error('PIN');
  }
  async function post(action,body,signal){
    requireMode(g,publish);
    signal?.throwIfAborted();
    const raw=encode(action,body,g.p);
    const left=Math.floor(g.left())-(action==='release'?0:3000);
    must(left>0,'EXPIRED');
    return new Promise((resolve,reject)=>{
      const req=https.request({agent:false,method:'POST',hostname:e.ip,port:443,family:4,
        path:api.prefix+action,signal,ca:ca.toString(),cert:leaf.toString(),key,
        minVersion:'TLSv1.3',maxVersion:'TLSv1.3',rejectUnauthorized:true,checkServerIdentity,
        headers:{Host:e.ip,Connection:'close','Content-Type':'application/json','Content-Length':raw.length}},
      async res=>{
        try{
          const h=res.headers;
          must(res.socket.authorized&&res.socket.getProtocol()==='TLSv1.3','PIN');
          must(res.headersDistinct['content-length']?.length===1&&res.headersDistinct['content-type']?.length===1&&
            /^application\/json(?:;\s*charset=utf-8)?$/i.test(h['content-type'])&&
            !['location','transfer-encoding','content-encoding'].some(k=>Object.hasOwn(h,k))&&
            /^[1-9]\d*$/.test(h['content-length'])&&Number(h['content-length'])<=api.limits.maxBytes,'BAD_RESPONSE');
          const bytes=await api.read(res);
          g.check();resolve(response(action,res.statusCode,bytes));
        }catch(err){res.destroy();reject(err);}
        finally{clearTimeout(timer);}
      });
      const timer=setTimeout(()=>req.destroy(Object.assign(Error(),{code:'ETIMEDOUT'})),Math.min(left,10000));
      req.on('error',err=>{clearTimeout(timer);reject(err);});
      req.end(raw);
    });
  }
  return {post,close:()=>key.fill(0)};
}
const progress=r=>({nextSeq:r.nextSeq,openScan:r.openScan,fullComplete:r.fullComplete});
function after(h,b){
  return {nextSeq:b.seq+1,fullComplete:h.progress.fullComplete||b.sync==='full'&&b.final,
    openScan:b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1}};
}
async function deliver(g,h,page,commit,signal){
  requireMode(g,publish);
  must(!h.endpoint||h.endpoint===g.t.endpoint,'PIN');
  const net=client(g),base=common(g.p,randomUUID());
  let registered=false,reconnect=false,replay=false,renewAt=0,failures=0,acks=0;
  const temporary=['ECONNRESET','ETIMEDOUT','ECONNREFUSED','EPIPE','UNAVAILABLE','REGISTER_REQUIRED'];
  try{
    if(!h.endpoint){h.endpoint=g.t.endpoint;commit();}
    while(h.cursor<h.pages){
      const body={...page(h.cursor+1),agentInstanceId:base.agentInstanceId};
      const expected=after(h,body);
      must(body.seq===h.progress.nextSeq&&body.final===(h.cursor+1===h.pages),'PROGRESS');
      try{
        if(!registered||reconnect||performance.now()>=renewAt){
          const r=await net.post(registered&&!reconnect?'heartbeat':'register',base,signal);
          registered=true;reconnect=false;renewAt=performance.now()+30000;
          replay=same(progress(r),expected);
          must(replay||same(progress(r),h.progress),'PROGRESS');
        }
        const ack=await net.post('events',body,signal);
        must(ack.ackSeq===body.seq&&same(progress(ack),expected)&&(!replay||ack.duplicate),'PROGRESS');
        h.progress=expected;h.cursor++;
        if(body.final){
          h.preview=null;
          if(body.sync==='full')h.fullAt=h.scanTime;
        }
        commit();acks++;failures=0;replay=false;
      }catch(err){
        if(!temporary.includes(err.code)||++failures>=5)throw err;
        const delay=2000*2**(failures-1)*(1+Math.random()*0.2);
        must(g.left()>delay+3000,'EXPIRED');
        await pause(delay,undefined,{signal});
        reconnect=true;
      }
    }
  }finally{
    try{if(registered)await net.post('release',base);}
    finally{net.close();}
  }
  return {acks,released:true};
}
module.exports={deliver};
