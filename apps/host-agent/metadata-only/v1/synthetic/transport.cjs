'use strict';
const https=require('node:https');
const tls=require('node:tls');
const {X509Certificate}=require('node:crypto');
const {uuid,day}=require('../../fixtures.cjs');
const {authorized,sha}=require('./approval.cjs');
const {api,must,encode,response}=require('../protocol.cjs');

function transport(g,budget,signal){
  must(authorized(g),'DENIED');
  function peer(host,cert){
    const error=tls.checkServerIdentity(g.ip,cert);
    if(error)return error;
    const x=new X509Certificate(cert.raw);
    if(host!==g.ip||!x.checkIP(g.ip)||sha(x.publicKey.export({type:'spki',format:'der'}))!==g.pin)
      return Error('IDENTITY');
  }
  async function post(action,body){
    must(['register','heartbeat','events','release'].includes(action),'ROUTE');
    const raw=encode(action,body,g.policy);
    if(action==='events'){
      must(g.role==='index'&&body.sync==='full'&&body.sessions.length>0,'DATA');
      for(const row of body.sessions){
        const i=Number.parseInt(row.nativeThreadId?.slice(-12),16);
        must(i>=1&&i<=g.count&&row.nativeThreadId===uuid(i)&&row.threadEvidence==='session_meta'&&
          row.projectId===g.policy.projectIds[(i-1)%3]&&row.createdSource==='session_meta'&&
          row.createdAt===new Date(day).toISOString()&&!Object.hasOwn(row,'lastActivityAt')&&
          !Object.hasOwn(row,'activitySource')&&Date.parse(row.observedAt)>=g.start&&Date.parse(row.observedAt)<g.end,'DATA');
      }
    }
    const release=action==='release';
    if(!release)signal.throwIfAborted();
    budget.reserve(action);
    const timeout=budget.left(release);
    must(timeout>0,'EXPIRED');
    return new Promise((resolve,reject)=>{
      // A private one-shot agent ignores HTTP(S)_PROXY and the global agent.
      const req=https.request({agent:false,hostname:g.ip,port:g.port,family:4,method:'POST',
        path:api.prefix+action,ca:g.ca,cert:g.cert,key:g.key.export({format:'pem',type:'pkcs8'}),
        minVersion:'TLSv1.3',maxVersion:'TLSv1.3',rejectUnauthorized:true,checkServerIdentity:peer,
        signal:release?undefined:signal,headers:{Host:g.ip,'Content-Type':'application/json',
          'Content-Length':raw.length,Connection:'close'}},async res=>{
        try{
          const h=res.headers;
          must(res.socket.authorized&&res.socket.getProtocol()==='TLSv1.3'&&
            /^application\/json(?:;\s*charset=utf-8)?$/i.test(h['content-type']||'')&&
            !h['transfer-encoding']&&!h['content-encoding']&&!h.location&&
            /^[1-9]\d*$/.test(h['content-length'])&&+h['content-length']<=api.limits.maxBytes,'BAD_RESPONSE');
          resolve(response(action,res.statusCode,await api.read(res)));
        }catch(e){res.destroy();reject(e);}
        finally{clearTimeout(timer);}
      });
      const timer=setTimeout(()=>req.destroy(Object.assign(Error('timeout'),{code:'ETIMEDOUT'})),Math.min(timeout,10000));
      req.on('error',e=>{clearTimeout(timer);reject(e);});
      req.on('socket',s=>s.once('secureConnect',()=>{
        if(!s.authorized||s.remoteAddress!==g.ip||s.remotePort!==g.port||
          s.getProtocol()!=='TLSv1.3'||budget.left(release)<=0||(!release&&signal.aborted)){
          req.destroy(Error('DENIED'));return;
        }
        req.end(raw);
      }));
    });
  }
  return {post};
}
module.exports={transport};
