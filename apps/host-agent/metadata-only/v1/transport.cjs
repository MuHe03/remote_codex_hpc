'use strict';
const https=require('node:https'),tls=require('node:tls'),fs=require('node:fs');
const {X509Certificate}=require('node:crypto');
const {api,must,fail,encode,response}=require('./protocol.cjs');
const {authorized}=require('./sandbox.cjs');

function transport(c){
  must(authorized(c),'DENIED');
  const cert=fs.readFileSync(c.cert);
  must(new X509Certificate(cert).subject==='CN='+c.policy.hostId,'DENIED');
  const agent=new https.Agent({keepAlive:true,maxSockets:2,ca:fs.readFileSync(c.ca),
    cert,key:fs.readFileSync(c.key),rejectUnauthorized:true,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',
    checkServerIdentity(host,peer){
      return tls.checkServerIdentity(host,peer)||
        (new X509Certificate(peer.raw).checkIP('127.0.0.1')?undefined:Error('IP_SAN'));
    }});
  const metrics={bytes:0,count:0,encodeMs:0};
  function post(action,body){
    const start=performance.now();
    const raw=encode(action,body,c.policy);
    metrics.encodeMs+=performance.now()-start;
    metrics.count++;metrics.bytes+=raw.length;
    return new Promise((resolve,reject)=>{
      const req=https.request({agent,hostname:'127.0.0.1',port:c.port,method:'POST',
        path:api.prefix+action,headers:{Host:'127.0.0.1','Content-Type':'application/json',
          'Content-Length':raw.length,Connection:'keep-alive'}},async res=>{
        try{
          const h=res.headers;
          must(res.socket.authorized&&res.socket.getProtocol()==='TLSv1.3','TLS');
          must(/^application\/json(?:;\s*charset=utf-8)?$/i.test(h['content-type']||'')&&
            !h['transfer-encoding']&&!h['content-encoding']&&!h.location&&
            /^[1-9]\d*$/.test(h['content-length'])&&+h['content-length']<=api.limits.maxBytes,'BAD_RESPONSE');
          const bytes=await api.read(res);
          resolve(response(action,res.statusCode,bytes));
        }catch(e){res.destroy();reject(e);}
        finally{clearTimeout(timer);}
      });
      const timer=setTimeout(()=>req.destroy(Object.assign(Error('timeout'),{code:'ETIMEDOUT'})),10000);
      req.on('error',e=>{clearTimeout(timer);reject(e);});
      req.end(raw);
    });
  }
  return {post,metrics,close:()=>agent.destroy()};
}
module.exports={transport};
