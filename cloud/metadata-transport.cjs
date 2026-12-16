'use strict';
const http=require('node:http');
const m=require('./metadata-v1.cjs');

// Never forward arbitrary headers, an upstream error, a command result, or
// the general-purpose Relay credential to this route.
async function forwardMetadata(req,res,p,secret,port,publicIPv4){
  const send=(status,data)=>{
    if(!res.destroyed){
      const payload=Buffer.from(JSON.stringify(data));
      res.writeHead(status,{'Content-Length':payload.length,'Content-Type':'application/json','Cache-Control':'no-store'});
      res.end(payload);
    }
  };
  try{
    const action=m.route(req.method,req.url);
    m.headers(req);
    m.check(req.headers.host===publicIPv4 || req.headers.host===publicIPv4+':443','DENIED');
    const body=m.validate(action,m.parse(await m.read(req)),p);
    // Only forward a fresh encoding of the validated values.
    const bytes=Buffer.from(JSON.stringify(body));
    const reply=await new Promise((resolve,reject)=>{
      const out=http.request({host:'127.0.0.1',port,method:'POST',path:req.url,
        headers:{'content-type':'application/json','content-length':bytes.length,
          'x-metadata-pin':p.fingerprint,'x-metadata-proof':m.proof(secret,p.fingerprint,req.url,bytes)}},
        async r=>{
          try{
            const chunks=[];let total=0;
            for await(const c of r){
              total+=c.length;
              if(total>4096){r.destroy();throw Error();}
              chunks.push(c);
            }
            const data=m.reply(action,r.statusCode,m.parse(Buffer.concat(chunks)));
            if(r.statusCode===200 && action==='events' && data.ackSeq!==body.seq)throw Error();
            resolve([r.statusCode,data]);
          }catch{reject(Error());}
        });
      out.on('error',reject);
      out.setTimeout(10000,()=>out.destroy(Error()));
      out.end(bytes);
    });
    send(...reply);
  }catch(e){
    req.resume();
    send(...m.failure(e));
  }
}
module.exports={forwardMetadata};
