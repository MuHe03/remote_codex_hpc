'use strict';
const {readFileSync}=require('node:fs');
const {timingSafeEqual}=require('node:crypto');
const m=require('../../cloud/metadata-v1.cjs');

// A dedicated, read-only policy snapshot is required for V1. With no policy the
// original H3 transport can run, but no metadata-only route can be negotiated.
function metadataHttp(file){
  const policies=file?m.pins(readFileSync(file)):new Map();
  const reserved=new Set([...policies.values()].filter(v=>typeof v==='object').map(v=>v.hostId));
  function matches(req){
    return req.url.startsWith('/api/agent/metadata') ||
      Object.keys(req.headers).some(h=>h.startsWith('x-metadata-'));
  }
  function denyLegacy(b){
    return b && (reserved.has(typeof b.hostId==='string'?b.hostId.trim():'') ||
      b.mode===m.base.mode || b.type===m.capability);
  }
  async function handle(req,res,secret,library){
    const send=(status,data)=>{
      if(!res.destroyed){
        res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});
        res.end(JSON.stringify(data));
      }
    };
    try {
      const op=m.route(req.method,req.url);
      const fp=req.headers['x-metadata-pin'];
      const p=policies.get(fp);
      m.check(req.socket.remoteAddress==='127.0.0.1' && p?.mode===m.base.mode &&
        typeof secret==='string' && secret.length>=32,'DENIED');
      m.headers(req,true);
      m.check(req.headers.host==='127.0.0.1:'+req.socket.localPort,'DENIED');
      const bytes=await m.read(req);
      const supplied=req.headers['x-metadata-proof'];
      m.check(typeof supplied==='string'&&/^[a-f0-9]{64}$/.test(supplied) &&
        timingSafeEqual(Buffer.from(supplied),Buffer.from(m.proof(secret,fp,req.url,bytes))),'DENIED');
      const body=m.parse(bytes);
      m.validate(op,body,p);
      m.check(library?.metadata,'UNAVAILABLE');
      send(200,m.reply(op,200,library.metadata.ingest(op,body,p)));
    }catch(e){
      req.resume();
      send(...m.failure(e));
    }
  }
  return {matches,handle,denyLegacy,reserved};
}
module.exports={metadataHttp};
