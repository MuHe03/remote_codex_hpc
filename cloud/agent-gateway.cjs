'use strict';
// Disjoint H3 and V1 certificate policies. No static files or UI.
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const {X509Certificate} = require('node:crypto');
const path = require('node:path');
const LIMIT = 8 * 1024 * 1024;
const API = '/api/agent/';
const HOST = /^[a-z][a-z0-9-]{0,61}$/;
const POST = new Set(['register','heartbeat','release','events'].map(s => API+s));
const {pins:loadPins}=require('./metadata-v1.cjs');
const {forwardMetadata}=require('./metadata-transport.cjs');
function validate(method, target, bytes, id) {
  if (typeof id!=='string' || !HOST.test(id) || !target || target.length > 2048) return null;
  if (method === 'GET' && target.startsWith(API+'commands?') && !bytes.length && !target.includes('#')) {
    const q = new URLSearchParams(target.slice(target.indexOf('?')+1));
    const allowed = ['hostId','after','ack','relayInstanceId','lane'];
    for (const k of q.keys()) if (!allowed.includes(k) || q.getAll(k).length !== 1) return null;
    if (q.get('hostId') !== id) return null;
    if (q.has('lane') && !['normal','control'].includes(q.get('lane'))) return null;
    for (const k of ['after','ack']) if (q.has(k) && !/^\d{1,18}$/.test(q.get(k))) return null;
    return {target:API+'commands?'+q.toString(),body:Buffer.alloc(0)};
  }
  if (method !== 'POST' || !POST.has(target)) return null;
  let b;
  try { b=JSON.parse(bytes.toString('utf8')); } catch {return null;}
  if(!b || b.mode==='metadata-only' || Array.isArray(b) || typeof b!=='object' || (b.hostId!==undefined && b.hostId!==id)) return null;
  if(target===API+'events') {
    if (('event' in b) === ('events' in b)) return null;
    const events = b.event ? [b.event] : b.events;
    if(!Array.isArray(events) || !events.length || events.some(e=>!e || e.mode==='metadata-only' || e.hostId!==id || typeof e.type!=='string')) return null;
  } else if (b.hostId!==id) return null;
  return {target,body:Buffer.from(JSON.stringify(b))};
}
function createGateway({cert,key,ca,pins,token,upstreamPort=8787,publicIPv4='127.0.0.1',admit,metadataSecret=token}) {
  if (!token || token.length < 32 || /\s/.test(token)) throw Error('invalid relay credential');
  const gw=https.createServer({key,cert,ca,minVersion:'TLSv1.3',requestCert:true,
    rejectUnauthorized:true,maxHeaderSize:8192,requestTimeout:30000,headersTimeout:12000,
    handshakeTimeout:10000},async(req,res)=>{
    const end = status=>{
      const payload=Buffer.from('{"ok":false}');
      if (!res.headersSent) res.writeHead(status,{'Content-Length':payload.length,
        'Content-Type':'application/json','Cache-Control':'no-store'});
      res.end(payload);
    };
    try {
      if(!req.socket.authorized) return end(403);
      const fp=req.socket.getPeerCertificate().fingerprint256?.replaceAll(':','').toLowerCase();
      const id=pins.get(fp);
      if(admit && (!id || !admit(req.socket.getPeerCertificate().raw,id))) return end(403);
      if(id?.mode==='metadata-only') return await forwardMetadata(req,res,id,metadataSecret,upstreamPort,publicIPv4);
      if(!id || req.headers.cookie || req.headers.authorization || req.headers.origin || req.headers['transfer-encoding']) return end(403);
      if(req.method==='POST' && !/^application\/json(?:;|$)/i.test(req.headers['content-type']||'')) return end(415);
      if(Number(req.headers['content-length']||0)>LIMIT) return end(413);
      let size=0;const chunks=[];
      for await (const c of req) { size+=c.length; if(size>LIMIT)return end(413);chunks.push(c); }
      const v=validate(req.method,req.url,Buffer.concat(chunks),id);
      if (!v) return end(403);
      if(admit && !admit(req.socket.getPeerCertificate().raw,id)) return end(403);
      const headers={'authorization':'Bearer '+token,'content-type':'application/json','content-length':v.body.length};
      for (const h of ['x-remote-codex-agent-instance','x-remote-codex-agent-lease']) {
        const val=req.headers[h];
        if(val && (val.length>256 || /[\r\n,]/.test(val)))return end(400);
        if(val)headers[h]=val;
      }
      const out=http.request({host:'127.0.0.1',port:upstreamPort,path:v.target,method:req.method,headers},r=>{
        res.writeHead(r.statusCode,{'content-type':'application/json','cache-control':'no-store'});
        r.on('error',()=>res.destroy());r.pipe(res);
      });
      out.on('error',()=>{if(!res.headersSent)end(502);else res.destroy();});
      out.setTimeout(25000,()=>out.destroy());
      res.on('close',()=>{ if(!res.writableEnded) out.destroy(); });
      out.end(v.body);
    } catch {if(!res.headersSent)end(400);else res.destroy();}
  });
  gw.maxConnections=32;gw.keepAliveTimeout=10000;
  return gw;
}
module.exports={validate,loadPins,createGateway};
if (require.main===module) {
  const bind=process.env.GATEWAY_BIND;
  // Require an explicitly selected local RFC 1918 address on the gateway host.
  const local = Object.values(require('node:os').networkInterfaces()).flat()
    .some(nic => nic && !nic.internal && nic.address === bind);
  const [first,second] = String(bind).split('.').map(Number);
  const privateIP = first === 10 || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168);
  if (!net.isIPv4(bind) || !local || !privateIP) throw Error('GATEWAY_BIND must be a local private IPv4 address');
  const read=name=>fs.readFileSync(path.join(process.env.CREDENTIALS_DIRECTORY,name));
  const cert=read('gateway.crt');
  if (!new X509Certificate(cert).checkIP(process.env.PUBLIC_IPV4)) throw Error('public IP SAN mismatch');
  const gw=createGateway({cert,publicIPv4:process.env.PUBLIC_IPV4,key:read('gateway.key'),ca:read('link-root.crt'),
    pins:loadPins(read('hosts.json')),token:read('relay.token').toString().trim()});
  gw.listen(443,bind);
}
