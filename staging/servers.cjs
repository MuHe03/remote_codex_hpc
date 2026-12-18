'use strict';
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const crypto = require('node:crypto');
const path = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {PortalLibrary} = require('../apps/relay/portal-library');
const {metadataHttp} = require('../apps/relay/metadata-http');
const {forwardMetadata} = require('../cloud/metadata-transport.cjs');
const wire = require('../cloud/metadata-v1.cjs');
const {requireThat, digest, active, policies, serverTLS, sourcePolicy, returnPath} = require('./policy.cjs');

function send(res,status,obj={ok:false,code:'DENIED'}) {
  const buf = Buffer.from(JSON.stringify(obj));
  res.writeHead(status,{'Content-Length':buf.length,'Content-Type':'application/json','Cache-Control':'no-store'});
  res.end(buf);
}
// Cap accepted sockets before TLS, including clients that never send a
// ClientHello. One global bucket avoids unbounded per-address accounting.
class GatewayServer extends https.Server {
  #tokens=8;
  #last=performance.now();
  emit(event,...args) {
    if(event==='connection' && this.dynamic) {
      const now=performance.now();
      this.#tokens=Math.min(8,this.#tokens+(now-this.#last)/250);
      this.#last=now;
      if(this.#tokens<1) {
        args[0].destroy();
        return true;
      }
      this.#tokens--;
    }
    return super.emit(event,...args);
  }
}
function limits(s,connections=12) {
  s.maxConnections=connections;
  s.keepAliveTimeout=3000;
  s.setTimeout(15000,socket=>socket.destroy());
  s.on('clientError',(_,socket)=>socket.destroy());
  return s;
}
const options = {maxHeaderSize:8192,requestTimeout:30000,headersTimeout:12000,handshakeTimeout:10000};
function secret(files,name) {
  const v=files(name).toString().trim();
  requireThat(/^[a-f0-9]{64}$/.test(v));
  return v;
}
function equal(a,b) {
  const x=Buffer.from(a||''), y=Buffer.from(b);
  return x.length===y.length && crypto.timingSafeEqual(x,y);
}

// A restart must use the original nonempty file. Refuse adoption of older
// or partly provisioned state instead of initializing a second budget.
function checkState(c,dir,name) {
  const db=path.join(dir,name);
  const seal=path.join(dir,'state.seal');
  function binding() {
    const st=fs.lstatSync(db,{bigint:true});
    requireThat(st.isFile() && st.size>0n && st.nlink===1n);
    return digest([digest(JSON.stringify(c)),name,st.dev,st.ino,st.birthtimeNs].join('/'));
  }
  if(fs.existsSync(seal)) {
    requireThat(fs.readFileSync(seal,'utf8')===binding());
    return ()=>{};
  }
  requireThat(fs.readdirSync(dir).length===0);
  return ()=>fs.writeFileSync(seal,binding(),{flag:'wx',mode:0o600});
}

// Keep the global ceiling and each independent allowance in the same row.
// An Index identity cannot spend Node slots, even with a nonconforming client.
// Commit the debit before parsing the request. A crash may consume a slot.
function gateway(c,files,dir,port) {
  const dynamic=sourcePolicy(c)==='dynamic-mtls';
  const tls=serverTLS(c,files), {pins}=policies(c,files);
  const key=secret(files,'link-secret');
  const seal=checkState(c,dir,'budget.sqlite');
  const db=new DatabaseSync(path.join(dir,'budget.sqlite'));
  const fingerprint=digest(JSON.stringify(c));
  const nodeShare=c.sources===3 ? Math.floor(c.requests*3/10) : 0;
  const limitsByNode=[c.requests-2*nodeShare,nodeShare,nodeShare];
  const debits=new Map();
  try {
    db.exec(`PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS budget(
        id INTEGER PRIMARY KEY CHECK(id=1), config TEXT NOT NULL, used INTEGER NOT NULL,
        idx INTEGER NOT NULL, n2 INTEGER NOT NULL, n3 INTEGER NOT NULL,
        CHECK (idx>=0 AND n2>=0 AND n3>=0 AND used=idx+n2+n3)
      ) STRICT`);
    if(!fs.existsSync(path.join(dir,'state.seal')))
      db.prepare('INSERT INTO budget VALUES(1,?,0,0,0,0)').run(fingerprint);
    const stored=db.prepare('SELECT config,idx,n2,n3 FROM budget').get();
    requireThat(stored.config===fingerprint);
    seal();
    for (const [i,column] of ['idx','n2','n3'].entries()) {
      const allowance=limitsByNode[i];
      requireThat(stored[column]<=allowance);
      const charge=db.prepare(`UPDATE budget SET used=used+1, ${column}=${column}+1
        WHERE id=1 AND used<? AND ${column}<? RETURNING used`);
      debits.set('node-0'+(i+1),req=>{
        const release=req.method==='POST' && req.url===wire.prefix+'release';
        return charge.get(c.requests,allowance-(release?0:1));
      });
    }
  } catch(e) {
    db.close();
    throw e;
  }
  const s=new GatewayServer({...options,...tls,requestCert:true,rejectUnauthorized:true,
    handshakeTimeout:4000,headersTimeout:6000,requestTimeout:12000,connectionsCheckingInterval:1000},(req,res)=>{
    try {
      const sock=req.socket;
      requireThat(active(c) && sock.authorized && sock.localAddress===c.vip &&
        (dynamic || c.egress.includes(sock.remoteAddress)));
      const policy=pins.get(digest(sock.getPeerCertificate().raw));
      requireThat(policy && debits.get(policy.nodeId)?.(req));
      returnPath(c,sock.remoteAddress);
      requireThat(active(c));
      return forwardMetadata(req,res,policy,key,port,c.vip);
    } catch {
      req.resume();
      send(res,403);
    }
  });
  s.dynamic=dynamic;
  s.on('tlsClientError',(_,socket)=>socket.destroy());
  s.once('close',()=>db.close());
  return limits(s,6);
}

async function read(req,max) {
  const chunks=[];
  let size=0;
  for await(const part of req) {
    size+=part.length;
    requireThat(size<=max);
    chunks.push(part);
  }
  return Buffer.concat(chunks);
}
const libraryURL = url => /^\/api\/library(?:\?[^#]*)?$/.test(url);
function relay(c,files,dir) {
  const key=secret(files,'link-secret'), web=secret(files,'web-secret');
  requireThat(web!==key);
  const seal=checkState(c,dir,'portal-library.sqlite');
  const file=path.join(dir,'policies.json');
  fs.writeFileSync(file,policies(c,files).data,{mode:0o600});
  const transport=metadataHttp(file);
  const lib=new PortalLibrary(dir,()=>null);
  seal();
  const ingest=(op,b,p)=>{
    wire.check(active(c),'DENIED');
    if(op==='events') {
      // One Index writer and one synchronous SQLite owner. Count even not_seen
      // rows and allow idempotent replays when already at capacity.
      const ids=new Set(lib.stmt('SELECT sessionId FROM sources').all().map(r=>r.sessionId));
      for(const item of b.sessions) ids.add(item.sessionId);
      wire.check(ids.size<=c.sessions,'DENIED');
    }
    return lib.metadata.ingest(op,b,p);
  };
  const s=http.createServer(options,async(req,res)=>{
    try {
      requireThat(req.socket.remoteAddress==='127.0.0.1' && active(c));
      if(transport.matches(req)) return transport.handle(req,res,key,{metadata:{ingest}});
      requireThat(libraryURL(req.url) && equal(req.headers['x-lab-web'],web));
      if(req.method==='GET') {
        const params=new URL(req.url,'http://localhost').searchParams;
        return send(res,200,lib.pages.request(params,req.headers['x-library-snapshot']));
      }
      requireThat(req.method==='POST' && req.headers['x-portal-library']==='1');
      const body=JSON.parse(await read(req,8192));
      requireThat(active(c));
      send(res,200,lib.edit(body));
    } catch(e) {
      req.resume();
      send(res,e.status===409?409:403);
    }
  });
  s.once('close',()=>lib.close());
  return limits(s);
}

function assets() {
  const dir=path.join(__dirname,'../apps/mobile-web/public');
  const web=path.join(__dirname,'web');
  return new Map([
    ['/', ['text/html',fs.readFileSync(path.join(web,'index.html'))]],
    ['/lab.js',['text/javascript',fs.readFileSync(path.join(web,'lab.js'))]],
    ['/lab.css',['text/css',fs.readFileSync(path.join(web,'lab.css'))]],
    ['/library.css',['text/css',fs.readFileSync(path.join(dir,'library.css'))]],
    ['/library.js',['text/javascript',fs.readFileSync(path.join(dir,'library.js'))]]
  ]);
}
function portal(c,files,port) {
  const tls=serverTLS(c,files,true);
  const site=c.portalName+':8443';
  const login=secret(files,'login-secret'), web=secret(files,'web-secret');
  requireThat(login!==web);
  const tokens=new Map(), failures=new Map(), staticFiles=assets();
  const cookie='__Host-'+c.id;
  function set(res,id,age) {
    res.setHeader('Set-Cookie',cookie+'='+id+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age);
  }
  const s=https.createServer({...options,...tls},async(req,res)=>{
    res.setHeader('Content-Security-Policy',"default-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Referrer-Policy','no-referrer');
    res.setHeader('X-Content-Type-Options','nosniff');
    try {
      const peer=req.socket.remoteAddress, h=req.headers;
      requireThat(active(c) && c.peers.includes(peer) && req.socket.localAddress===c.portalIP &&
        h.host===site && req.socket.servername===c.portalName);
      const post=req.method==='POST';
      requireThat(post || req.method==='GET');
      if(post || h.origin) requireThat(h.origin==='https://'+site);
      if(post) requireThat(h['content-type']==='application/json');
      if(!post && staticFiles.has(req.url)) {
        const [type,data]=staticFiles.get(req.url);
        res.writeHead(200,{'Content-Type':type+'; charset=utf-8','Content-Length':data.length});
        return res.end(data);
      }
      if(post && req.url==='/login') {
        const password=JSON.parse(await read(req,256)).password;
        requireThat(typeof password==='string' && (failures.get(peer)||0)<8);
        if(!equal(password,login)) {
          failures.set(peer,(failures.get(peer)||0)+1);
          return send(res,401);
        }
        const id=crypto.randomBytes(32).toString('hex');
        if(tokens.size>=8) tokens.delete(tokens.keys().next().value);
        tokens.set(id,peer);
        set(res,id,Math.ceil((c.end-Date.now())/1000));
        return send(res,200,{ok:true});
      }
      const id=(h.cookie||'').split(/;\s*/).find(k=>k.startsWith(cookie+'='))?.slice(cookie.length+1);
      if(tokens.get(id)!==peer) return send(res,401);
      if(post && req.url==='/logout') {
        tokens.delete(id);
        set(res,'',0);
        return send(res,200,{ok:true});
      }
      requireThat(libraryURL(req.url));
      const headers={'x-lab-web':web};
      if(h['x-library-snapshot']) headers['x-library-snapshot']=h['x-library-snapshot'];
      const data=post ? await read(req,8192) : Buffer.alloc(0);
      if(post) {
        requireThat(h['x-portal-library']==='1');
        headers['x-portal-library']='1';
        headers['content-length']=data.length;
      }
      const out=http.request({host:'127.0.0.1',port,path:req.url,method:req.method,headers},up=>{
        res.writeHead(up.statusCode,{'Content-Type':'application/json'});
        up.on('error',()=>res.destroy());
        up.pipe(res);
      });
      out.on('error',()=>res.headersSent?res.destroy():send(res,503));
      out.setTimeout(10000,()=>out.destroy());
      out.end(data);
    } catch {
      req.resume();
      send(res,403);
    }
  });
  return limits(s);
}
module.exports={gateway,relay,portal};
