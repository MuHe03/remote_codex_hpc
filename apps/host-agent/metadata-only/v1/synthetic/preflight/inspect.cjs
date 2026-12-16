'use strict';
const fs=require('node:fs');
const {DatabaseSync}=require('node:sqlite');
const {isDeepStrictEqual:same}=require('node:util');
const {X509Certificate,createPublicKey}=require('node:crypto');
const {must,api}=require('../../protocol.cjs');
const {root,read,plan,sha,load,checkMaterials}=require('../approval.cjs');
const {host,base,returns,install,exact,safe,issueRoot,issued,request,spki}=require('./files.cjs');
const {verifyCsr}=require('./csr.cjs');

// Read-only SQLite snapshots. Never call budget(), state() or the transport.
function snapshot(file,inspect){
  // Refuse WAL before SQLite could create a shared-memory sidecar.
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try{
    const h=Buffer.alloc(20);
    must(fs.readSync(fd,h,0,h.length,0)===20&&h[18]===1&&h[19]===1,'DATABASE');
  }finally{fs.closeSync(fd);}
  const db=new DatabaseSync(file,{readOnly:true,allowExtension:false});
  try{
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA query_only=ON; BEGIN');
    must(db.prepare('PRAGMA journal_mode').get().journal_mode==='delete'&&
      db.prepare('PRAGMA integrity_check').get().integrity_check==='ok','DATABASE');
    return inspect(db);
  }finally{db.close();}
}
function inventory(dir,req,callback){
  const device=root(dir).dev;
  const installed=fs.readdirSync(dir).some(name=>install.includes(name));
  exact(dir,installed?[...base,...install]:base);
  if(installed)for(const name of install)safe(dir+'/'+name,device);
  return snapshot(dir+'/budget.sqlite',db=>{
    const rows=db.prepare('SELECT * FROM quota LIMIT 2').all();
    const q=rows[0];
    must(rows.length===1&&q.id===1&&q.run===req.run&&Number.isInteger(q.spent)&&
      q.spent>=0&&q.spent<=req.source.requests,'QUOTA');
    const folder=dir+'/'+host;
    if(q.started===0){
      must(q.spent===0&&q.grant===null&&q.deadline===null,'QUOTA');
      exact(folder,[]);
    }else{
      must(installed&&q.started===1&&Number.isSafeInteger(q.deadline)&&typeof q.grant==='string','STARTED');
      exact(folder,[host+'.sqlite',host+'.mutex']);
      for(const ext of ['.sqlite','.mutex'])safe(folder+'/'+host+ext,device);
      snapshot(folder+'/'+host+'.sqlite',state=>{
        const id=JSON.parse(state.prepare("SELECT value FROM kv WHERE name='identity'").get().value);
        const p=plan(host);
        must(same(id,[1,host,p.serverId,p.nodeId,p.profileId,p.role]),'STATE');
      });
    }
    return callback(q,installed);
  });
}
function localBundle(work,raw){
  const dev=issueRoot(work);
  exact(work,['client.key','public','reply']);
  for(const name of ['public','reply'])safe(work+'/'+name,dev,true);
  exact(work+'/public',['client.csr','request.json']);
  must(issued(work,'public/request.json').equals(raw),'REQUEST_COPY');
  const key=issued(work,'client.key');
  const csrPin=verifyCsr(issued(work,'public/client.csr'),key);
  const hasServer=fs.readdirSync(work+'/reply').includes('server.crt');
  exact(work+'/reply',hasServer?[...returns,'server.crt']:returns);
  const files=new Map(returns.map(n=>[n,issued(work,'reply/'+n)]));
  files.set('client.key',key);
  must(spki(new X509Certificate(files.get('client.crt')).publicKey)===csrPin,'CSR_LEAF');
  return {files,server:hasServer?issued(work,'reply/server.crt'):null};
}
function installedBundle(dir){
  return new Map(install.map(n=>[n,read(dir,n)]));
}
function verify(dir,anchor,local,req,raw,q,files,server){
  checkMaterials(dir,anchor,local,files);
  const pub=files.get('approver.pub');
  must(pub.toString().trim().replaceAll('\r','')===
    createPublicKey(pub).export({type:'spki',format:'pem'}).trim(),'ANCHOR');
  const signed=files.get('approval.json');
  const o=api.parse(signed),hash=sha(signed);
  for(const k of Object.keys(req))must(same(req[k],o[k]),'REQUEST_MISMATCH');
  const ca=new X509Certificate(files.get('ca.crt')),leaf=new X509Certificate(files.get('client.crt'));
  must(ca.issuer===ca.subject&&leaf.checkIssued(ca)&&
    leaf.publicKey.asymmetricKeyType==='ec'&&leaf.publicKey.asymmetricKeyDetails.namedCurve==='prime256v1','CHAIN');
  // No network lookup. A separate public staging leaf allows an optional offline pin check.
  if(server){
    const x=new X509Certificate(server);
    must(server.toString().trim().replaceAll('\r','')===x.toString().trim()&&!x.ca&&x.checkIssued(ca)&&x.verify(ca.publicKey)&&x.checkIP(o.ip)===o.ip&&
      x.keyUsage?.includes('1.3.6.1.5.5.7.3.1')&&Date.parse(x.validFrom)<=Date.now()&&
      Date.parse(x.validTo)>=o.end&&spki(x.publicKey)===o.serverSpkiSha256,'SERVER');
  }
  must(o.serverSpkiSha256!==o.caSha256&&o.serverSpkiSha256!==o.clientSha256&&
    o.serverSpkiSha256!==spki(leaf.publicKey)&&o.serverSpkiSha256!==spki(ca.publicKey),'PIN');
  const remaining=o.end-Date.now();
  must(remaining>=60000,'EXPIRING');
  if(q.started){
    must(q.grant===hash,'STATE_GRANT');
    must(q.deadline-Number(process.hrtime.bigint()/1000000n)>=60000,'EXPIRING');
  }
  const free=req.source.requests-q.spent;
  must(free>=(q.started?3:5),'BUDGET');
  return {hostId:host,count:req.count,requestSha256:sha(raw),approvalSha256:hash,
    caDerSha256:sha(ca.raw),clientDerSha256:sha(leaf.raw),clientSpkiSha256:spki(leaf.publicKey),
    serverPinCheck:server?'offline-leaf-matched':'signed-pin-only',windowMs:o.end-o.start,
    remainingMs:remaining,started:Boolean(q.started),spent:q.spent,available:free};
}
function putNew(dir,files){
  // No renames over existing files. Only roll back inodes created by this invocation.
  const made=[];
  try{
    for(const name of install){
      const file=dir+'/'+name;
      const fd=fs.openSync(file,'wx',0o600);
      try{
        const st=fs.fstatSync(fd);
        made.push({file,ino:st.ino,dev:st.dev});
        fs.writeFileSync(fd,files.get(name));fs.fsyncSync(fd);
      }finally{fs.closeSync(fd);}
    }
  }catch(e){
    for(const {file,ino,dev} of made.reverse()){
      try{
        const s=fs.lstatSync(file);
        if(s.dev===dev&&s.ino===ino)fs.unlinkSync(file);
      }catch{/* Reject partial imports on the next inspection. */}
    }
    throw e;
  }
}
// local=true accepts only the separate, loopback-only self-test capability.
function examine(dir,anchor,work,local,commit){
  const {req,raw}=request(dir);
  return inventory(dir,req,(q,installed)=>{
    must(work||installed,'NOT_INSTALLED');
    const {files,server}=work?localBundle(work,raw):{files:installedBundle(dir),server:null};
    if(installed&&work){
      const existing=installedBundle(dir);
      for(const name of install)must(existing.get(name).equals(files.get(name)),'REPLACEMENT');
    }
    const result=verify(dir,anchor,local,req,raw,q,files,server);
    if(!installed&&!commit)return {action:'validated-before-import',...result};
    if(!installed){
      must(!q.started&&work,'STARTED');
      putNew(dir,files);
    }
    exact(dir,[...base,...install]);
    const grant=load(dir,anchor,local);
    must(grant.approvalHash===result.approvalSha256,'CHANGED');
    return {action:installed?(commit?'unchanged':'checked'):'installed',...result};
  });
}
function inspect(dir,anchor,work=null,local=false){
  return examine(dir,anchor,work,local,false);
}
function installMaterials(dir,anchor,work,local=false){
  must(work,'ISSUE');
  return examine(dir,anchor,work,local,true);
}
module.exports={inspect,installMaterials};
