'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const path=require('node:path');
const assert=require('node:assert/strict');
const {spawnSync,execFileSync}=require('node:child_process');
const {DatabaseSync}=require('node:sqlite');
const {digest,policies,serverTLS}=require('../../policy.cjs');

function isolated() {
  assert(process.getuid()!==0 && process.env.RELAY_SYNC_APPROVED==='false');
  assert.deepEqual(JSON.parse(execFileSync('ip',['-j','link'])).map(x=>x.ifname),['lo']);
  assert.deepEqual(Object.keys(require('node:os').networkInterfaces()),['lo']);
  assert(!process.env.NODE_TLS_REJECT_UNAUTHORIZED && !process.env.NODE_OPTIONS);
  process.umask(0o077);
}
isolated();
const v=path.resolve(process.env.SENDER_ROOT||path.join(__dirname,'../../..'),'apps/host-agent/metadata-only/v1');
const syn=v+'/synthetic', approval=require(syn+'/approval.cjs');
const {tag}=require(v+'/../fixtures.cjs');
const env={HOME:'/tmp',PATH:process.env.PATH,RELAY_SYNC_APPROVED:'false',SENDER_ROOT:path.resolve(v,'../../../..')};
const hosts=['lab-index-01','lab-node-02','lab-node-03'];
const vip='127.0.0.1', ui='127.0.0.3';
const put=(dir,file,data)=>fs.writeFileSync(dir+'/'+file,data,{mode:0o600});
const cert=raw=>new crypto.X509Certificate(raw);
const der=raw=>digest(cert(raw).raw);
const spki=raw=>digest(cert(raw).publicKey.export({type:'spki',format:'der'}));
function cli(...args) {
  return spawnSync(process.execPath,['--disable-warning=ExperimentalWarning','run.cjs',...args],{
    cwd:syn,env,timeout:10000,encoding:'utf8'});
}
function row(file,sql) {
  const db=new DatabaseSync(file,{readOnly:true});
  try { return {...db.prepare(sql).get()}; } finally { db.close(); }
}
function fixture(sources=1,ttl=240000,laptop=false) {
  const dir=fs.mkdtempSync('/tmp/catalog-v1-');
  const files=name=>fs.readFileSync(dir+'/'+name);
  const openssl=(...args)=>execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});
  const key=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes'];
  const subjects=[];
  const times={start:Date.now()-1000,end:Date.now()+ttl};
  const c={...times,id:'lab-'+crypto.randomBytes(6).toString('hex'),vip,
    portalName:laptop?'catalog-lab.test':'catalog.test',portalIP:ui,peers:[vip,'127.0.0.4'],egress:[vip],
    sources,heartbeatSeconds:30,requests:sources===1?120:300,sessions:101,clients:{}};
  const cleanup=()=>{
    for(const s of subjects) fs.rmSync(s.dir,{recursive:true,force:true});
    fs.rmSync(dir,{recursive:true,force:true});
  };
  function issue(name,ca,cn,usage,san='') {
    put(dir,'ext','basicConstraints=critical,CA:FALSE\nextendedKeyUsage='+usage+'\n'+(san?'subjectAltName='+san+'\n':''));
    openssl('req','-new',...key,'-subj','/CN='+cn,'-keyout',name+'.key','-out',name+'.csr');
    openssl('x509','-req','-in',name+'.csr','-CA',ca+'.crt','-CAkey',ca+'.key','-set_serial',
      '0x'+crypto.randomBytes(16).toString('hex'),'-days','1','-extfile','ext','-out',name+'.crt');
  }
  try {
    for(const part of ['catalog','counter']) fs.mkdirSync(dir+'/'+part);
    for(const host of hosts.slice(0,sources)) {
      const proc=cli('prepare',host);
      assert.equal(proc.status,0);
      const root=proc.stdout.trim();
      approval.root(root);
      const s={dir:root,host,read:n=>fs.readFileSync(root+'/'+n),save:(n,b)=>put(root,n,b)};
      subjects.push(s);
      s.req=JSON.parse(s.read('request.json'));
      assert.deepEqual(s.req.source,approval.plan(host));
      assert.equal(s.req.count,host===hosts[0]?101:0);
      s.local=sql=>row(root+'/'+host+'/'+host+'.sqlite',sql);
      s.spent=()=>row(root+'/budget.sqlite','SELECT spent FROM quota').spent;
      if(s.req.count) assert(s.read('generated.ndjson').includes(tag));
    }
    const result={dir,files,c,subjects,issue,cleanup,
      db:sql=>row(dir+'/catalog/portal-library.sqlite',sql),
      used:()=>row(dir+'/counter/budget.sqlite','SELECT used FROM budget').used};
    if(laptop) {
      assert.equal(sources,1);
      // No reference CA, local signer or preinstalled client material.
      return result;
    }
    for(const [name,cn] of [['link-ca','Synthetic Test Root'],['ui-ca','Synthetic UI Root']])
      openssl('req','-x509',...key,'-days','1','-subj','/CN='+cn,'-keyout',name+'.key','-out',name+'.crt');
    issue('gateway','link-ca','lab-gateway','serverAuth','IP:'+vip);
    issue('portal','ui-ca',c.portalName,'serverAuth','DNS:'+c.portalName);
    for(const s of subjects) issue(s.host,'link-ca',s.host,'clientAuth');
    for(const n of ['login','web','link']) put(dir,n+'-secret',crypto.randomBytes(32).toString('hex'));
    const {publicKey,privateKey}=crypto.generateKeyPairSync('ed25519');
    const pub=publicKey.export({format:'pem',type:'spki'});
    const anchor=digest(pub);
    Object.assign(c,{linkCA:der(files('link-ca.crt')),uiCA:der(files('ui-ca.crt')),
      linkLeaf:der(files('gateway.crt')),uiLeaf:der(files('portal.crt'))});
    assert.notEqual(c.linkLeaf,spki(files('gateway.crt')));
    assert.notEqual(c.linkCA,c.uiCA);
    for(const s of subjects) {
      c.clients[s.host]=der(files(s.host+'.crt'));
      s.anchor=anchor;
      s.save('ca.crt',files('link-ca.crt'));
      s.save('client.crt',files(s.host+'.crt'));
      s.save('client.key',files(s.host+'.key'));
      s.save('approver.pub',pub);
      s.open=()=>approval.load(s.dir,s.anchor,true);
      s.sign=(overrides={})=>{
        const raw=Buffer.from(JSON.stringify({...s.grant,...overrides}));
        s.save('approval.json',raw);
        s.save('approval.sig',crypto.sign(null,raw,privateKey));
      };
      s.approve=port=>{
        s.grant={...s.req,...times,ip:vip,host:vip,port,approval:'synthetic-selftest-v1',
          caSha256:c.linkCA,clientSha256:c.clients[s.host],serverSpkiSha256:spki(files('gateway.crt'))};
        s.sign();
        assert.equal(s.read('approval.sig').length,64);
        assert.equal(s.open().pin,s.grant.serverSpkiSha256);
        assert.throws(()=>approval.load(s.dir,s.anchor),{code:'TARGET'});
      };
    }
    assert.equal(policies(c,files).pins.size,sources);
    serverTLS(c,files);
    serverTLS(c,files,true);
    return result;
  } catch(e) {cleanup();throw e;}
}
module.exports={fixture,cli,isolated,v,syn,env,tag,hosts,vip,ui,der,spki};
