#!/usr/bin/env node
'use strict';
// This is only the VM joint harness protocol, never an operator entry point.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {request,hosts,check,read,json,bytes,sha,localMode,windowOK} = require('./plan.cjs');
const {issue,inspect,save,spki} = require('./certificates.cjs');
const {approval,mkdir,temp} = require('./authority.cjs');
const host = hosts[0];
function exchange(dir) {
  check(process.platform==='linux' && process.getuid()!==0 && process.env.RELAY_SYNC_APPROVED==='false' &&
    Object.keys(require('node:os').networkInterfaces()).join()==='lo' &&
    /^\/tmp\/joint-issuer-[a-zA-Z0-9]{6}$/.test(dir) && fs.realpathSync(dir)===dir &&
    fs.statSync(dir).uid===process.getuid() && !(fs.statSync(dir).mode&0o077),'ISOLATION');
  const {start,end,...endpoint} = json(dir,'target.json');
  windowOK(start,end);
  check(start<=Date.now() && Date.now()-start<30000 && end-Date.now()>60000 &&
    require('node:util').isDeepStrictEqual(endpoint,
      {ip:'127.0.0.1',host:'127.0.0.1',approval:localMode,port:19443}),'LOOPBACK');
  const r = request(json(dir,'request.json'),host,101);
  check(bytes(r).equals(read(dir,'request.json')),'RAW_REQUEST');
  const c = {vip:endpoint.ip,portalName:'catalog-lab.test',start,end};
  const t = {c,names:[host],endpoint,local:true};
  const csrs = inspect(t,{gateway:read(dir,'gateway.csr'),[host]:read(dir,'client.csr')},true);
  const out = temp();
  try {
    issue(t,csrs,mkdir(path.join(out,'issuer')),out);
    const put = (n,b)=>save(path.join(dir,n),b);
    function leaf(n,dest) {
      const pem = read(out,n+'.crt'), x = new crypto.X509Certificate(pem);
      check(Date.parse(x.validFrom)<=start && Date.parse(x.validTo)>=end,'WINDOW');
      put(dest+'.crt',pem);
      return x;
    }
    const ca = leaf('link-ca','ca'), gateway = leaf('gateway','gateway'), client = leaf(host,'client');
    check(gateway.verify(ca.publicKey) && client.verify(ca.publicKey) &&
      gateway.checkIP(c.vip)===c.vip && client.subject==='CN='+host,'CHAIN');
    c.linkCA=sha(ca.raw);
    c.clients={[host]:sha(client.raw)};
    const {privateKey,publicKey} = crypto.generateKeyPairSync('ed25519');
    const pub = publicKey.export({format:'pem',type:'spki'});
    const body = approval(t,{campaign:c,serverSpkiSha256:spki(gateway.publicKey)},r);
    put('approver.pub',pub);
    put('approval.json',body);
    put('approval.sig',crypto.sign(null,body,privateKey));
    return sha(pub);
  } finally { fs.rmSync(out,{recursive:true,force:true}); }
}
if (require.main===module) {
  process.umask(0o077);
  check(process.argv.length===3,'USAGE');
  console.log(exchange(process.argv[2]));
}
module.exports = {exchange};
