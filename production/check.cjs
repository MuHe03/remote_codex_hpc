'use strict';
const path = require('node:path');
const fs = require('node:fs');
const policy = require('./policy.cjs');
const {check} = policy;
function inspect(config,legacy,address) {
  const read=name=>policy.fromDirectory(['hosts.json','gateway.crt','link-root.crt'].includes(name)?legacy:config)(name);
  const p=policy.load(read);
  policy.checkServer(p,read('gateway.crt'),address);
  return {profiles:Object.keys(p.v1).length,legacy:Object.keys(p.h3).length,portal:p.ip};
}
// Only called with a disposable copy or the new release's isolated catalogue.
function migrate(dir) {
  const file=path.join(dir,'portal-library.sqlite');
  check(fs.realpathSync(file)===file && fs.lstatSync(file).isFile() && fs.statSync(file).size>0);
  const {PortalLibrary}=require('../apps/relay/portal-library.js');
  const lib=new PortalLibrary(dir,()=>null);
  try {
    const page=lib.pages.request(new URLSearchParams('size=25'));
    const tree=lib.pages.request(new URLSearchParams('view=tree'));
    check(Array.isArray(page.items) && Number.isInteger(tree.counts.total));
    check(lib.db.prepare('PRAGMA integrity_check').get().integrity_check==='ok');
    check(!lib.db.prepare('PRAGMA foreign_key_check').get());
  } finally { lib.close(); }
}
// TLS 1.3 may notify the client of a missing credential after secureConnect.
// A successful HTTP response, timeout, reset or unrelated error is not proof.
function deniedWithoutLeaf(legacy,bind,ip,port=443) {
  const tls=require('node:tls');
  const read=policy.fromDirectory(legacy);
  const expected=new (require('node:crypto').X509Certificate)(read('gateway.crt')).raw;
  return new Promise((resolve,reject)=>{
    let matched=false;
    const fail=()=>reject(Error('mTLS check refused'));
    const s=tls.connect({host:bind,port,ca:read('link-root.crt'),rejectUnauthorized:true,
      minVersion:'TLSv1.3',checkServerIdentity:(_,peer)=>tls.checkServerIdentity(ip,peer)},()=>{
        matched=s.authorized && expected.equals(s.getPeerCertificate().raw);
        if(!matched)return s.destroy(Error());
        s.write('GET /health HTTP/1.1\r\nHost: '+ip+'\r\nConnection: close\r\n\r\n');
      });
    s.setTimeout(6000,()=>s.destroy(Error()));
    s.on('data',()=>{fail();s.destroy();});
    s.on('error',e=>{
      if(matched && /certificate required/i.test(e.message))resolve();
      else fail();
    });
    s.on('close',fail);
  });
}
if(require.main===module) {
  try {
    const [op,...args]=process.argv.slice(2);
    if(op==='inspect' && args.length===3) console.log(JSON.stringify(inspect(...args)));
    else if(op==='probe' && args.length===3 && policy.privateIP(args[1]))
      deniedWithoutLeaf(...args).catch(()=>{process.exitCode=1;});
    else if(op==='migrate' && args.length===1 && process.getuid()!==0) migrate(...args);
    else throw Error();
  } catch {console.error('Candidate check refused');process.exitCode=1;}
}
module.exports={inspect,migrate,deniedWithoutLeaf};
