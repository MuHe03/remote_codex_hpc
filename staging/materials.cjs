'use strict';
// Offline VM material checks. There is no signer or cloud client here.
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {execFileSync}=require('node:child_process');
const {digest,serverTLS,policies,checkConfig,sourcePolicy,requireThat:ok}=require('./policy.cjs');
const host='lab-index-01';
const publicNames=['campaign.json','approval.json','gateway.crt','portal.crt','link-ca.crt','ui-ca.crt',host+'.crt'];
function put(dir,name,value) {
  fs.writeFileSync(path.join(dir,name),value,{mode:0o600,flag:'wx',flush:true});
}
function contents(dir,name) {
  const fd=fs.openSync(path.join(dir,name),fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try {
    const s=fs.fstatSync(fd);
    ok(s.isFile() && s.nlink===1 && s.size>0 && s.size<=32768 && (s.mode&0o077)===0 && s.uid===process.getuid());
    return fs.readFileSync(fd);
  } finally {fs.closeSync(fd);}
}
function leafKeys(dir) {
  ok(fs.readdirSync(dir).length===0);
  const result={};
  for(const name of ['gateway','portal']) {
    const pair=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
    put(dir,name+'.key',pair.privateKey.export({format:'pem',type:'pkcs8'}));
    const req=execFileSync('/usr/bin/openssl',['req','-new','-batch','-sha256','-subj','/CN=lab-'+name,
      '-key',name+'.key'],{cwd:dir,stdio:['ignore','pipe','ignore'],env:{LC_ALL:'C',PATH:'/usr/bin:/bin'}});
    put(dir,name+'.csr',req);
    result[name]={csrSha256:digest(req),spkiSha256:digest(pair.publicKey.export({type:'spki',format:'der'}))};
  }
  return result;
}
function checkedBundle(dir,keys,id,configSha256,codeSha256) {
  const values=new Map(publicNames.map(n=>[n,contents(dir,n)]));
  const files=n=>values.get(n);
  const raw=files('campaign.json'), c=JSON.parse(raw);
  const a=JSON.parse(files('approval.json'));
  ok(digest(raw)===configSha256 && c.id===id && /^lab-[a-f0-9]{12}$/.test(id));
  ok(c.sources===1 && c.sessions===101 && c.requests===120 && c.heartbeatSeconds===30);
  ok([c.start,c.end].every(Number.isSafeInteger) && c.end>c.start && c.end-c.start<=1800000 && c.end>Date.now());
  ok(c.linkCA!==c.uiCA && Object.keys(c.clients).join()===host);
  ok(a.id===id && a.vip===c.vip && a.configSha256===configSha256 && a.codeSha256===codeSha256 && a.expires===c.end);
  ok(a.siteApproved===false && a.firewallReviewed===false && a.authorized===false && a.releaseLocalState===false);
  ok(a.filtersSha256==='<review-on-vm>' && JSON.stringify(a.units)===JSON.stringify(['relay','portal','gateway'].map(r=>id+'-'+r)));
  const pins=new Set();
  for(const n of publicNames.filter(n=>n.endsWith('.crt'))) {
    const x=new crypto.X509Certificate(files(n));
    ok(files(n).toString().replaceAll('\r','').trim()===x.toString().trim());
    ok(Date.parse(x.validFrom)<=c.start && Date.parse(x.validTo)>=c.end);
    const pin=digest(x.publicKey.export({type:'spki',format:'der'}));
    ok(!pins.has(pin));
    pins.add(pin);
    if(n==='link-ca.crt') ok(x.subject==='CN=Synthetic Test Root');
    if(n==='ui-ca.crt') ok(x.subject==='CN=Synthetic Portal Test Root');
    if(n===host+'.crt') ok(!x.subjectAltName);
  }
  for(const name of ['gateway','portal']) {
    const key=contents(keys,name+'.key');
    const req=contents(keys,name+'.csr');
    const output=execFileSync('/usr/bin/openssl',['req','-noout','-pubkey','-verify'],{
      input:req,stdio:['pipe','pipe','ignore'],env:{PATH:'/usr/bin:/bin',LC_ALL:'C'}});
    ok(crypto.createPublicKey(output).equals(new crypto.X509Certificate(files(name+'.crt')).publicKey));
    values.set(name+'.key',key);
  }
  serverTLS(c,files);
  serverTLS(c,files,true);
  const [p]=policies(c,files).pins.values();
  ok(p.hostId===host && !p.nodeOnly && !p.allowRuntime);
  return {c,a,files};
}
// Match the dedicated Laptop remote planner, including both 30 s margins.
function remoteScope(c) {
  ok(c.sources===1 && c.sessions===101 && c.requests===120 && c.heartbeatSeconds===30);
  ok((sourcePolicy(c)==='dynamic-mtls' || c.sourcePolicy==='allowlist' || c.egress.length===1) && c.portalName==='catalog-lab.test');
  const duration=c.end-c.start;
  ok(duration>=180000 && duration<=1800000);
}
// Only the privileged preparer can promote a validated, non-loopback bundle.
// Tests can inspect signed selftest files, never import them for deployment.
function verifyRemote(dir,keys,id,config,code) {
  const bundle=checkedBundle(dir,keys,id,config,code);
  const {c}=bundle;
  checkConfig(c);
  remoteScope(c);
  return bundle;
}
if(require.main===module) {
  process.umask(0o077);
  try {
    const [cmd,...args]=process.argv.slice(2);
    if(cmd==='keys' && args.length===1) console.log(JSON.stringify(leafKeys(args[0])));
    else if(cmd==='verify' && args.length===5) verifyRemote(...args);
    else throw Error();
  } catch {
    console.error('VM material check refused');
    process.exitCode=1;
  }
}
module.exports={leafKeys,checkedBundle,verifyRemote,publicNames,remoteScope};
