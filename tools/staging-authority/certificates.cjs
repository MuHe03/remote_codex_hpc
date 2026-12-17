'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {spawnSync} = require('node:child_process');
const {check,read,sha,windowOK,vm} = require('./plan.cjs');
const spki = key => sha(key.export({format:'der',type:'spki'}));
const fp = x => sha(x.raw);
const save = (file,data) => fs.writeFileSync(file,data,{flag:'wx',mode:0o600});
function ssl(cwd,args,input) {
  const bin = process.env.AUTHORITY_OPENSSL || 'openssl';
  check(bin==='openssl'||path.isAbsolute(bin),'OPENSSL_PATH');
  const r = spawnSync(bin,args,{input,cwd,timeout:15000,windowsHide:true,encoding:'utf8',
    env:{PATH:process.env.PATH,SystemRoot:process.env.SystemRoot,OPENSSL_CONF:process.env.OPENSSL_CONF,LC_ALL:'C'}});
  check(r.status===0,'OPENSSL_FAILED');
  return r;
}
function inspect(t,snapshot,bridge=false) {
  check(/^OpenSSL 3\./.test(ssl(__dirname,['version']).stdout),'OPENSSL_VERSION');
  const csrs = new Map();
  const seen = new Set();
  for (const n of ['gateway',...bridge?[]:['portal'],...t.names]) {
    const pem = snapshot ? snapshot[n] : read(t.dir,n+'.csr');
    check(pem.toString().length===pem.length &&
      /^-----BEGIN CERTIFICATE REQUEST-----\r?\n[A-Za-z\d+/=\r\n]+-----END CERTIFICATE REQUEST-----(?:\r?\n)?$/.test(pem.toString()),'CSR_PEM');
    const req = (...args)=>ssl(__dirname,['req','-noout',...args],pem);
    const proof = req('-verify');
    check(/verify OK/i.test(proof.stdout+proof.stderr),'CSR_VERIFY');
    const cn = req('-subject','-nameopt','RFC2253').stdout.trim().replace(/^subject=\s*/,'');
    const server = !t.names.includes(n);
    const allowed = n==='gateway'?['lab-gateway',t.c.vip]:n==='portal'?['lab-portal',t.c.portalName]:[n];
    check(allowed.some(v=>cn==='CN='+v),'CSR_CN');
    const report = req('-text').stdout;
    check(/Signature Algorithm: (ecdsa-with-SHA(256|384|512)|sha(256|384|512)WithRSAEncryption)/.test(report),'CSR_SIGNATURE');
    const attributes = report.split('Attributes:')[1]?.split('Signature Algorithm:')[0];
    const san = n==='gateway'?'IP Address:'+t.c.vip:n==='portal'?'DNS:'+t.c.portalName:null;
    const requested = attributes?.replace(/^\s*(?:\(none\)|a0:00)?\s*(?:Requested Extensions:)?\s*/,'').trim();
    check(requested==='' || (server && /^X509v3 Subject Alternative Name:\s+/.test(requested) &&
      requested.replace(/^X509v3 Subject Alternative Name:\s+/,'')===san),'CSR_EXTENSIONS');
    const key = crypto.createPublicKey(req('-pubkey').stdout);
    const detail = key.asymmetricKeyDetails;
    check((key.asymmetricKeyType==='ec' && ['prime256v1','secp384r1'].includes(detail.namedCurve)) ||
      (key.asymmetricKeyType==='rsa' && detail.modulusLength>=2048 && detail.publicExponent===65537n),'CSR_KEY');
    const pin = spki(key);
    check(!seen.has(pin),'REUSED_KEY');
    seen.add(pin);
    csrs.set(n,{pem,pin,cn,san,server,curve:detail.namedCurve});
  }
  return csrs;
}
const roots = {'link-ca':'Synthetic Test Root','ui-ca':'Synthetic Portal Test Root'};
function issue(t,csrs,privateDir,out) {
  if (t.local) check(t.c.vip==='127.0.0.1','SELFTEST_ONLY');
  else check(require('./remote.cjs').takePermit(t,csrs),'ONE_SHOT_REQUIRED');
  // The VM joint fixture supplies a window already in progress (OpenSSL 3.4+).
  const backdate = t.local && !csrs.has('portal') ?
    ['-not_before',new Date(t.c.start).toISOString().replace(/[-:T]/g,'').slice(0,14)+'Z'] : [];
  const template = fs.readFileSync(path.resolve(__dirname,'../../staging/leaf.example.cnf'),'utf8');
  save(path.join(privateDir,'profiles.cnf'),template.replace('<approved-forwarding-address>',t.c.vip)
    .replace('catalog-lab.test',t.c.portalName));
  const pass = new Map();
  const serial = ()=> '0x01'+crypto.randomBytes(18).toString('hex');
  try {
    for (const [name,cn] of Object.entries(roots)) {
      const password = Buffer.from(crypto.randomBytes(32).toString('hex'));
      pass.set(name,password);
      const {privateKey} = crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
      save(path.join(privateDir,name+'.key'),privateKey.export({type:'pkcs8',format:'pem',cipher:'aes-256-cbc',passphrase:password}));
      ssl(privateDir,['req','-new','-x509',...backdate,'-key',name+'.key','-passin','stdin','-days','1',
        '-sha256','-set_serial',serial(),'-subj','/CN='+cn,'-config','profiles.cnf','-extensions','lab_root',
        '-out',path.join(out,name+'.crt')],password);
    }
    for (const [name,{pem,server}] of csrs) {
      const ca = name==='portal'?'ui-ca':'link-ca';
      // Only the issuer's extension profile is used. Sign the validated bytes.
      save(path.join(privateDir,name+'.csr'),pem);
      ssl(privateDir,['x509','-req',...backdate,'-in',name+'.csr','-CA',path.join(out,ca+'.crt'),
        '-CAkey',ca+'.key','-passin','stdin','-set_serial',serial(),'-days','1','-sha256',
        '-extfile','profiles.cnf','-extensions',server?'lab_'+name:'lab_source',
        '-out',path.join(out,name+'.crt')],pass.get(ca));
    }
  } finally {
    for (const secret of pass.values()) secret.fill(0);
  }
}
function verify(t,csrs,dir) {
  const c = {...t.c};
  windowOK(c.start,c.end);
  const keys = new Set();
  const certs = new Map();
  const files = n=>read(dir,n);
  for (const n of [...Object.keys(roots),...csrs.keys()]) {
    const pem = files(n+'.crt');
    const x = new crypto.X509Certificate(pem);
    check(pem.toString().trim().replaceAll('\r','')===x.toString().trim(),'CERT_FORMAT');
    check(Date.parse(x.validFrom)<=c.start && Date.parse(x.validTo)>=c.end,'CERT_WINDOW');
    const pin = spki(x.publicKey);
    check(!keys.has(pin),'REUSED_KEY');
    keys.add(pin);
    const text = ssl(__dirname,['x509','-noout','-text'],pem).stdout;
    const extensions = [...text.matchAll(/^ {12}(\S.*?): *(critical)? *\r?\n {16}([^\r\n]+)/gm)];
    const get = name=>extensions.find(m=>m[1]==='X509v3 '+name);
    const bc = get('Basic Constraints'), ku = get('Key Usage');
    check(bc?.[2] && ku?.[2] && extensions.every(e=>/^X509v3 (Basic Constraints|Key Usage|Subject Key Identifier|Authority Key Identifier|Extended Key Usage|Subject Alternative Name)$/.test(e[1])),'PROFILE');
    if (Object.hasOwn(roots,n)) {
      check(x.ca && x.subject==='CN='+roots[n] && x.issuer===x.subject && x.verify(x.publicKey) &&
        bc[3]==='CA:TRUE, pathlen:0' && ku[3]==='Certificate Sign, CRL Sign' &&
        !x.keyUsage && !x.subjectAltName,'CA');
    } else {
      const parent = certs.get(n==='portal'?'ui-ca':'link-ca');
      const {cn,san,server,pin:expected} = csrs.get(n);
      check(bc[3]==='CA:FALSE' && ku[3]==='Digital Signature' && !x.ca &&
        x.checkIssued(parent) && x.verify(parent.publicKey) && x.subject===cn && pin===expected,'LEAF');
      check(x.keyUsage?.length===1 && x.keyUsage[0]==='1.3.6.1.5.5.7.3.'+(server?'1':'2') &&
        (san?x.subjectAltName===san:!x.subjectAltName),'USAGE_SAN');
    }
    certs.set(n,x);
  }
  Object.assign(c,{linkCA:fp(certs.get('link-ca')),uiCA:fp(certs.get('ui-ca')),
    linkLeaf:fp(certs.get('gateway')),uiLeaf:fp(certs.get('portal')),
    clients:Object.fromEntries(t.names.map(n=>[n,fp(certs.get(n))]))});
  if (!t.local) vm.checkConfig(c);
  const policies = JSON.parse(vm.policies(c,files).data);
  for (const [i,r] of t.requests.entries()) {
    const p = policies[r.source.hostId];
    check(p.fingerprint===c.clients[r.source.hostId] && p.nodeOnly===(i!==0) && p.allowRuntime===false &&
      ['serverId','profileId','nodeId','projectIds'].every(k=>JSON.stringify(p[k])===JSON.stringify(r.source[k])),'POLICY');
  }
  return {campaign:c,serverSpkiSha256:spki(certs.get('gateway').publicKey),keys};
}
module.exports = {inspect,issue,verify,spki,save,ssl};
