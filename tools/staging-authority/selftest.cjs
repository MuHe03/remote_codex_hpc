'use strict';
process.umask(0o077);
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const {plan,load,hosts,dataHash,vm,sha,bytes,windowOK} = require('./plan.cjs');
const {save,ssl,inspect} = require('./certificates.cjs');
const {temp,mkdir,ledger,revoke,localIssue,verifyOutput,dryRun} = require('./authority.cjs');
const synthetic = '../../apps/host-agent/metadata-only/v1/synthetic/';
const sender = require(synthetic+'approval.cjs');
const native = process.platform==='linux';
const root = temp();
let db = ledger(root);
const outputs = [], sources = [];
function csr(dir,name,cn,ext) {
  const args = ['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
    '-keyout','leaf.key','-subj','/CN='+cn,'-out',name+'.csr'];
  if (ext) args.push('-addext',ext);
  ssl(dir,args);
  return fs.readFileSync(path.join(dir,name+'.csr'));
}
function fixture(count) {
  const dir = mkdir(path.join(root,'input'+count));
  const cfg = {id:'lab-'+crypto.randomBytes(6).toString('hex'),vip:'127.0.0.1',
    portalIP:'127.0.0.3',nic:'eth0',wg:'wgtest',peers:[],egress:[],portalName:'catalog-lab.test'};
  if (count!==1) cfg.sources=count;
  save(path.join(dir,'target.json'),bytes(cfg));
  const devices = {};
  for (const name of ['gateway','portal',...hosts.slice(0,count)]) {
    const device = devices[name] = mkdir(path.join(root,count+'-'+name));
    const cn = hosts.includes(name)?name:'lab-'+name;
    save(path.join(dir,name+'.csr'),csr(device,name,cn));
    if (!hosts.includes(name)) continue;
    const n = name===hosts[0]?101:0;
    const run = crypto.randomUUID();
    const request = {source:plan(name),run,count:n,binding:sha(run),digest:dataHash(run,n)};
    const sub = mkdir(path.join(dir,name));
    if (native) {
      const local = require(synthetic+'resources.cjs').create(name,n);
      sources.push(local);
      devices[name]=local;
      save(path.join(local,'client.key'),fs.readFileSync(path.join(device,'leaf.key')));
      save(path.join(sub,'request.json'),fs.readFileSync(path.join(local,'request.json')));
    } else save(path.join(sub,'request.json'),bytes(request));
  }
  return {dir,cfg,devices};
}
function test(count) {
  const {dir,cfg,devices} = fixture(count);
  const issued = localIssue(dir,db);
  const {output,anchor,id} = issued;
  outputs.push(output);
  const vmFile = name=>fs.readFileSync(path.join(output,'vm',name));
  const raw = vmFile('campaign.json'), c = JSON.parse(raw), a = JSON.parse(vmFile('approval.json'));
  assert.equal(c.end-c.start,600000);
  assert.equal(c.requests,count===1?120:300);
  assert.equal(c.sessions,101);
  assert.equal(a.configSha256,sha(raw));
  assert.equal(a.authorized||a.siteApproved||a.firewallReviewed,false);
  assert.equal(a.expires,c.end);
  if (native) {
    const manifest = execFileSync('python3',['-B',path.resolve(__dirname,'../../staging/ctl.py'),'manifest']);
    assert.equal(a.codeSha256,JSON.parse(manifest).codeSha256);
  }
  for (const name of ['gateway','portal']) {
    // Only the simulated endpoint reads its own key.
    vm.serverTLS(c,n=>n.endsWith('.key')?fs.readFileSync(path.join(devices[name],'leaf.key')):vmFile(n),name==='portal');
  }
  assert.throws(()=>vm.checkConfig(c)); // loopback is never a deployable VIP
  const names = hosts.slice(0,count);
  for (const host of names) {
    const dest = path.join(output,host);
    const read = name=>fs.readFileSync(path.join(dest,name));
    const body = read('approval.json'), o = JSON.parse(body);
    assert.equal(sha(read('approver.pub')),anchor);
    assert.equal(read('approval.sig').length,64);
    assert(!body.includes(13) && body[0]===123 && body.at(-1)===10);
    assert.throws(()=>sender.target(o,false));
    sender.target(o,true);
    if (native) {
      const local = devices[host];
      for (const f of fs.readdirSync(dest)) save(path.join(local,f),read(f));
      const grant = sender.load(local,anchor,true);
      assert.throws(()=>sender.load(local,anchor,false));
      assert.equal(require(synthetic+'resources.cjs').records(grant)?.result.records.length??0,o.count);
    }
    for (const bad of [Buffer.from(body.toString().replaceAll('\n','\r\n')),Buffer.concat([Buffer.from([239,187,191]),body])])
      assert(!crypto.verify(null,bad,read('approver.pub'),read('approval.sig')));
  }
  verifyOutput(load(dir,true),output,anchor,db);
  assert.throws(()=>verifyOutput(load(dir,true),output,'0'.repeat(64),db),/ANCHOR/);
  assert.throws(()=>localIssue(dir,db),/CAMPAIGN_REUSE/);
  revoke(db,id);
  assert.throws(()=>verifyOutput(load(dir,true),output,anchor,db),/REVOKED/);
  const replace = (f,data)=>fs.writeFileSync(path.join(dir,f),data);
  cfg.id = 'lab-'+crypto.randomBytes(6).toString('hex');
  replace('target.json',bytes(cfg));
  const rfile = hosts[0]+'/request.json';
  const r = JSON.parse(fs.readFileSync(path.join(dir,rfile)));
  r.run = crypto.randomUUID();r.digest = dataHash(r.run,r.count);
  replace(rfile,bytes(r));
  assert.throws(()=>localIssue(dir,db),/OVERLAP/);
  replace(rfile,bytes({...r,digest:'0'.repeat(64)}));
  assert.throws(()=>load(dir,true),/DATA_BINDING/);
  replace(rfile,bytes(r));
  const stub = mkdir(path.join(root,'bad'+count));
  replace('portal.csr',csr(stub,'portal','lab-portal','extendedKeyUsage=clientAuth'));
  assert.throws(()=>inspect(load(dir,true)),/CSR_EXTENSIONS/);
  replace('portal.csr',csr(stub,'portal','wrong'));
  assert.throws(()=>inspect(load(dir,true)),/CSR_CN/);
  replace('portal.csr',fs.readFileSync(path.join(devices.portal,'portal.csr')));
  // Address-shape tests are entirely in memory. Nothing connects or signs.
  const ip = i=>[40+i,0,0,7].join('.');
  replace('target.json',bytes({...cfg,start:Date.now()+60000,vip:ip(1),egress:[ip(2)],
    portalIP:'10.0.0.1',peers:['10.0.0.2','10.0.0.3']}));
  assert.throws(()=>localIssue(dir,db),/LOCAL_ONLY/);
  assert.equal(dryRun(dir).requests,c.requests);
  assert.throws(()=>dryRun(dir,path.join(output,'vm')),/USAGE_SAN/);
  console.log('PASS sources',count,'budget',c.requests,'native sender filesystem',native);
}
try {
  assert.throws(()=>windowOK(Date.now(),Date.now()+1801000),/WINDOW/);
  test(1);
  db.close();
  db = ledger(mkdir(path.join(root,'independent-lab')));
  test(3);
} catch(e) {
  console.error('SELFTEST FAILED',/^[A-Z_]{2,40}$/.test(e.message)?e.message:e.name,
    e.stack?.match(/(?:certificates|authority|plan|selftest)\.cjs:\d+/g));
  process.exitCode=1;
} finally {
  db.close();
  for (const d of [...outputs,...sources,root]) fs.rmSync(d,{recursive:true,force:true});
}
