'use strict';
process.umask(0o077);
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const assert = require('node:assert/strict');
const {bytes,sha,hosts,plan,read,dataHash,localMode} = require('./plan.cjs');
const {save,ssl,issue} = require('./certificates.cjs');
const {ledger,temp,mkdir,available,approval} = require('./authority.cjs');
const {prepare,evidence,ticket} = require('./remote.cjs');
const host = hosts[0];
const base = temp(), root = mkdir(path.join(base,'input'));
const pub = mkdir(path.join(root,'public'));
const db = ledger(base);
const syn = '../../apps/host-agent/metadata-only/v1/synthetic/';
const disposable = [base];
function csr(name,cn) {
  const target = mkdir(path.join(base,name));
  ssl(target,['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
    '-keyout','target.key','-subj','/CN='+cn,'-out','leaf.csr']);
  return read(target,'leaf.csr');
}
function test() {
  const now = Date.now(), id = 'lab-'+crypto.randomBytes(6).toString('hex');
  const ip = i=>[40+i,0,0,7].join('.');
  const target = {id,start:now+600000,vip:ip(1),nic:'eth0',wg:'wgtest',egress:[ip(2)],
    portalName:'catalog-lab.test',portalIP:'10.0.0.1',peers:['10.0.0.2','10.0.0.3']};
  const wr = (n,b)=>fs.writeFileSync(path.join(root,n),b);
  const cfg = x=>wr('target.json',bytes({...target,...x}));
  cfg({});
  wr('gateway.csr',csr('gateway','lab-gateway'));
  wr('portal.csr',csr('portal','lab-portal'));
  let work,dir;
  if (process.platform==='linux') {
    dir = require(syn+'resources.cjs').create(host,101);
    disposable.push(dir);
    work = require(syn+'preflight/csr.cjs').issue(dir).work;
    disposable.push(work);
    for (const name of ['request.json','client.csr']) save(path.join(pub,name),read(work+'/public',name));
  } else {
    const run = crypto.randomUUID();
    wr('public/client.csr',csr('index',host));
    wr('public/request.json',bytes({run,source:plan(host),count:101,binding:sha(run),digest:dataHash(run,101)}));
  }
  const p = prepare(root), {t,csrs} = p;
  assert.equal(t.sender.end-t.sender.start,600000);
  assert.equal(t.sender.start-t.c.start,30000);
  assert.equal(t.c.end-t.sender.end,30000);
  assert.equal(t.c.requests,120);
  assert.equal(t.c.heartbeatSeconds,30);
  assert.throws(()=>issue(t,csrs,base,base),/ONE_SHOT/);
  const preview=JSON.parse(approval(t,{campaign:{...t.c,clients:{[host]:'fake'}},serverSpkiSha256:'stub'},t.requests[0]));
  assert.equal(preview.start,t.sender.start);
  assert.equal(preview.end,t.sender.end);
  assert.equal(preview.approval,'synthetic-remote-v1');
  const proof={id,vip:ip(1),primary:ip(3),egress:ip(2),port:443,tier:'STANDARD',state:'attached',
    addressId:'1',forwardId:'2',vmId:'3',checked:now,deadline:now+2400000};
  for (const policy of [{sourcePolicy:'dynamic-mtls',egress:[]},{sourcePolicy:'allowlist',egress:[ip(2),ip(4)]}]) {
    cfg(policy);
    const alt=prepare(root);
    assert.notEqual(alt.digest,p.digest);
    assert.throws(()=>evidence(alt,proof,now),/PROOF/);
    assert.throws(()=>evidence(alt,{...proof,...policy,sourcePolicy:'invalid'},now),/PROOF/);
    evidence(alt,{...proof,...policy},now);
  }
  for (const bad of [{sourcePolicy:'dynamic-mtls'},{sourcePolicy:'allowlist',egress:[]},{sourcePolicy:null}]) {
    cfg(bad); assert.throws(()=>prepare(root));
  }
  cfg({});
  const hash=evidence(p,proof,now);
  for(const bad of [{vip:ip(4)},{port:80},{primary:ip(1)},{state:'planned'},{checked:now-300000},
    {id:'new'},{deadline:t.c.end},{egress:ip(5)}]) assert.throws(()=>evidence(p,{...proof,...bad},now));
  assert.throws(()=>evidence(p,{...proof,checked:now+500000},now+500000),/TRANSFER/);
  const receipt=mkdir(path.join(base,'receipt'));
  const scope=bytes({id,primary:proof.primary,primaryId:'987',vmId:proof.vmId,egress:proof.egress,
    project:'example-lab',deadline:proof.deadline,review:{principalHash:sha('test')}});
  const paths={vip:'regions/us-west1/addresses',forward:'regions/us-west1/forwardingRules',
    allow:'global/firewalls',deny:'global/firewalls',target:'zones/us-west1-b/targetInstances'};
  const items=Object.fromEntries(Object.entries(paths).map(([k,url],i)=>[k,{
    id:String(i+1),targetId:String(i+1),owner:sha('test'),
    selfLink:'https://www.googleapis.com/compute/v1/projects/example-lab/'+url+'/'+id+'-'+k}]));
  const journal={id,config:sha(scope),owner:sha('test'),phase:'attached',vip:proof.vip,deadline:proof.deadline,items};
  save(path.join(receipt,'verified.json'),bytes(proof));
  save(path.join(receipt,'scope.json'),scope);
  const update=()=>fs.writeFileSync(path.join(receipt,'journal.json'),bytes(journal));
  update();
  const {reviewed}=require('./remote.cjs');
  assert.match(reviewed(p,receipt,now),/^[a-f0-9]{64}$/);
  journal.phase='cleaning';update();
  assert.throws(()=>reviewed(p,receipt,now),/JOURNAL/);
  journal.phase='attached';items.deny.deleteIntent='pending';update();
  assert.throws(()=>reviewed(p,receipt,now),/ITEM/);
  available(db,t);
  const use = (h,dt)=>ticket(db,id,h,'issue',now+dt);
  assert.throws(()=>use(hash,0));
  ticket(db,id,hash,'approve-once',now);
  assert.throws(()=>use(sha('changed'),1));
  assert.throws(()=>use(hash,90000));
  assert.throws(()=>ticket(db,id,hash,'issue',now+1,'different-plan'));
  use(hash,1);
  assert.throws(()=>use(hash,2));
  assert.throws(()=>ticket(db,id,hash,'approve-once',now));
  for(const bad of [{sessions:100},{sources:3},{end:target.start+1740001},{vip:'127.0.0.1'},
    {portalName:'another.test'},{egress:[]},{end:target.start+1000},{start:1,end:2}]) {
    cfg(bad);assert.throws(()=>prepare(root));
  }
  cfg({end:target.start+1740000});
  assert.equal(prepare(root).t.c.end-t.c.start,1800000);
  cfg({});
  const raw=read(pub,'request.json');
  for(const bad of [Buffer.concat([Buffer.from([239,187,191]),raw]),raw.toString().replaceAll('\n','\r\n'),
    bytes({...JSON.parse(raw),count:100}),bytes({...JSON.parse(raw),unexpected:true})]) {
    wr('public/request.json',bad);assert.throws(()=>prepare(root));
  }
  wr('public/request.json',raw);
  assert.equal(p.digest,prepare(root).digest);
  if (work) {
    const x=fs.mkdtempSync('/tmp/joint-issuer-');
    disposable.push(x);
    const start=Date.now()-1000;
    save(x+'/target.json',bytes({approval:localMode,ip:'127.0.0.1',host:'127.0.0.1',port:19443,start,end:start+600000}));
    for(const n of ['request.json','client.csr']) save(x+'/'+n,read(pub,n));
    save(x+'/gateway.csr',read(root,'gateway.csr'));
    const anchor=require('./joint-issuer.cjs').exchange(x);
    const {inspect,installMaterials}=require(syn+'preflight/inspect.cjs');
    for(const n of ['ca.crt','client.crt','approver.pub','approval.json','approval.sig','server.crt'])
      save(work+'/reply/'+n,read(x,n==='server.crt'?'gateway.crt':n));
    assert.throws(()=>inspect(dir,anchor,work));
    assert.throws(()=>inspect(dir,sha('wrong'),work,true));
    const report=inspect(dir,anchor,work,true);
    assert.equal(report.serverPinCheck,'offline-leaf-matched');
    assert.equal(report.requestSha256,sha(raw));
    assert.equal(report.available,120);
    assert.equal(report.clientSpkiSha256,csrs.get(host).pin);
    assert.equal(installMaterials(dir,anchor,work,true).action,'installed');
    assert.equal(installMaterials(dir,anchor,work,true).action,'unchanged');
  }
  console.log('PASS dry-run, ticket, window, input and isolation checks. Native exchange',!!work);
}
try {test();}
finally {
  db.close();
  for (const d of disposable) fs.rmSync(d,{recursive:true,force:true});
}
