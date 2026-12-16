'use strict';
// Optional, independently reviewed issuer executable. This path cannot
// produce a remote grant or supply a public endpoint to the test harness.
const assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const {der,spki,vip}=require('./fixture.cjs');
const {campaign,report}=require('./stack.cjs');
const {single}=require('./run.cjs');
const {policies,serverTLS}=require('../../policy.cjs');

function issuer(t) {
  const bin=process.argv[2];
  assert(process.argv.length===3 && path.isAbsolute(bin) && fs.statSync(bin).isFile());
  const [s]=t.subjects, {c}=t;
  const exchange=fs.mkdtempSync('/tmp/joint-issuer-');
  const put=(name,data)=>fs.writeFileSync(path.join(exchange,name),data,{mode:0o600,flag:'wx'});
  const get=name=>{
    const f=path.join(exchange,name), st=fs.lstatSync(f);
    assert(st.isFile() && st.nlink===1 && st.size>0 && st.size<=16384);
    return fs.readFileSync(f);
  };
  try {
    const target={ip:vip,host:vip,port:19443,approval:'synthetic-selftest-v1',start:c.start,end:c.end};
    put('target.json',JSON.stringify(target));
    put('request.json',s.read('request.json'));
    put('gateway.csr',t.files('gateway.csr'));
    put('client.csr',t.files(s.host+'.csr'));
    // Trust the independently invoked issuer's control channel, never
    // derive the trusted anchor from the delivered public key.
    const anchor=execFileSync(bin,[exchange],{cwd:exchange,encoding:'utf8',timeout:30000,
      stdio:['ignore','pipe','ignore'],env:{HOME:exchange,PATH:process.env.PATH,RELAY_SYNC_APPROVED:'false'}}).trim();
    assert(/^[a-f0-9]{64}$/.test(anchor));
    const ca=get('ca.crt'), gateway=get('gateway.crt'), leaf=get('client.crt');
    c.linkCA=der(ca);
    c.linkLeaf=der(gateway);
    c.clients[s.host]=der(leaf);
    assert(c.linkCA!==c.uiCA && c.linkLeaf!==spki(gateway));
    for(const [name,bytes] of [['link-ca.crt',ca],['gateway.crt',gateway],[s.host+'.crt',leaf]])
      fs.writeFileSync(path.join(t.dir,name),bytes);
    for(const name of ['ca.crt','client.crt','approver.pub','approval.json','approval.sig']) s.save(name,get(name));
    s.anchor=anchor;
    const g=s.open();
    assert.equal(g.pin,spki(gateway));
    const grant=JSON.parse(s.read('approval.json'));
    assert.deepEqual(grant,{...s.req,...target,caSha256:c.linkCA,clientSha256:c.clients[s.host],serverSpkiSha256:g.pin});
    serverTLS(c,t.files);
    assert.equal(policies(c,t.files).pins.size,1);
    console.log('PASS external selftest issuer bridge verified unmodified signed bytes and both CSRs');
  } finally {
    fs.rmSync(exchange,{recursive:true,force:true});
  }
}
if(process.argv[2]==='--laptop') {
  const {laptop,accept}=require('./laptop.cjs');
  campaign({sources:1,laptop:true,authority:laptop},accept).catch(report);
} else campaign({sources:1,authority:issuer},single).catch(report);
