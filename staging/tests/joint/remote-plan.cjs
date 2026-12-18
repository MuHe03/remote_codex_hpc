'use strict';
// Optional cross-tree check. No proof, ticket, remote grant, listener or network I/O.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {fixture,env,syn}=require('./fixture.cjs');
const {clean,report}=require('./stack.cjs');
const {leafKeys,remoteScope}=require('../../materials.cjs');
const {digest}=require('../../policy.cjs');
const tool=path.resolve(__dirname,'../../../tools/staging-authority/remote.cjs');
function test() {
  assert(fs.statSync(tool).isFile());
  const t=fixture(1,600000,true);
  let work;
  try {
    const input=t.dir+'/input', keys=t.dir+'/keys';
    for(const d of [keys,input,input+'/public']) fs.mkdirSync(d,{mode:0o700});
    const write=(n,b)=>fs.writeFileSync(input+'/'+n,b,{mode:0o600,flag:'wx'});
    const invoke=(file,...args)=>{
      const p=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',file,...args],
        {cwd:t.dir,env:{...env,HOME:t.dir},encoding:'utf8',timeout:25000});
      clean(p.stdout);clean(p.stderr);
      assert.equal(p.status,0);
      return JSON.parse(p.stdout);
    };
    const proof=invoke(syn+'/preflight/cli.cjs','csr',t.subjects[0].dir);
    assert(/^\/tmp\/synthetic-issue-[a-zA-Z0-9]{6}$/.test(proof.work));
    work=proof.work;
    const pins=leafKeys(keys);
    for(const name of ['gateway.csr','portal.csr']) write(name,fs.readFileSync(keys+'/'+name));
    for(const name of ['client.csr','request.json']) write('public/'+name,fs.readFileSync(work+'/public/'+name));
    // Same offline-only address shape as the issuer tests. No outbound route exists.
    const ip=i=>[40+i,0,0,7].join('.');
    const target={id:t.c.id,start:Date.now()+600000,vip:ip(1),nic:'eth0',wg:'wgtest',egress:[ip(2)],
      portalName:t.c.portalName,portalIP:'10.0.0.1',peers:['10.0.0.2','10.0.0.3']};
    const body=JSON.stringify(target,null,2)+'\n';
    write('target.json',body);
    const plan=invoke(tool,input);
    assert.deepEqual(plan.inputs,{target:digest(body),request:proof.requestSha256,
      'lab-index-01':proof.csrSha256,gateway:pins.gateway.csrSha256,portal:pins.portal.csrSha256});
    assert.equal(plan.mode,'dry-run');
    assert.equal(plan.operation,null);
    assert.equal(plan.ledger,false);
    assert(plan.transferLeadOK);
    assert.equal(plan.start,target.start);
    assert.equal(plan.end-plan.start,600000);
    assert.equal(plan.start-plan.vmStart,30000);
    assert.equal(plan.vmEnd-plan.end,30000);
    const prepared=require(tool).prepare(input);
    assert.equal(prepared.digest,plan.plan);
    const c=prepared.t.c;
    remoteScope(c);
    for (const policy of [{sourcePolicy:'dynamic-mtls',egress:[]},
      {sourcePolicy:'allowlist',egress:[ip(2),ip(3)]}]) {
      fs.writeFileSync(input+'/target.json',JSON.stringify({...target,...policy},null,2)+'\n');
      const result=invoke(tool,input), candidate=require(tool).prepare(input);
      assert.equal(result.plan,candidate.digest);
      assert.notEqual(result.plan,plan.plan);
      assert.equal(result.operation,null);
      remoteScope(candidate.t.c);
    }
    for(const override of [{egress:[]},{egress:[ip(2),ip(3)]},{portalName:'other.test'},
      {end:c.start+179999},{end:c.start+1800001},{requests:121},{sessions:102},{sources:3}])
      assert.throws(()=>remoteScope({...c,...override}));
    assert(!fs.existsSync(t.dir+'/.relay-synthetic-ledger'));
    console.log('PASS Laptop remote dry-run, exact VM and Miyabi public bytes, VM 660 s / Sender 600 s, no operation or ledger');
  } finally {
    if(work) fs.rmSync(work,{recursive:true,force:true});
    t.cleanup();
  }
}
try {test();} catch(e) {report(e);}
