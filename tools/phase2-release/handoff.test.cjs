'use strict';
process.umask(0o077);
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const crypto=require('node:crypto');
const {intake,schedule,build}=require('./handoff.cjs');
const {temp,mkdir}=require('../staging-authority/authority.cjs');
const {ssl,spki}=require('../staging-authority/certificates.cjs');
const {read,bytes,sha,hosts,plan,dataHash,json}=require('../staging-authority/plan.cjs');
const lock=require('./sources.lock.json');
const sandbox=temp(), w=mkdir(path.join(sandbox,'review')), proof=mkdir(path.join(sandbox,'evidence'));
const put=(dir,n,data)=>fs.writeFileSync(path.join(dir,n),Buffer.isBuffer(data)?data:bytes(data));
const id='lab-'+crypto.randomBytes(6).toString('hex'), host=hosts[0];
const expected={id,files:{},spki:{}};
const now=Date.now(), ip=n=>[40+n,0,0,7].join('.');
try {
  const vm=mkdir(path.join(w,'vm-public')), site=mkdir(path.join(w,'site-public'));
  put(w,'campaign-plan.json',{id,integration:lock.baseline,codeSha256:lock.stagingManifest,
    hostId:host,count:101,requests:120,heartbeatSeconds:30,windowSeconds:600});
  for(const n of ['gateway','portal',host]) {
    const device=mkdir(path.join(sandbox,n));
    const cn=n===host?n:'lab-'+n, file=(n===host?'client':n)+'.csr';
    ssl(device,['req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes',
      '-keyout','target.key','-subj','/CN='+cn,'-out','request.csr']);
    const raw=read(device,'request.csr');
    put(n===host?site:vm,file,raw);
    expected.files[file]=sha(raw);
    expected.spki[n]=spki(crypto.createPublicKey(read(device,'target.key')));
  }
  const run=crypto.randomUUID();
  const raw=bytes({run,source:plan(host),count:101,binding:sha(run),digest:dataHash(run,101)});
  put(site,'request.json',raw);
  expected.files['request.json']=sha(raw);
  put(w,'expected.json',{...expected,spki:{}});
  if (lock.productionRuntime) {
    assert.throws(()=>intake(w),/CAMPAIGN/);
    console.log('PASS production worktree rejected for B1');
  } else {
  assert.throws(()=>intake(w),/INDEPENDENT/);
  put(w,'expected.json',expected);
  put(site,'request.json',Buffer.from(raw.toString().replaceAll('\n','\r\n')));
  assert.throws(()=>intake(w),/ENCODING/);
  put(site,'request.json',raw);
  put(w,'pins.json',{id,primary:ip(1),primaryId:'88',vmId:'99',project:'example-lab',network:'sample'});
  const window={start:now+600000,deadline:now+1800000,until:now+2400000,sourcePolicy:'public-mtls',egress:[],
    nic:'eth0',wg:'wgtest',peers:['10.0.0.2','10.0.0.3'],portalIP:'10.0.0.1'};
  for(const bad of [{sourcePolicy:null},{sourcePolicy:'allowlist'},{egress:[ip(2)]},{egress:null}]) {
    put(w,'window.json',{...window,...bad});
    assert.throws(()=>schedule(w,now),/SOURCE_POLICY/);
  }
  put(w,'window.json',window);
  const owner=sha('test');
  const prefix='https://www.googleapis.com/compute/v1/projects/example-lab/';
  put(w,'iam.evidence',{id,checked:now,resource:prefix+'global/networks/sample',principalHash:owner,
    permissions:['compute.networks.get','compute.networks.use','compute.networks.updatePolicy']});
  put(w,'site.evidence',{fixture:true});
  assert.throws(()=>schedule(w,now),/ENOENT/);
  put(w,'alarm.evidence',{fixture:true});
  schedule(w,now);
  put(proof,'scope.json',read(w,'scope.json'));
  put(w,'window.json',{...window,egress:ip(3)});
  assert.throws(()=>build(w,proof,now),/DRIFT/);
  put(w,'window.json',window);
  const paths={vip:'regions/us-west1/addresses',forward:'regions/us-west1/forwardingRules',
    allow:'global/firewalls',deny:'global/firewalls',target:'zones/us-west1-b/targetInstances'};
  const items=Object.fromEntries(Object.entries(paths).map(([k,url],i)=>[k,{
    id:String(i+1),targetId:String(i+1),owner,selfLink:prefix+url+'/'+id+'-'+k}]));
  const pinned={id,vip:ip(3),deadline:window.deadline};
  put(proof,'journal.json',{...pinned,phase:'attached',config:sha(read(w,'scope.json')),owner,items});
  put(proof,'verified.json',{...pinned,state:'attached',port:443,primary:ip(1),sourcePolicy:window.sourcePolicy,egress:window.egress,vmId:'99',
    checked:now,tier:'STANDARD',addressId:'1',forwardId:'2'});
  build(w,proof,now);
  const t=json(path.join(w,'input'),'target.json');
  assert.equal(t.sourcePolicy,'public-mtls');
  assert.deepEqual(t.egress,[]);
  assert.equal(t.end-t.start,600000);
  assert.deepEqual(fs.readdirSync(path.join(w,'input')).sort(),['gateway.csr','portal.csr','public','target.json']);
  console.log('PASS exact intake, independent SPKI, LF, missing alarm, schedule drift, unchanged remote dry-run');
  }
} finally { fs.rmSync(sandbox,{recursive:true,force:true}); }
