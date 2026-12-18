'use strict';
// Public intake only. No key generation, signing, activation or network API here.
const path = require('node:path');
const fs = require('node:fs');
const {isDeepStrictEqual:same} = require('node:util');
const {read,json,bytes,sha,request,hosts,vmApproval,check} = require('../staging-authority/plan.cjs');
const {inspect,save} = require('../staging-authority/certificates.cjs');
const {prepare,reviewed} = require('../staging-authority/remote.cjs');
const {api} = require('../../apps/host-agent/metadata-only/v1/protocol.cjs');
const {target} = require('../../apps/host-agent/metadata-only/v1/synthetic/approval.cjs');
const lock = require('./sources.lock.json');
const host = hosts[0];
const names = ['gateway.csr','portal.csr','client.csr','request.json'];
function intake(w,observe=false) {
  const campaign = json(w,'campaign-plan.json');
  const {id} = campaign;
  check(/^lab-[a-f0-9]{12}$/.test(id) && /^[a-f0-9]{40}$/.test(campaign.integration) &&
    campaign.codeSha256===lock.stagingManifest &&
    vmApproval({id},Buffer.alloc(0)).codeSha256===campaign.codeSha256 &&
    campaign.hostId===host && campaign.count===101 && campaign.requests===120 &&
    campaign.heartbeatSeconds===30 && campaign.windowSeconds===600,'CAMPAIGN');
  const files={};
  for (const [sub,expected] of [['vm-public',names.slice(0,2)],['site-public',names.slice(2)]]) {
    const d=path.join(w,sub);
    check(fs.realpathSync(d)===d && same(fs.readdirSync(d).sort(),expected.sort()),'EXACT_INBOX');
    for (const name of expected) files[name]=read(d,name);
  }
  const raw=files['request.json'];
  const r=request(api.parse(raw),host,101);
  check(bytes({run:r.run,source:r.source,count:r.count,binding:r.binding,digest:r.digest}).equals(raw),'REQUEST_ENCODING');
  // Both server keys are prepared before IP allocation, with the standard CN and no SAN request.
  const csrs=inspect({names:[host],c:{vip:'',portalName:'catalog-lab.test'}},
    {gateway:files['gateway.csr'],portal:files['portal.csr'],[host]:files['client.csr']});
  const manifest={id,files:Object.fromEntries(names.map(n=>[n,sha(files[n])])),spki:{}};
  for (const [n,v] of csrs) {
    check(v.curve==='prime256v1' && v.cn==='CN='+(n===host?host:'lab-'+n),'CSR_PROFILE');
    manifest.spki[n]=v.pin;
  }
  const expected=json(w,'expected.json');
  check(id===expected.id && same(manifest.files,expected.files),'FILE_DIGESTS');
  if (!observe) check(same(manifest,expected),'INDEPENDENT_DIGESTS');
  return {id,files,manifest};
}
function schedule(w,now) {
  const {id}=intake(w);
  const pins=json(w,'pins.json'), schedule=json(w,'window.json');
  const {egress,start,until,deadline}=schedule;
  const {sourcePolicy}=schedule;
  check(['allowlist','dynamic-mtls'].includes(sourcePolicy) && Array.isArray(egress) &&
    egress.length<=8 && (sourcePolicy==='dynamic-mtls')===(egress.length===0) &&
    new Set(egress).size===egress.length,'SOURCE_POLICY');
  for (const ip of egress) target({host:ip,ip,port:443,approval:'synthetic-remote-v1'});
  const iam=json(w,'iam.evidence');
  check(id===pins.id && id===iam.id && iam.checked<=now && iam.checked>=now-3600000 &&
    iam.resource==='https://www.googleapis.com/compute/v1/projects/'+pins.project+'/global/networks/'+pins.network &&
    iam.denyInventory!=='manual-review' && !egress.includes(pins.primary),'REVIEW');
  check([start,until,deadline].every(Number.isSafeInteger) && start>=now+210000 &&
    deadline>=start+750000 && deadline>now+600000 && deadline<=now+3600000 && until>=deadline,'WINDOW');
  // The operator supplies independent site, IAM and fallback alarm records. No approval is inferred.
  const review={id,sourcePolicy,egress,checked:iam.checked,until,principalHash:iam.principalHash,
    resource:iam.resource,permissions:iam.permissions};
  for (const k of ['iam','site','alarm']) review[k+'Evidence']=sha(read(w,k+'.evidence'));
  const cfg=bytes({...pins,sourcePolicy,egress,deadline,review});
  save(path.join(w,'scope.json'),cfg);
  save(path.join(w,'schedule.lock'),bytes({scope:sha(cfg),window:sha(read(w,'window.json')),
    expected:sha(read(w,'expected.json'))}));
}
function build(w,proofDir,now) {
  const {id,files}=intake(w);
  const s=json(w,'window.json'), cfg=json(w,'scope.json');
  check(same(json(w,'schedule.lock'),{scope:sha(read(w,'scope.json')),window:sha(read(w,'window.json')),
    expected:sha(read(w,'expected.json'))}) && read(proofDir,'scope.json').equals(read(w,'scope.json')),'DRIFT');
  for (const k of ['iam','site','alarm']) check(sha(read(w,k+'.evidence'))===cfg.review[k+'Evidence'],'EVIDENCE');
  const vip=json(proofDir,'verified.json').vip;
  const t={id,vip,nic:s.nic,wg:s.wg,portalIP:s.portalIP,portalName:'catalog-lab.test',
    sourcePolicy:s.sourcePolicy,egress:s.egress,peers:s.peers,sources:1,sessions:101,start:s.start,end:s.start+600000};
  const dir=path.join(w,'input');
  fs.mkdirSync(dir,{mode:0o700});
  fs.mkdirSync(path.join(dir,'public'),{mode:0o700});
  for(const n of names) save(path.join(dir,names.indexOf(n)<2?'':'public',n),files[n]);
  save(path.join(dir,'target.json'),bytes(t));
  const p=prepare(dir);
  reviewed(p,proofDir,now);
  check(p.t.sender.end-p.t.sender.start===600000 && p.t.c.end-p.t.c.start===660000,'WINDOW');
}
function cli([w,action='check',...rest]) {
  process.umask(0o077);
  check(!rest.length && ['check','inspect','scope','input'].includes(action),'USAGE');
  w=fs.realpathSync(w);
  if (action==='inspect') {
    const raw=bytes(intake(w,true).manifest);
    const out=path.join(w,'observed.json');
    if (fs.existsSync(out)) check(read(w,'observed.json').equals(raw),'OBSERVATION_DRIFT');
    else save(out,raw);
    console.log('PASS pinned files, CSR profiles and synthetic digest. Independent SPKI review still required.');
    return;
  }
  const git=(...args)=>require('node:child_process').execFileSync('git',args,{cwd:__dirname,encoding:'utf8'}).trim();
  check(json(w,'campaign-plan.json').integration===git('rev-parse','HEAD') &&
    !git('status','--porcelain','--untracked-files=all'),'RELEASE_DRIFT');
  const {id}=intake(w);
  if (action==='scope') schedule(w,Date.now());
  if (action==='input') {
    check(process.platform==='win32','WINDOWS_ONLY');
    build(w,path.join(process.env.LOCALAPPDATA,'.relay-synthetic-ledger','b1',id),Date.now());
  }
  console.log('PASS public input and independent hashes',action);
}
if(require.main===module) {
  try {cli(process.argv.slice(2));}
  catch(e) { console.error('HOLD',/^[A-Z_]{2,35}$/.test(e.message)?e.message:'CHECK_PRIVATE_INPUT');process.exitCode=1; }
}
module.exports={intake,schedule,build};
