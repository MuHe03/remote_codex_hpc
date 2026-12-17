'use strict';
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const fs=require('node:fs');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {DatabaseSync}=require('node:sqlite');
const {syn,env,spki,vip,ui}=require('./fixture.cjs');
const {clean,close,sleep}=require('./stack.cjs');
const {single}=require('./run.cjs');
const {leafKeys,checkedBundle,verifyRemote,publicNames}=require('../../materials.cjs');
const {digest}=require('../../policy.cjs');
const {inspect,installMaterials}=require(syn+'/preflight/inspect.cjs');
const {returns}=require(syn+'/preflight/files.cjs');
const issuer=path.resolve(__dirname,'../../../tools/staging-authority/authority.cjs');
const expiry=process.argv[3]==='expiry';
const recovery=process.argv[3]==='recovery';
const budget=process.argv[3]==='budget';
assert([undefined,'recovery','expiry','budget'].includes(process.argv[3]) && process.argv.length<=4);
const save=(file,data)=>fs.writeFileSync(file,data,{flag:'wx',mode:0o600});
const read=file=>fs.readFileSync(file);
function invoke(file,args,home,refusal) {
  const p=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',file,...args],
    {cwd:home,env:{...env,HOME:home},encoding:'utf8',timeout:30000});
  if(refusal) {
    assert.equal(p.status,1);
    assert(p.stderr.trim().endsWith(refusal));
    return;
  }
  if(p.status!==0) {
    const safe=p.stderr.trim().match(/^(?:REFUSED )?([A-Z_]{2,40})$/);
    throw Object.assign(Error(),{code:safe?.[1]||'ISSUER_OR_PREFLIGHT_FAILED'});
  }
  return p.stdout;
}
async function laptop(t) {
  const [s]=t.subjects;
  const root=t.dir;
  const sub=name=>{const dir=path.join(root,name);fs.mkdirSync(dir,{mode:0o700});return dir;};
  const input=sub('public'), keys=sub('leaf'), home=sub('authority-home');
  sub('public/'+s.host);
  const pins=leafKeys(keys);
  const req=JSON.parse(invoke(syn+'/preflight/cli.cjs',['csr',s.dir],root));
  const work=req.work;
  assert(/^\/tmp\/synthetic-issue-[a-zA-Z0-9]{6}$/.test(work));
  let issued;
  t.disposeIssuer=()=>{
    fs.rmSync(work,{recursive:true,force:true});
    if(issued) fs.rmSync(issued,{recursive:true,force:true});
  };
  assert.equal(req.requestSha256,digest(s.read('request.json')));
  const target={id:t.c.id,vip,portalIP:ui,portalName:t.c.portalName,peers:[],egress:[],
    nic:'eth0',wg:'wgtest',sources:1,sessions:101};
  if(expiry) {
    // Leave time for leaf issuance before the explicit notBefore check on a busy VM.
    target.start=Date.now()+30000;
    target.end=target.start+85000;
  }
  save(input+'/target.json',JSON.stringify(target));
  for(const name of ['gateway','portal']) save(input+'/'+name+'.csr',read(keys+'/'+name+'.csr'));
  const csr=read(work+'/public/client.csr');
  assert.equal(digest(csr),req.csrSha256);
  save(input+'/'+s.host+'.csr',csr);
  save(input+'/'+s.host+'/request.json',read(work+'/public/request.json'));
  for(const name of fs.readdirSync(input,{recursive:true})) {
    if(fs.statSync(input+'/'+name).isDirectory()) continue;
    const bytes=read(input+'/'+name);
    assert(!bytes.includes('PRIVATE KEY'));
    clean(bytes);
  }
  const issue=(args,refusal)=>invoke(issuer,args,home,refusal);
  const result=JSON.parse(issue(['issue-local',input]));
  assert(/^\/tmp\/authority-[a-zA-Z0-9]{6}$/.test(result.output));
  issued=result.output;
  s.anchor=result.anchor;
  const verify=['verify-local',input,issued,s.anchor];
  assert(issue(verify).includes('PASS'));
  issue(['issue-local',input],'CAMPAIGN_REUSE');
  const inv=JSON.parse(read(issued+'/inventory.json'));
  const dir=issued+'/vm';
  assert.deepEqual(fs.readdirSync(dir).sort(),[...publicNames].sort());
  const manifest=spawnSync('python3',['-I','-B',path.resolve(__dirname,'../../ctl.py'),'manifest'],
    {encoding:'utf8',env});
  assert.equal(manifest.status,0);
  const args=[dir,keys,t.c.id,inv.configSha256,JSON.parse(manifest.stdout).codeSha256];
  const {c,a,files}=checkedBundle(...args);
  assert.throws(()=>verifyRemote(...args));
  assert.throws(()=>checkedBundle(dir,keys,t.c.id,'0'.repeat(64),a.codeSha256));
  assert(!a.authorized && !a.siteApproved && !a.firewallReviewed);
  assert.equal(c.end-c.start,expiry?85000:600000);
  assert.equal(c.linkLeaf,inv.gatewayDerSha256);
  assert.equal(pins.gateway.spkiSha256,inv.serverSpkiSha256);
  assert.equal(pins.portal.spkiSha256,spki(files('portal.crt')));
  assert.equal(req.clientSpkiSha256,spki(files(s.host+'.crt')));
  assert.deepEqual(c.peers,[]);
  assert.deepEqual(c.egress,[]);
  // Signed files remain byte-identical. Only the server factory in this
  // isolated namespace receives the loopback peers required by the lab.
  Object.assign(t.c,c,{peers:t.c.peers,egress:t.c.egress});
  for(const name of [...publicNames,'gateway.key','portal.key']) save(root+'/'+name,files(name));
  for(const name of ['login','web','link']) save(root+'/'+name+'-secret',crypto.randomBytes(32).toString('hex'));
  for(const n of returns) save(work+'/reply/'+n,read(issued+'/'+s.host+'/'+n));
  save(work+'/reply/server.crt',files('gateway.crt'));
  if(c.start>Date.now()) await sleep(c.start-Date.now()+20);
  const check=()=>inspect(s.dir,s.anchor,work,true);
  assert.throws(()=>inspect(s.dir,s.anchor,work,false),{code:'TARGET'});
  assert.equal(check().action,'validated-before-import');
  assert.equal(installMaterials(s.dir,s.anchor,work,true).action,'installed');
  assert.equal(installMaterials(s.dir,s.anchor,work,true).action,'unchanged');
  s.open=()=>require(syn+'/approval.cjs').load(s.dir,s.anchor,true);
  const initial=check();
  assert.equal(initial.available,120);
  assert.equal(initial.serverPinCheck,'offline-leaf-matched');
  assert.equal(initial.approvalSha256,inv.identities[0].approvalFileSha256);
  t.remaining=()=>{
    const state=check();
    assert.equal(state.spent,t.used());
    assert.equal(state.available,c.requests-t.used());
    return state.available;
  };
  t.retire=()=>{
    issue(['revoke-local',c.id]);
    // load(input) checks an explicit expired window before reading ledger status.
    issue(verify,expiry?'WINDOW':'REVOKED');
    const file=home+'/.relay-synthetic-ledger/events.sqlite';
    const ledger=new DatabaseSync(file,{readOnly:true});
    try {
      assert.equal(ledger.prepare('SELECT count(*) AS n FROM revoked WHERE id=?').get(c.id).n,1);
    } finally {ledger.close();}
    clean(read(file));
  };
  console.log('PASS Laptop issue-local / verify-local, ledger, 3 CSRs, public request, VM manifest and key pairs, Miyabi preflight import, pin and 120 available');
}
async function accept(t) {
  if(budget) {
    await require('./budget.cjs').single(t);
    assert.throws(t.remaining,{code:'BUDGET'});
  } else if(recovery) {
    await require('./faults.cjs').crash(t,true);
  } else if(expiry) {
    const s=t.subjects[0];
    const result=await t.send(s,'hold');
    const margin=t.c.end-t.calls.at(-1).time;
    assert(result.released && margin>0 && margin<12000);
    assert.equal(t.calls.at(-1).op,'release');
    assert.equal(t.calls.at(-1).status,200);
    assert.equal(t.used(),s.spent());
    await sleep(Math.max(0,t.c.end-Date.now()+30));
    assert.equal((await t.send(s,'once',true)).error,'EXPIRED');
    assert.equal((await t.post(s,'register',require('./budget.cjs').header(s))).status,403);
    assert.equal((await t.page('/api/library')).status,403);
    assert.equal(t.used(),s.spent());
    assert.equal(t.db('SELECT count(*) n FROM sources').n,101);
    console.log('PASS actual signed window expired, release margin ms',margin,'debits',t.used(),'late client, Gateway and Portal refused');
  } else {
    await single(t);
    assert.equal(t.remaining(),111);
    await close(t.gateway);
    const file=t.dir+'/counter/budget.sqlite';
    fs.renameSync(file,file+'.saved');
    fs.copyFileSync(file+'.saved',file);
    await assert.rejects(t.startGateway());
    fs.unlinkSync(file);
    fs.renameSync(file+'.saved',file);
    await t.startGateway();
    assert.equal(t.remaining(),111);
    console.log('PASS post-restart preflight and Gateway 111/120 remaining, replaced database refused');
  }
  t.retire();
  console.log('PASS issuer ledger revocation and privacy scan');
}
module.exports={laptop,accept};
