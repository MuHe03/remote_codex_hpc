'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {DatabaseSync} = require('node:sqlite');
const {isDeepStrictEqual:same} = require('node:util');
const {load,bytes,check,sha,read,windowOK,hosts,vmApproval} = require('./plan.cjs');
const {inspect} = require('./certificates.cjs');
const {available,issueBundle,verifyOutput,ledger,protect,revoke} = require('./authority.cjs');
const {api} = require('../../apps/host-agent/metadata-only/v1/protocol.cjs');
const host = hosts[0];
const permits = new WeakMap();
function takePermit(t,csrs) {
  return permits.get(t)===csrs && permits.delete(t);
}
function exact(dir,names) {
  check(same(fs.readdirSync(dir).sort(),names.sort()),'PUBLIC_FILES_ONLY');
}
function prepare(input) {
  const dir = fs.realpathSync(input);
  exact(dir,['public','target.json','gateway.csr','portal.csr']);
  const pub = path.join(dir,'public');
  check(fs.realpathSync(pub)===pub,'PATH');
  exact(pub,['request.json','client.csr']);
  const snapshot = {target:read(dir,'target.json'),request:read(pub,'request.json'),
    [host]:read(pub,'client.csr'),gateway:read(dir,'gateway.csr'),portal:read(dir,'portal.csr')};
  for (const raw of [snapshot.target,snapshot.request])
    check(bytes(api.parse(raw)).equals(raw),'CANONICAL_JSON');
  const t = load(dir,false,snapshot);
  const {c,requests:[r]} = t;
  check(c.sessions===101 && c.sources===1 && c.requests===120 && c.heartbeatSeconds===30 &&
    c.portalName==='catalog-lab.test' && (c.sourcePolicy==='dynamic-mtls'?c.egress.length===0:
      c.egress.length>=1 && c.egress.length<=(c.sourcePolicy==='allowlist'?8:1)) && r.source.hostId===host &&
    t.endpoint.approval==='synthetic-remote-v1' && t.endpoint.port===443,'INDEX_ONLY');
  check(bytes({run:r.run,source:r.source,count:r.count,binding:r.binding,digest:r.digest})
    .equals(snapshot.request),'REQUEST_ORDER');
  t.sender = {start:c.start,end:c.end};
  check(c.end-c.start>=120000,'RELEASE_MARGIN');
  c.start-=30000;
  c.end+=30000;
  windowOK(c.start,c.end);
  const csrs = inspect(t,snapshot);
  check(csrs.get(host).curve==='prime256v1','CLIENT_CURVE');
  const digests = Object.fromEntries(Object.entries(snapshot).map(([k,b])=>[k,sha(b)]));
  const code = vmApproval(c,bytes(c)).codeSha256;
  const digest = sha(bytes({digests,code,c,endpoint:t.endpoint,sender:t.sender}));
  return {t,csrs,digest,digests};
}
function evidence(p,proof,now) {
  const {c} = p.t;
  check(proof.id===c.id && proof.vip===c.vip && proof.primary!==c.vip &&
    require('node:net').isIPv4(proof.primary) && proof.sourcePolicy===c.sourcePolicy &&
    same(proof.egress,c.sourcePolicy?c.egress:c.egress[0]) && !c.egress.includes(proof.primary) &&
    proof.port===443 && proof.tier==='STANDARD' && proof.state==='attached' &&
    [proof.addressId,proof.forwardId,proof.vmId].every(n=>typeof n==='string' && /^[1-9]\d*$/.test(n)) &&
    Number.isSafeInteger(proof.checked) && proof.checked<=now && now-proof.checked<300000 &&
    Number.isSafeInteger(proof.deadline) && proof.deadline>=c.end+120000 &&
    proof.deadline<=now+3600000,'B1_PROOF');
  check(c.start>=now+180000,'TRANSFER_LEAD');
  return sha(bytes({plan:p.digest,proof}));
}
// The cloud operator writes these three files independently of the incoming CSR folder.
// Reject stale, detached or mixed campaign records even during interactive confirmation.
function reviewed(p,dir,now) {
  const proof = api.parse(read(dir,'verified.json'));
  const scope = read(dir,'scope.json');
  const cfg = JSON.parse(scope.toString('utf8'));
  const journal = JSON.parse(read(dir,'journal.json').toString('utf8'));
  check(journal.config===sha(scope) && journal.phase==='attached' && journal.id===cfg.id &&
    journal.vip===proof.vip && journal.owner===cfg.review.principalHash &&
    cfg.id===proof.id && cfg.primary===proof.primary && cfg.vmId===proof.vmId &&
    same(cfg.egress,proof.egress) && cfg.sourcePolicy===proof.sourcePolicy &&
    (!cfg.sourcePolicy || (cfg.review.sourcePolicy===cfg.sourcePolicy && same(cfg.review.egress,cfg.egress) &&
      [cfg.review.siteEvidence,cfg.review.iamEvidence,cfg.review.alarmEvidence].every(x=>typeof x==='string' && /^[0-9a-f]{64}$/.test(x)))) && cfg.deadline===proof.deadline && journal.deadline===proof.deadline &&
    cfg.primaryId!==proof.addressId,'B1_JOURNAL');
  const prefix='https://www.googleapis.com/compute/v1/projects/'+cfg.project+'/';
  const paths={vip:'regions/us-west1/addresses',forward:'regions/us-west1/forwardingRules',
    allow:'global/firewalls',deny:'global/firewalls',target:'zones/us-west1-b/targetInstances'};
  for (const [kind,url] of Object.entries(paths)) {
    const item=journal.items[kind];
    check(item?.id && item.id===item.targetId && !item.removed && !item.deleteIntent &&
      item.owner===journal.owner && item.selfLink===prefix+url+'/'+cfg.id+'-'+kind,'B1_ITEM');
  }
  check(journal.items.vip.id===proof.addressId && journal.items.forward.id===proof.forwardId,'B1_IDS');
  return sha(bytes({campaign:journal.config,operation:evidence(p,proof,now),items:journal.items}));
}
// A separate table deliberately outlives signing errors. A crash consumes the operation.
function ticket(db,id,digest,op,now,plan=digest) {
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec('CREATE TABLE IF NOT EXISTS remote_operations(id TEXT PRIMARY KEY, digest TEXT NOT NULL,'+
      'created INTEGER NOT NULL, expires INTEGER NOT NULL, consumed INTEGER, plan TEXT NOT NULL)');
    if (op==='approve-once') {
      db.prepare('INSERT INTO remote_operations VALUES(?,?,?,?,NULL,?)').run(id,digest,now,now+90000,plan);
    } else {
      check(op==='issue' && db.prepare('UPDATE remote_operations SET consumed=? WHERE id=? AND digest=? '+
        'AND consumed IS NULL AND plan=? AND created<=? AND expires>?').run(now,id,digest,plan,now,now).changes===1,'NO_LIVE_TICKET');
    }
    db.exec('COMMIT');
  } catch (error) { db.exec('ROLLBACK'); throw error; }
}
async function confirm(id,digest) {
  check(process.stdin.isTTY && process.stdout.isTTY,'CONSOLE_ONLY');
  const rl = require('node:readline/promises').createInterface({input:process.stdin,output:process.stdout});
  const phrase = 'ISSUE '+id+' '+digest;
  try {
    check(await rl.question('Compare the reviewed dry-run hash. Type '+phrase+' to authorize once\n')===phrase,'CANCELLED');
  } finally { rl.close(); }
}
async function main([input,op='dry-run',output,...rest]) {
  process.umask(0o077);
  check(input && !rest.length && ['dry-run','approve-once','issue','verify','revoke'].includes(op) &&
    (op==='verify'?!!output:!output),'USAGE');
  const home = path.join(process.platform==='win32'?process.env.LOCALAPPDATA:require('node:os').homedir(),
    '.relay-synthetic-ledger');
  const file = path.join(home,'events.sqlite');
  if (op==='revoke') {
    check(fs.existsSync(file),'NO_LEDGER');
    const db = ledger(protect(home));
    try { revoke(db,input); } finally { db.close(); }
    return console.log('Revocation recorded locally. Stop both endpoints and withdraw forwarding.');
  }
  const p = prepare(input);
  const {t,csrs} = p;
  const {id} = t.c;
  const proofDir = path.join(home,'b1',id);
  const proof = ()=>reviewed(p,proofDir,Date.now());
  if (op==='dry-run' || op==='verify') {
    const db = fs.existsSync(file)?new DatabaseSync(file,{readOnly:true}):null;
    try {
      if (op==='verify') {
        const row = db?.prepare('SELECT anchor FROM campaigns WHERE id=?').get(id);
        check(row,'NOT_ISSUED');
        check(db.prepare('SELECT 1 FROM remote_operations WHERE id=? AND consumed IS NOT NULL AND plan=?')
          .get(id,p.digest),'INPUT_CHANGED');
        verifyOutput(t,fs.realpathSync(output),row.anchor,db,csrs);
        console.log('PASS issued material, independent ledger anchor and original request');
      } else {
        if (db) available(db,t);
        const binding = fs.existsSync(path.join(proofDir,'verified.json'))?proof():null;
        console.log(JSON.stringify({mode:op,plan:p.digest,inputs:p.digests,operation:binding,
          start:t.sender.start,end:t.sender.end,vmStart:t.c.start,vmEnd:t.c.end,
          transferLeadOK:t.c.start-Date.now()>=180000,ledger:!!db}));
      }
    } finally { db?.close(); }
    return;
  }
  check(process.platform==='win32' && process.stdin.isTTY && process.stdout.isTTY &&
    path.isAbsolute(process.env.AUTHORITY_OPENSSL||'') && fs.realpathSync(home)===home,'WINDOWS_OPERATOR');
  const lock=require('../phase2-release/sources.lock.json');
  check(lock.vmReadiness && !lock.productionRuntime &&
    vmApproval(t.c,bytes(t.c)).codeSha256===lock.stagingManifest,'STAGING_RUNTIME');
  const digest = proof();
  if (op==='approve-once') await confirm(id,digest);
  check(proof()===digest && (op!=='issue'||fs.existsSync(file)),'STALE');
  const db = ledger(protect(home));
  try {
    available(db,t);
    ticket(db,id,digest,op,Date.now(),p.digest);
    if (op==='approve-once') return console.log('One reviewed operation, expires in 90 seconds.');
    check(proof()===digest,'STALE');
    permits.set(t,csrs);
    const result = issueBundle(t,db,csrs);
    // Do not put the independent anchor into the client reply or the log.
    const dest = path.join(proofDir,'issued');
    fs.renameSync(result.output,dest);
    console.log('Issued. Use the private campaign inventory for independent anchor delivery.');
  } finally { db.close(); }
}
module.exports = {takePermit,prepare,evidence,ticket,reviewed};
if (require.main===module) main(process.argv.slice(2)).catch(e=>{
  console.error('REFUSED',/^[A-Z_]{2,40}$/.test(e.message)?e.message:'CHECK_INPUT_OR_LEDGER');
  process.exitCode=1;
});
