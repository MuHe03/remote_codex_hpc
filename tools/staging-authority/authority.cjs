'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFileSync} = require('node:child_process');
const {DatabaseSync} = require('node:sqlite');
const {load,vmApproval,windowOK,read,check,bytes,sha,localMode} = require('./plan.cjs');
const {inspect,issue,verify,spki,save} = require('./certificates.cjs');

function protect(dir) {
  const s = fs.lstatSync(dir);
  check(s.isDirectory() && fs.realpathSync(dir)===dir,'PRIVATE_DIRECTORY');
  if (process.platform==='win32') {
    const bin = n=>path.join(process.env.SystemRoot,'System32',n+'.exe');
    const sid = execFileSync(bin('whoami'),['/user','/fo','csv','/nh'],{windowsHide:true})
      .toString().match(/S-1-[0-9-]+/)[0];
    execFileSync(bin('icacls'),[dir,'/inheritance:r','/grant:r','*'+sid+':(OI)(CI)F'],
      {windowsHide:true,stdio:'ignore'});
  } else check(s.uid===process.getuid() && !(s.mode&0o077),'PRIVATE_DIRECTORY');
  return dir;
}
const temp = ()=>protect(fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'authority-')));
function mkdir(dir) { fs.mkdirSync(dir,{mode:0o700}); return dir; }
function ledger(dir) {
  const file = path.join(dir,'events.sqlite');
  if (fs.existsSync(file)) {
    const s = fs.lstatSync(file);
    check(s.isFile() && s.nlink===1 && fs.realpathSync(file)===file,'LEDGER_FILE');
  }
  const db = new DatabaseSync(file);
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;'+
    'CREATE TABLE IF NOT EXISTS campaigns(id TEXT PRIMARY KEY, issued INTEGER, config TEXT, anchor TEXT);'+
    'CREATE TABLE IF NOT EXISTS grants(id TEXT REFERENCES campaigns(id), host TEXT, run TEXT UNIQUE,'+
    'start INTEGER, end INTEGER, digest TEXT, PRIMARY KEY(id,host));'+
    'CREATE TABLE IF NOT EXISTS revoked(id TEXT PRIMARY KEY REFERENCES campaigns(id), time INTEGER);');
  return db;
}
function available(db,t) {
  check(!db.prepare('SELECT 1 FROM campaigns WHERE id=?').get(t.c.id),'CAMPAIGN_REUSE');
  for (const r of t.requests) {
    // Revocation does not invalidate an already copied signature. Keep its reservation.
    check(!db.prepare('SELECT 1 FROM grants WHERE run=? OR (host=? AND start<? AND end>?)')
      .get(r.run,r.source.hostId,t.c.end,t.c.start),'OVERLAP');
  }
}
function revoke(db,id) {
  check(/^lab-[0-9a-f]{12}$/.test(id),'CAMPAIGN');
  db.prepare('INSERT INTO revoked VALUES(?,?)').run(id,Date.now());
}
function approval(t,certs,r) {
  const {campaign:c,serverSpkiSha256} = certs;
  const {run,source,count,binding,digest} = r;
  return bytes({...t.endpoint,run,source,count,binding,digest,start:t.sender?.start??c.start,end:t.sender?.end??c.end,
    caSha256:c.linkCA,clientSha256:c.clients[source.hostId],serverSpkiSha256});
}
function verifyOutput(t,output,anchor,db,csrs) {
  check(!db.prepare('SELECT 1 FROM revoked WHERE id=?').get(t.c.id),'REVOKED');
  const dir = path.join(output,'vm');
  const raw = read(dir,'campaign.json');
  const supplied = JSON.parse(raw);
  if (t.c.start===null) Object.assign(t.c,{start:supplied.start,end:supplied.end});
  check(db.prepare('SELECT 1 FROM campaigns WHERE id=? AND config=? AND anchor=?')
    .get(t.c.id,sha(raw),anchor),'ANCHOR');
  csrs ??= inspect(t);
  const certs = verify(t,csrs,dir);
  check(bytes(certs.campaign).equals(raw),'CAMPAIGN_BYTES');
  check(bytes(vmApproval(t.c,raw)).equals(read(dir,'approval.json')),'VM_APPROVAL');
  const c = certs.campaign;
  const inventory = {campaignId:c.id,configSha256:sha(raw),approverFileSha256:anchor,
    approverSpkiSha256:null,serverSpkiSha256:certs.serverSpkiSha256,
    linkCaDerSha256:c.linkCA,uiCaDerSha256:c.uiCA,gatewayDerSha256:c.linkLeaf,
    portalDerSha256:c.uiLeaf,clients:c.clients,identities:[]};
  for (const r of t.requests) {
    const name = r.source.hostId;
    const dest = path.join(output,name);
    const pub = read(dest,'approver.pub');
    check(sha(pub)===anchor,'ANCHOR');
    const key = crypto.createPublicKey(pub);
    check(key.asymmetricKeyType==='ed25519' && !certs.keys.has(spki(key)) &&
      Buffer.from(key.export({format:'pem',type:'spki'})).equals(pub),'ED25519');
    const body = read(dest,'approval.json'), sig = read(dest,'approval.sig');
    check(sig.length===64 && crypto.verify(null,body,key,sig) &&
      approval(t,certs,r).equals(body),'SIGNATURE');
    check(db.prepare('SELECT 1 FROM grants WHERE id=? AND host=? AND run=? AND digest=?')
      .get(c.id,name,r.run,sha(body)),'RECORD');
    inventory.approverSpkiSha256 = spki(key);
    inventory.identities.push({source:r.source,run:r.run,count:r.count,dataSha256:r.digest,
      approvalFileSha256:sha(body),clientSpkiSha256:csrs.get(name).pin});
    if (!t.local) check(read(dest,'server.crt').equals(read(dir,'gateway.crt')),'SERVER_COPY');
    check(read(dest,'ca.crt').equals(read(dir,'link-ca.crt')) &&
      read(dest,'client.crt').equals(read(dir,name+'.crt')),'BUNDLE');
  }
  check(bytes(inventory).equals(read(output,'inventory.json')),'INVENTORY');
}
function localIssue(input,db) {
  const t = load(input,true);
  if (t.c.start===null) {
    const now = Date.now();
    available(db,{...t,c:{...t.c,start:now,end:now+600000}});
  } else available(db,t);
  const csrs = inspect(t);
  return issueBundle(t,db,csrs);
}
function issueBundle(t,db,csrs) {
  const output = temp();
  let committed = false;
  try {
    const vmDir = mkdir(path.join(output,'vm'));
    const work = mkdir(path.join(output,'issuer'));
    try { issue(t,csrs,work,vmDir); }
    finally { fs.rmSync(work,{recursive:true,force:true}); }
    if (t.c.start===null) {
      t.c.start = Date.now();
      t.c.end = t.c.start+600000;
    }
    const certs = verify(t,csrs,vmDir);
    const c = certs.campaign;
    const campaign = bytes(c);
    const {privateKey,publicKey} = crypto.generateKeyPairSync('ed25519');
    const pub = Buffer.from(publicKey.export({format:'pem',type:'spki'}));
    const anchor = sha(pub);
    db.exec('BEGIN IMMEDIATE');
    try {
      available(db,t);
      if (t.local) check(t.endpoint.approval===localMode && t.endpoint.ip==='127.0.0.1' &&
        t.endpoint.host==='127.0.0.1' && t.endpoint.port===19443,'LOCAL_ONLY');
      db.prepare('INSERT INTO campaigns VALUES(?,?,?,?)').run(c.id,Date.now(),sha(campaign),anchor);
      save(path.join(vmDir,'campaign.json'),campaign);
      save(path.join(vmDir,'approval.json'),bytes(vmApproval(c,campaign)));
      const inventory = {campaignId:c.id,configSha256:sha(campaign),approverFileSha256:anchor,
        approverSpkiSha256:spki(publicKey),serverSpkiSha256:certs.serverSpkiSha256,
        linkCaDerSha256:c.linkCA,uiCaDerSha256:c.uiCA,gatewayDerSha256:c.linkLeaf,
        portalDerSha256:c.uiLeaf,clients:c.clients,identities:[]};
      for (const r of t.requests) {
        const host = r.source.hostId;
        const folder = mkdir(path.join(output,host));
        const raw = approval(t,certs,r);
        if (!t.local) {
          // Reserve before exposing signed bytes, including on process interruption.
          check(c.start-Date.now()>=180000,'TRANSFER_LEAD');
          db.prepare('INSERT INTO grants VALUES(?,?,?,?,?,?)').run(c.id,host,r.run,c.start,c.end,sha(raw));
          db.exec('COMMIT');
          db.exec('BEGIN IMMEDIATE');
          save(path.join(folder,'server.crt'),read(vmDir,'gateway.crt'));
        }
        const signature = crypto.sign(null,raw,privateKey);
        const put = (n,b)=>save(path.join(folder,n),b);
        put('approval.json',raw);
        put('approval.sig',signature);
        put('approver.pub',pub);
        put('client.crt',read(vmDir,host+'.crt'));
        put('ca.crt',read(vmDir,'link-ca.crt'));
        if (t.local) db.prepare('INSERT INTO grants VALUES(?,?,?,?,?,?)').run(c.id,host,r.run,c.start,c.end,sha(raw));
        inventory.identities.push({source:r.source,run:r.run,count:r.count,dataSha256:r.digest,
          approvalFileSha256:sha(raw),clientSpkiSha256:csrs.get(host).pin});
      }
      save(path.join(output,'inventory.json'),bytes(inventory));
      verifyOutput(t,output,anchor,db,csrs);
      windowOK(c.start,c.end);
      db.exec('COMMIT');
      committed = true;
      return {output,anchor,id:c.id};
    } catch(e) { db.exec('ROLLBACK'); throw e; }
  } finally {
    if (!committed) fs.rmSync(output,{recursive:true,force:true});
  }
}
// Remote planning is read-only. No grant or signing key is constructed.
function dryRun(input,certDir,db) {
  const t = load(input,false);
  if (db) available(db,t);
  const csrs = inspect(t);
  const result = {mode:'dry-run',sources:t.c.sources,requests:t.c.requests,sessions:t.c.sessions,
    start:t.c.start,end:t.c.end,overlapCheck:db?'checked':'no-local-ledger',
    csrSpkiSha256:Object.fromEntries([...csrs].map(([n,x])=>[n,x.pin]))};
  if (certDir) {
    const {campaign,serverSpkiSha256} = verify(t,csrs,fs.realpathSync(certDir));
    result.configSha256 = sha(bytes(campaign));
    result.serverSpkiSha256 = serverSpkiSha256;
  }
  return result;
}
function main([cmd,...args]) {
  process.umask(0o077);
  const base = process.platform==='win32'?process.env.LOCALAPPDATA:os.homedir();
  const home = path.join(base,'.relay-synthetic-ledger');
  if (cmd==='dry-run' && [1,2].includes(args.length)) {
    const file = path.join(home,'events.sqlite');
    const db = fs.existsSync(file)?new DatabaseSync(file,{readOnly:true}):null;
    try { console.log(JSON.stringify(dryRun(args[0],args[1],db))); } finally { db?.close(); }
    return;
  }
  if (cmd==='verify-local' && args.length===3) {
    const [input,output,anchor] = args;
    const db = new DatabaseSync(path.join(home,'events.sqlite'),{readOnly:true});
    try { verifyOutput(load(input,true),fs.realpathSync(output),anchor,db); }
    finally { db.close(); }
    console.log('PASS local material');
    return;
  }
  check(['issue-local','revoke-local'].includes(cmd) && args.length===1,'USAGE');
  if (!fs.existsSync(home)) mkdir(home);
  const db = ledger(protect(home));
  try {
    if (cmd==='issue-local') console.log(JSON.stringify(localIssue(args[0],db)));
    else { revoke(db,args[0]); console.log('RECORDED locally only'); }
  } finally { db.close(); }
}
if (require.main===module) {
  try { main(process.argv.slice(2)); }
  catch(e) {
    console.error('REFUSED',/^[A-Z_]{2,40}$/.test(e.message)?e.message:'CHECK_INPUT_AND_LOCAL_TOOLS');
    process.exitCode=1;
  }
}
module.exports = {protect,available,approval,issueBundle,temp,mkdir,ledger,localIssue,verifyOutput,dryRun,revoke};
