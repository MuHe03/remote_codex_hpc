'use strict';
// Operator-side only. Never load Agent state, credentials, history or network code.
const fs=require('node:fs'), path=require('node:path'), crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {api}=require('../../apps/host-agent/metadata-only/v1/protocol.cjs');
const {isId}=require('../../apps/host-agent/metadata-only/config.cjs');
const hash=x=>crypto.createHash('sha256').update(x).digest('hex');
const bytes=x=>Buffer.from(JSON.stringify(x)+'\n');
const hex=x=>typeof x==='string' && /^[0-9a-f]{64}$/.test(x);
const audit='metadata-local-audit', preview='metadata-preview', publish='metadata-publish';
function need(ok){if(!ok)throw Error('REFUSED');}
function exact(o,fields){
  need(o && Object.getPrototypeOf(o)===Object.prototype &&
    JSON.stringify(Object.keys(o).sort())===JSON.stringify(fields.split(' ').sort()));
}
function plan(request,configRaw,headRaw=null,endpointRaw=null,now=Date.now()){
  exact(request,'scope control start end anchor config head preview endpoint');
  const {scope,control,start,end,anchor,config,head,endpoint}=request;
  need([audit,'provision',preview,publish,'restore'].includes(scope));
  need([start,end,now].every(Number.isSafeInteger)&&start>=now-60000&&start<=now+1800000&&
    start<end&&end>now&&end-start<=1800000&&hex(anchor)&&hex(config)&&hash(configRaw)===config);
  const c=api.parse(configRaw);
  exact(c,'serverId profileId nodeId hostId role home projects state archive maxFiles maxBytes maxSeconds readBlock activity deltaSeconds fullSeconds');
  need(c.role==='index' && [c.hostId,c.nodeId,c.profileId,c.serverId].every(isId));
  const dirs=[control,c.home,c.state,c.archive];
  const canonical=p=>typeof p==='string' && p!=='/' && !/[\x00-\x1f]/.test(p) && path.posix.resolve(p)===p && p.startsWith('/');
  const separate=(x,y)=>x!==y&&!x.startsWith(y+'/')&&!y.startsWith(x+'/');
  need(dirs.every((p,i)=>canonical(p)&&dirs.slice(i+1).every(q=>separate(p,q))));
  need(Array.isArray(c.projects)&&c.projects.length<=127);
  for(const p of c.projects){
    exact(p,'root projectId');
    need(isId(p.projectId)&&p.projectId!=='unclassified'&&canonical(p.root)&&dirs.every(q=>separate(q,p.root)));
  }
  for(const [key,min,max] of [['maxFiles',1,50000],['maxBytes',1,536870912],['maxSeconds',1,1800],
    ['deltaSeconds',1,86400],['fullSeconds',c.deltaSeconds,604800]])
    need(Number.isSafeInteger(c[key])&&c[key]>=min&&c[key]<=max);
  need([1,256].includes(c.readBlock)&&['omit','mtime'].includes(c.activity));
  const binding=hash(JSON.stringify([1,anchor,control,c.state,c.archive,c.home,c.hostId,c.nodeId,c.profileId,c.serverId]));
  let revision=0, epoch=null;
  if(scope===audit||scope==='provision') need(headRaw===null&&head===null);
  else {
    need(hex(head)&&headRaw!==null&&hash(headRaw)===head);
    const h=api.parse(headRaw);
    need(h.version===1&&h.binding===binding&&hex(h.image)&&Number.isSafeInteger(h.revision)&&h.revision>0&&
      typeof h.epoch==='string'&&/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(h.epoch));
    revision=h.revision;epoch=h.epoch;
    if(scope===preview)need(h.preview===null);
    if(scope===publish){
      need(h.config===config&&hex(request.preview)&&request.preview===h.preview&&
        Number.isSafeInteger(h.cursor)&&Number.isSafeInteger(h.pages)&&h.cursor>=0&&h.cursor<h.pages&&
        hex(endpoint)&&endpointRaw!==null&&hash(endpointRaw)===endpoint&&(!h.endpoint||h.endpoint===endpoint));
      const e=api.parse(endpointRaw);
      exact(e,'purpose hostId ip caDer clientDer serverSpki');
      need(e.purpose==='production-metadata-v1'&&e.hostId===c.hostId&&require('node:net').isIPv4(e.ip)&&
        [e.caDer,e.clientDer,e.serverSpki].every(hex));
    }
  }
  if(scope!==publish)need(endpointRaw===null&&endpoint===null&&request.preview===null);
  return {anchor,binding,revision,epoch,t:{version:1,scope,history:[audit,preview].includes(scope),
    network:scope===publish,start,end,control:hash(control),config,head,preview:request.preview,endpoint}};
}
function open(file){
  const db=new DatabaseSync(file);
  db.exec(`PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS grants(
      nonce TEXT PRIMARY KEY, control TEXT, binding TEXT, config TEXT, scope TEXT, start INTEGER,
      expiry INTEGER, revision INTEGER, epoch TEXT, head TEXT, digest TEXT UNIQUE, decision TEXT UNIQUE, issued INTEGER);
    CREATE TABLE IF NOT EXISTS revoked(nonce TEXT PRIMARY KEY, stamp INTEGER);`);
  return db;
}
function issue(db,key,args,decision,now=Date.now()){
  const p=plan(...args,now),{t,binding,revision,epoch}=p;
  const pub=crypto.createPublicKey(key).export({format:'pem',type:'spki'});
  need(key.asymmetricKeyType==='ed25519'&&hash(pub)===p.anchor&&decision===hash(bytes(p)));
  db.exec('BEGIN IMMEDIATE');
  try{
    const rows=db.prepare('SELECT * FROM grants WHERE control=? OR binding=?').all(t.control,binding);
    for(const r of rows){
      need(r.binding===binding&&r.config===t.config&&r.issued<=now&&r.expiry<=t.start);
      if(t.scope==='provision')need(r.scope===audit);
      if(revision&&r.revision)need(r.epoch===epoch&&(revision>r.revision||(revision===r.revision&&t.head===r.head)));
    }
    if(revision)need(rows.some(r=>r.scope==='provision'));
    const nonce=crypto.randomBytes(32).toString('hex');
    const grant=bytes({...t,nonce});
    const sig=crypto.sign(null,grant,key);
    need(sig.length===64&&crypto.verify(null,grant,pub,sig));
    db.prepare('INSERT INTO grants VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)').run(nonce,t.control,binding,t.config,
      t.scope,t.start,t.end,revision,epoch,t.head,hash(grant),decision,now);
    db.exec('COMMIT');
    return {'grant.json':grant,'grant.sig':sig,'approver.pub':pub};
  }catch(e){db.exec('ROLLBACK');throw e;}
}
function revoke(db,nonce){
  need(hex(nonce)&&db.prepare('SELECT 1 FROM grants WHERE nonce=?').get(nonce));
  db.prepare('INSERT INTO revoked VALUES(?,?)').run(nonce,Date.now());
}
function read(dir,n){
  const f=path.join(dir,n),s=fs.lstatSync(f);
  need(s.isFile()&&s.nlink===1&&s.size>0&&s.size<=65536&&fs.realpathSync.native(f)===f);
  return fs.readFileSync(f);
}
function cli([dir,action='plan',...extra]){
  process.umask(0o077);
  need(!extra.length&&['plan','issue','revoke'].includes(action));
  const w=fs.realpathSync.native(dir);
  need(!w.startsWith(path.resolve(__dirname,'../..')+path.sep));
  const ledger=path.join(w,'grants.sqlite');
  if(action==='revoke'){
    need(fs.existsSync(ledger));
    const db=open(ledger);
    try {revoke(db,read(w,'revoke.txt').toString().trim());} finally {db.close();}
    console.log('Recorded locally. Quarantine any delivered grant at the recipient.');return;
  }
  const req=api.parse(read(w,'request.json'));
  const args=[req,read(w,'config.json'),...['head.json','endpoint.json'].map(n=>fs.existsSync(path.join(w,n))?read(w,n):null)];
  const p=plan(...args), decision=hash(bytes(p));
  console.log(p.t.scope,p.t.start,p.t.end,decision);
  if(action==='plan')return;
  // No secret on the command line. The wrapper supplies a single private pipe.
  need(path.basename(w)===p.t.control&&!process.stdin.isTTY&&process.platform==='win32'&&path.dirname(w)===path.join(process.env.LOCALAPPDATA,'RelayProductionAuthority'));
  const raw=fs.readFileSync(0);
  try {
    need(raw.length>65&&raw[64]===10&&raw.subarray(0,64).toString()===decision);
    const pem=read(w,'issuer.pk8');
    need(pem.toString().startsWith('-----BEGIN ENCRYPTED PRIVATE'+' KEY-----'));
    const key=crypto.createPrivateKey({key:pem,passphrase:raw.subarray(65)});
    const dest=path.join(w,decision);
    fs.mkdirSync(dest,{mode:0o700});
    const db=open(ledger);
    try {
      const files=issue(db,key,args,decision);
      for (const [n,b] of Object.entries(files))fs.writeFileSync(path.join(dest,n),b,{flag:'wx',mode:0o600,flush:true});
    }finally{db.close();}
  }finally{raw.fill(0);}
}
if(require.main===module)try{cli(process.argv.slice(2));}catch{console.error('GRANT_REFUSED');process.exitCode=1;}
module.exports={plan,open,issue,revoke,hash,bytes};
