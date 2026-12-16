'use strict';
process.umask(0o077);
const fs=require('node:fs'),assert=require('node:assert/strict'),os=require('node:os');
const {spawnSync}=require('node:child_process');
const crypto=require('node:crypto');
let attempts=0;
function deny(){attempts++;throw Error('OFFLINE');}
require('node:net').Socket.prototype.connect=deny;
require('node:net').Server.prototype.listen=deny;
require('node:dns').lookup=deny;
require('node:tls').connect=deny;
require('node:https').request=deny;
global.fetch=deny;
const {fixture}=require('./fixture.cjs');
const {issue,verifyCsr}=require('./csr.cjs');
const {host,spki,base,exact}=require('./files.cjs');
const {inspect,installMaterials}=require('./inspect.cjs');
const {load,sha}=require('../approval.cjs');
const {budget,create}=require('../resources.cjs');
const {syntheticState}=require('../../state.cjs');
const tests=[];
const test=(name,fn,options={})=>tests.push([name,fn,options]);
const install=t=>installMaterials(t.dir,t.anchor,t.work,true);
const check=t=>inspect(t.dir,t.anchor,null,true);
const read=file=>fs.readFileSync(file);
const mutate=(file,fn)=>{
  const raw=read(file);
  try{fn(raw);}finally{fs.writeFileSync(file,raw);}
};
function tree(dir){
  const info={};
  for(const name of fs.readdirSync(dir).sort()){
    const file=dir+'/'+name,s=fs.lstatSync(file,{bigint:true});
    info[name]=[s.ino,s.mode,s.mtimeNs,s.ctimeNs,s.isDirectory()?tree(file):sha(read(file))];
  }
  return info;
}
function unchanged(dir,fn){
  const before=tree(dir);
  try{return fn();}finally{assert.deepEqual(tree(dir),before);}
}
function failed(t,code){
  unchanged(t.dir,()=>assert.throws(()=>install(t),code?{code}:undefined));
}
test('P-256 CSR, exact subject, only public outputs and fresh keys',t=>{
  exact(t.work+'/public',['client.csr','request.json']);
  for(const name of ['client.key','public/client.csr','public/request.json'])
    assert.equal(fs.statSync(t.work+'/'+name).mode&0o777,0o600);
  assert.equal(t.csr.clientSpkiSha256,spki(t.cert('client').publicKey));
  assert.equal(t.csr.requestSha256,sha(read(t.dir+'/request.json')));
  assert.equal(t.csr.csrSha256,sha(read(t.work+'/public/client.csr')));
  const other=unchanged(t.work,()=>issue(t.dir));
  try{
    assert.notEqual(t.csr.clientSpkiSha256,other.clientSpkiSha256);
    assert.throws(()=>verifyCsr(read(t.work+'/public/client.csr'),read(other.work+'/client.key')),{code:'CSR_KEY'});
    mutate(t.work+'/client.key',()=>{fs.copyFileSync(other.work+'/client.key',t.work+'/client.key');failed(t,'CSR_KEY');});
  }finally{fs.rmSync(other.work,{recursive:true,force:true});}
});
test('wrong subject on signed client leaf',t=>failed(t,'CERT'),{cn:'lab-node-02'});
test('wrong CA subject',t=>failed(t,'CERT'),{ca:'Wrong Test Root'});
test('wrong EKU',t=>failed(t,'CERT'),{eku:'serverAuth'});
test('bad signer digest, forged signature and CRLF changes',t=>{
  assert.throws(()=>inspect(t.dir,'0'.repeat(64),t.work,true),{code:'ANCHOR'});
  mutate(t.reply+'approval.sig',b=>{
    b[0]^=1;t.put('approval.sig',b);failed(t,'SIGNATURE');
  });
  mutate(t.reply+'approval.json',b=>{
    t.put('approval.json',b.toString().replaceAll('\n','\r\n'));failed(t,'SIGNATURE');
  });
  mutate(t.reply+'approver.pub',b=>{
    t.put('approver.pub',b.toString().replaceAll('\n','\r\n'));failed(t,'ANCHOR');
  });
  mutate(t.dir+'/request.json',b=>{
    fs.writeFileSync(t.dir+'/request.json',b.toString().replaceAll('\n','\r\n'));failed(t,'REQUEST_BYTES');
  });
});
test('time boundaries and first campaign restrictions',t=>{
  for(const [change,code] of [
    [{end:Date.now()+15000},'EXPIRING'],[{end:Date.now()-1},'EXPIRED'],
    [{start:Date.now()+10000},'EXPIRED'],[{end:t.grant.start+1800001},'EXPIRED'],
    [{count:1000},'REQUEST_MISMATCH'],[{source:{...t.grant.source,requests:121}},'PLAN'],
    [{run:crypto.randomUUID()},'REQUEST_MISMATCH'],[{digest:'0'.repeat(64)},'REQUEST_MISMATCH']
  ]){t.sign(change);failed(t,code);}
  t.sign({end:t.grant.start+1800000});assert.equal(install(t).windowMs,1800000);
});
test('certificate DER is distinct from SPKI and PEM bytes',t=>{
  t.sign({serverSpkiSha256:sha(t.cert('server').raw)});failed(t,'SERVER');
  t.sign({clientSha256:spki(t.cert('client').publicKey)});failed(t,'CERT');
  t.sign({caSha256:sha(t.read('ca.crt'))});failed(t,'CERT');
  t.sign();fs.unlinkSync(t.reply+'server.crt');
  assert.equal(install(t).serverPinCheck,'signed-pin-only');
});
test('inventory, mode, symlink and hard link refusal',t=>{
  fs.writeFileSync(t.dir+'/extra','x');failed(t,'INVENTORY');fs.unlinkSync(t.dir+'/extra');
  fs.writeFileSync(t.dir+'/client.key','do-not-overwrite');failed(t,'INVENTORY');fs.unlinkSync(t.dir+'/client.key');
  fs.chmodSync(t.work+'/client.key',0o640);failed(t,'PERMISSION');fs.chmodSync(t.work+'/client.key',0o600);
  fs.symlinkSync(t.dir+'/request.json',t.dir+'/link');failed(t,'INVENTORY');fs.unlinkSync(t.dir+'/link');
  const tmp=fs.mkdtempSync('/tmp/test-links-');
  try{
    fs.linkSync(t.reply+'client.crt',tmp+'/alias');
    failed(t,'PERMISSION');
  }finally{fs.rmSync(tmp,{recursive:true});}
  fs.unlinkSync(t.reply+'client.crt');fs.symlinkSync('ca.crt',t.reply+'client.crt');failed(t,'PERMISSION');
});
test('local binding detects a simulated node change and modified generated bytes',t=>{
  const hostname=os.hostname;
  try{os.hostname=()=>hostname()+'-simulation';failed(t,'BINDING');}finally{os.hostname=hostname;}
  mutate(t.dir+'/generated.ndjson',()=>{fs.appendFileSync(t.dir+'/generated.ndjson','x');failed(t,'DATA');});
  const other=create(host);
  try{assert.throws(()=>inspect(other,t.anchor,t.work,true),{code:'REQUEST_COPY'});}
  finally{fs.rmSync(other,{recursive:true,force:true});}
});
test('missing temp root is never re-created',t=>{
  fs.rmSync(t.dir,{recursive:true});
  assert.throws(()=>install(t),{code:'ENOENT'});
  assert(!fs.existsSync(t.dir));
});
test('strict remote CLI rejects isolated grant, redacts failures',t=>{
  assert.throws(()=>inspect(t.dir,t.anchor,t.work),{code:'TARGET'});
  const p=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning',__dirname+'/cli.cjs',
    'import',t.dir,t.work,t.anchor],{env:{PATH:'/usr/bin:/bin',LC_ALL:'C'},encoding:'utf8'});
  assert.equal(p.status,1);assert.equal(p.stdout,'');assert.equal(p.stderr.trim(),'TARGET');
  exact(t.dir,base);
});
test('idempotent import and read-only inspection, no transport imports',t=>{
  unchanged(t.dir,()=>assert.equal(inspect(t.dir,t.anchor,t.work,true).action,'validated-before-import'));
  const result=install(t);
  assert.equal(result.action,'installed');assert.equal(result.windowMs,600000);
  assert.equal(result.serverPinCheck,'offline-leaf-matched');
  assert.equal(result.available,120);assert.equal(result.spent,0);
  assert.equal(result.approvalSha256,sha(read(t.reply+'approval.json')));
  assert(!JSON.stringify(result).includes(t.dir));
  assert(!fs.existsSync(t.dir+'/client.csr'));
  unchanged(t.dir,()=>{
    assert.equal(check(t).action,'checked');assert.equal(install(t).action,'unchanged');
    assert.throws(()=>issue(t.dir));
  });
  t.sign({end:t.grant.end+1});failed(t,'REPLACEMENT');
  fs.writeFileSync(t.dir+'/stray','x');assert.throws(()=>check(t),{code:'INVENTORY'});
  assert(!Object.keys(require.cache).some(x=>/\/(lifecycle|run|transport|sender|ticker)\.cjs$/.test(x)));
});
test('started state, exclusive lock, quota and incomplete recovery',t=>{
  install(t);
  const g=load(t.dir,t.anchor,true);
  const q=budget(g);
  try{
    assert(q.first);
    const db=syntheticState(g,true);
    try{
      for(const action of ['register','heartbeat','events','events','release'])q.reserve(action);
      const p=spawnSync(process.execPath,['--disable-warning=ExperimentalWarning','-e',
        "try{require('./inspect.cjs').inspect(process.argv[1],process.argv[2],null,true)}catch{process.exitCode=3}",
        t.dir,t.anchor],{cwd:__dirname,env:{PATH:'/usr/bin:/bin'},timeout:5000});
      assert.equal(p.status,3);
    }finally{db.close();}
  }finally{q.close();}
  unchanged(t.dir,()=>{
    assert.equal(check(t).started,true);
    assert.equal(install(t).action,'unchanged');
    assert.equal(check(t).spent,5);assert.equal(check(t).available,115);
  });
  t.sign({end:t.grant.end+1});failed(t,'REPLACEMENT');
  t.sign();fs.unlinkSync(t.dir+'/client.crt');failed(t,'INVENTORY');
  const q2=budget(g);
  try{assert.equal(q2.used(),5);assert(!q2.first);}finally{q2.close();}
});
test('the issuing tool refuses node and alternate-count requests',()=>{
  for(const [id,count] of [[host,102],['lab-node-02',0]]){
    const root=create(id,count);
    try{assert.throws(()=>issue(root));}finally{fs.rmSync(root,{recursive:true,force:true});}
  }
});
let passed=0;
for(const [name,fn,options] of tests){
  let t;
  try{
    t=fixture(options);fn(t);assert.equal(attempts,0);passed++;console.log('PASS',name);
  }catch(e){
    console.error('FAIL',name,e.name,e.code==='ERR_ASSERTION'?'assertion':'rejected');
    process.exitCode=1;break;
  }finally{t?.close();}
}
if(passed===tests.length)console.log('PASS',passed,'groups, network attempts',attempts);
