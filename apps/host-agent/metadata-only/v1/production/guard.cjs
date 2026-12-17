'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {api,must} = require('../protocol.cjs');
const {isId} = require('../../config.cjs');

const audit = 'metadata-local-audit', preview = 'metadata-preview', publish = 'metadata-publish';
const hash = data => crypto.createHash('sha256').update(data).digest('hex');
const hex = h => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h);
const valid = new WeakSet();
const modes = [audit,preview,publish,'provision','restore'];
function exact(o,fields) {
  must(o && Object.getPrototypeOf(o)===Object.prototype &&
    Object.keys(o).sort().join(' ')===fields.split(' ').sort().join(' ') &&
    Object.keys(o).every(k=>fields.split(' ').includes(k)), 'FIELDS');
}
function canonical(p) {
  must(typeof p==='string' && path.isAbsolute(p) && p!=='/' && path.resolve(p)===p,'PATH');
}
function privateDir(dir) {
  canonical(dir);
  const s=fs.lstatSync(dir);
  must(s.isDirectory() && fs.realpathSync.native(dir)===dir && s.uid===process.getuid() &&
    (s.mode&0o777)===0o700,'DIRECTORY');
}
function checkFile(name,max=65536) {
  const s=fs.lstatSync(name);
  must(s.isFile() && s.nlink===1 && s.uid===process.getuid() && (s.mode&0o777)===0o600 &&
    s.size<=max,'FILE');
  return s;
}
function read(name,max) {
  const s=checkFile(name,max);
  const fd=fs.openSync(name,fs.constants.O_NOFOLLOW|fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);
  try {
    const f=fs.fstatSync(fd);
    must(f.dev===s.dev&&f.ino===s.ino&&f.size===s.size,'FILE');
    const data=Buffer.alloc(s.size);
    must(fs.readSync(fd,data,0,s.size,null)===s.size && fs.fstatSync(fd).size===s.size,'FILE');
    return data;
  } finally { fs.closeSync(fd); }
}
function sync(name) {
  const fd=fs.openSync(name,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}
function writeNew(name,bytes) {
  fs.writeFileSync(name,bytes,{flag:'wx',mode:0o600,flush:true});
  sync(path.dirname(name));
}
function freeze(o) {
  if(o && typeof o==='object') { for(const v of Object.values(o))freeze(v); Object.freeze(o); }
  return o;
}
function checkConfig(c,control) {
  exact(c,'serverId profileId nodeId hostId role home projects state archive maxFiles maxBytes maxSeconds readBlock activity deltaSeconds fullSeconds');
  must([c.serverId,c.profileId,c.nodeId,c.hostId].every(isId) && c.role==='index' &&
    c.nodeId===os.hostname().split('.')[0].toLowerCase(),'NODE');
  for(const root of [c.home,c.state,c.archive])canonical(root);
  const dirs=[c.home,c.state,c.archive,control];
  const disjoint=(a,b)=>a!==b && !a.startsWith(b+'/') && !b.startsWith(a+'/');
  for(const [i,p] of dirs.entries())must(dirs.slice(i+1).every(q=>disjoint(p,q)),'OVERLAP');
  must(Array.isArray(c.projects)&&c.projects.length<=127);
  for(const pr of c.projects){
    exact(pr,'root projectId');canonical(pr.root);
    must(isId(pr.projectId)&&pr.projectId!=='unclassified'&&dirs.every(q=>disjoint(q,pr.root)),'PROJECT');
  }
  for(const [k,lo,hi] of [['maxFiles',1,50000],['maxBytes',1,536870912],['maxSeconds',1,1800],
    ['deltaSeconds',1,86400],['fullSeconds',c.deltaSeconds,604800]]){
    must(Number.isSafeInteger(c[k]) && c[k]>=lo && c[k]<=hi,'LIMIT');
  }
  must([1,256].includes(c.readBlock)&&['omit','mtime'].includes(c.activity),'LIMIT');
  const {hostId,nodeId,profileId,serverId}=c;
  const projectIds=[...new Set([...c.projects.map(x=>x.projectId),'unclassified'])];
  return {hostId,nodeId,profileId,serverId,mode:'metadata-only',projectIds};
}
function authorize(mode,dir,anchor,signal) {
  must(process.platform==='linux' && process.getuid()!==0 && process.env.RELAY_SYNC_APPROVED==='false' &&
    modes.includes(mode) && hex(anchor),'DENIED');
  privateDir(dir);
  const key=read(dir+'/approver.pub'), raw=read(dir+'/grant.json');
  must(hash(key)===anchor,'ANCHOR');
  const pub=crypto.createPublicKey(key);
  must(pub.asymmetricKeyType==='ed25519' && crypto.verify(null,raw,pub,read(dir+'/grant.sig',64)),'SIGNATURE');
  const t=api.parse(raw);
  exact(t,'version scope history network nonce start end control config head preview endpoint');
  must(t.history===[audit,preview].includes(mode)&&t.network===(mode===publish),'SCOPE');
  const now=Date.now();
  must(t.version===1 && t.scope===mode && t.control===hash(dir) && hex(t.nonce) &&
    Number.isSafeInteger(t.start)&&Number.isSafeInteger(t.end)&&t.start<=now&&now<t.end&&
    t.end-t.start<=1800000,'GRANT');
  const bytes=read(dir+'/config.json');
  must(hash(bytes)===t.config,'CONFIG');
  const c=api.parse(bytes),p=checkConfig(c,dir);
  must([audit,'provision'].includes(mode)?t.head===null:hex(t.head),'HEAD');
  must(mode===publish ? hex(t.preview)&&hex(t.endpoint) : t.preview===null&&t.endpoint===null,'SCOPE');
  const until=Math.min(t.end-now,c.maxSeconds*1000)+performance.now();
  const left=()=>Math.min(until-performance.now(),t.end-Date.now());
  const check=()=>{
    if(mode!==publish)signal?.throwIfAborted();
    must(left()>0 && Date.now()>=t.start,'EXPIRED');
  };
  const binding=hash(JSON.stringify([1,anchor,dir,c.state,c.archive,c.home,p.hostId,p.nodeId,p.profileId,p.serverId]));
  return freeze({mode,dir,c,p,t,check,left,binding});
}
// Receipts and the high-water mark live outside the replaceable SQLite directory.
async function execute(mode,dir,anchor,signal) {
  const g=authorize(mode,dir,anchor,signal);
  const lock=dir+'/exclusive';
  writeNew(lock,'one foreground operation\n');
  try {
    g.check();
    writeNew(dir+'/used-'+g.t.nonce,mode+'\n');
    valid.add(g);
    if(mode===audit)return require('./scan.cjs').collect(g).summary;
    return await require('./store.cjs').operation(g,signal);
  } finally {
    valid.delete(g);
    fs.unlinkSync(lock);
  }
}
function requireMode(g,...allowed) {
  must(valid.has(g)&&allowed.includes(g.mode),'DENIED');
  g.check();
}
module.exports={execute,requireMode,audit,preview,publish,hash,hex,exact,privateDir,read,checkFile,sync,writeNew};
