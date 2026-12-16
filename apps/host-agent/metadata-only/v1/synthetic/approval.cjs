'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const os=require('node:os');
const {isIPv4}=require('node:net');
const {isDeepStrictEqual:same}=require('node:util');
const {api,must}=require('../protocol.cjs');
const sha=data=>crypto.createHash('sha256').update(data).digest('hex');
const grants=new WeakSet();
const plans=new Map([
  ['lab-index-01',['node-01','index',120]],
  ['lab-node-02',['node-02','node',90]],
  ['lab-node-03',['node-03','node',90]]
]);
function plan(hostId){
  must(plans.has(hostId),'IDENTITY');
  const [nodeId,role,requests]=plans.get(hostId);
  return {hostId,nodeId,role,requests,serverId:'lab-synthetic',profileId:'profile-a',
    projectIds:['project-a','project-b','unclassified']};
}
function publicAddress(ip){
  if(typeof ip!=='string'||!isIPv4(ip))return false;
  const [a,b,c]=ip.split('.').map(Number);
  return !(a===0||a===10||a===127||a>=224||a===100&&b>=64&&b<=127||
    a===169&&b===254||a===172&&b>=16&&b<=31||
    a===192&&(b===168||b===0||b===88&&c===99)||
    a===198&&(b===18||b===19||b===51&&c===100)||a===203&&b===0&&c===113);
}
function target(o,local=false){
  must(o.host===o.ip&&typeof o.ip==='string','HOST');
  if(local)must(o.approval==='synthetic-selftest-v1'&&o.ip==='127.0.0.1'&&
    Number.isInteger(o.port)&&o.port>1023&&o.port<=65535,'TARGET');
  else must(o.approval==='synthetic-remote-v1'&&publicAddress(o.ip)&&o.port===443,'TARGET');
}
function root(dir){
  must(typeof dir==='string'&&/^\/tmp\/synthetic-v1-[A-Za-z0-9]{6}$/.test(dir),'ROOT');
  const s=fs.lstatSync(dir);
  must(s.uid===process.getuid()&&s.isDirectory()&&(s.mode&0o777)===0o700&&
    fs.realpathSync(dir)===dir&&s.dev===fs.statSync('/tmp').dev,'ROOT');
  // XFS, ext or tmpfs. Site must confirm node-local storage separately.
  must([0x58465342,0xef53,0x01021994].includes(fs.statfsSync(dir).type),'STORAGE');
  return s;
}
function checked(dir,name,directory=false){
  const base=root(dir);
  must(/^[a-z0-9.-]+$/.test(name)&&!name.startsWith('.'),'PATH');
  const file=dir+'/'+name,s=fs.lstatSync(file);
  must(s.uid===base.uid&&s.dev===base.dev&&(s.mode&0o077)===0&&
    (directory?s.isDirectory():s.isFile()&&s.nlink===1),'PATH');
  return {file,s};
}
function read(dir,name,max=16384){
  const {file,s}=checked(dir,name);
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const t=fs.fstatSync(fd);
    must(t.isFile()&&s.ino===t.ino&&t.dev===s.dev&&t.nlink===1&&t.size>0&&t.size<=max,'RESOURCE');
    return fs.readFileSync(fd);
  }finally{fs.closeSync(fd);}
}
function binding(dir,hostId){
  const info=[root(dir),checked(dir,hostId,true).s,checked(dir,'budget.sqlite').s];
  return sha(JSON.stringify([os.hostname(),dir,...info.map(s=>[s.dev,s.ino,s.birthtimeMs])]));
}
function oneCert(buf){
  const x=new crypto.X509Certificate(buf);
  must(buf.toString().trim().replaceAll('\r','')===x.toString().trim(),'CERT');
  return x;
}
const fields=['approval','ip','host','port','run','source','count','binding','digest','start','end',
  'caSha256','clientSha256','serverSpkiSha256'];
// Shared validation. Only load() brands grants read from an installed root.
function validate(dir,anchor,local,get){
  const raw=get('approval.json');
  const pub=get('approver.pub');
  must(/^[a-f0-9]{64}$/.test(anchor)&&sha(pub)===anchor,'ANCHOR');
  const verifier=crypto.createPublicKey(pub);
  must(verifier.asymmetricKeyType==='ed25519'&&crypto.verify(null,raw,verifier,get('approval.sig',64)),'SIGNATURE');
  const o=api.parse(raw);
  must(same(Object.keys(o).sort(),fields.slice().sort()),'FIELDS');
  target(o,local);
  const src=plan(o.source?.hostId);
  must(same(o.source,src)&&Number.isInteger(o.count)&&
    (src.role==='index'?o.count>=1&&o.count<=1000:o.count===0),'PLAN');
  must(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(o.run)&&
    o.binding===binding(dir,src.hostId)&&[o.digest,o.serverSpkiSha256].every(x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x)),'BINDING');
  const now=Date.now();
  must(Number.isSafeInteger(o.start)&&Number.isSafeInteger(o.end)&&o.start<=now&&now<o.end&&
    o.end-o.start<=1800000,'EXPIRED');
  const ca=oneCert(get('ca.crt')),leaf=oneCert(get('client.crt'));
  must(ca.ca&&ca.subject==='CN=Synthetic Test Root'&&ca.verify(ca.publicKey)&&!leaf.ca&&
    leaf.issuer===ca.subject&&leaf.subject==='CN='+src.hostId&&leaf.verify(ca.publicKey)&&
    leaf.keyUsage?.includes('1.3.6.1.5.5.7.3.2')&&
    sha(ca.raw)===o.caSha256&&sha(leaf.raw)===o.clientSha256,'CERT');
  for(const x of [ca,leaf])must(Date.parse(x.validFrom)<=now&&Date.parse(x.validTo)>=o.end,'CERT_TIME');
  const key=crypto.createPrivateKey(get('client.key'));
  must(leaf.checkPrivateKey(key),'KEY');
  const {hostId,serverId,nodeId,profileId,projectIds,role,requests}=src;
  const policy=[...api.pins(Buffer.from(JSON.stringify({[hostId]:{mode:'metadata-only',serverId,nodeId,profileId,
    fingerprint:o.clientSha256,projectIds,defaultProject:projectIds[0]}}))).values()][0];
  Object.freeze(policy.projectIds);
  const grant=Object.freeze({dir,state:dir+'/'+hostId,policy,role,requests,ip:o.ip,port:o.port,
    end:o.end,start:o.start,count:o.count,digest:o.digest,run:o.run,binding:o.binding,
    approvalHash:sha(raw),pin:o.serverSpkiSha256,ca:ca.toString(),cert:leaf.toString(),key});
  return grant;
}
function checkMaterials(dir,anchor,local,files){
  validate(dir,anchor,local,(name,max=16384)=>{
    const bytes=files.get(name);
    must(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=max,'RESOURCE');
    return bytes;
  });
}
function load(dir,anchor,local=false){
  const grant=validate(dir,anchor,local,(name,max)=>read(dir,name,max));
  grants.add(grant);
  return grant;
}
module.exports={checkMaterials,plan,root,read,checked,binding,sha,target,load,authorized:g=>grants.has(g)};
