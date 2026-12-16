'use strict';
const fs=require('node:fs');
const {isDeepStrictEqual:same}=require('node:util');
const {must,api}=require('../../protocol.cjs');
const {binding,plan,root,read,sha}=require('../approval.cjs');
const {checkData}=require('../resources.cjs');

const host='lab-index-01';
const base=[host,'request.json','generated.ndjson','budget.sqlite'];
const returns=['approver.pub','approval.json','ca.crt','client.crt','approval.sig'];
// The signature is the last file installed. The normal loader needs it to run.
const install=['client.key',...returns];
const spki=key=>sha(key.export({type:'spki',format:'der'}));
function exact(dir,names){
  must(same(fs.readdirSync(dir).sort(),[...names].sort()),'INVENTORY');
}
function safe(file,device,directory=false){
  const s=fs.lstatSync(file);
  must(s.uid===process.getuid()&&s.dev===device&&
    (directory?s.isDirectory()&&(s.mode&0o7777)===0o700:
      s.isFile()&&s.nlink===1&&(s.mode&0o7777)===0o600),'PERMISSION');
  return s;
}
function issueRoot(dir){
  must(typeof dir==='string'&&/^\/tmp\/synthetic-issue-[A-Za-z0-9]{6}$/.test(dir),'ISSUE');
  const dev=fs.statSync('/tmp').dev;
  safe(dir,dev,true);
  must(fs.realpathSync(dir)===dir,'ISSUE');
  return dev;
}
function issued(dir,name){
  const dev=issueRoot(dir);
  // Paths are constants supplied by this tool, never names read from a manifest.
  must(['client.key','public/request.json','public/client.csr',...returns.map(n=>'reply/'+n),
    'reply/server.crt'].includes(name),'ISSUE');
  if(name.includes('/'))safe(dir+'/'+name.split('/')[0],dev,true);
  const file=dir+'/'+name,s=safe(file,dev);
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const t=fs.fstatSync(fd);
    must(t.dev===dev&&t.ino===s.ino&&t.size>0&&t.size<=16384&&t.nlink===1,'ISSUE');
    return fs.readFileSync(fd);
  }finally{fs.closeSync(fd);}
}
function createFile(file,bytes){
  const fd=fs.openSync(file,'wx',0o600);
  try{
    fs.writeFileSync(fd,bytes);
    fs.fsyncSync(fd);
  }finally{fs.closeSync(fd);}
}
function request(dir){
  const s=root(dir);
  safe(dir,s.dev,true);
  for(const n of base)safe(dir+'/'+n,s.dev,n===host);
  const raw=read(dir,'request.json'),req=api.parse(raw);
  must(same(Object.keys(req).sort(),['binding','count','digest','run','source'])&&
    same(req.source,plan(host))&&req.count===101&&typeof req.run==='string'&&
    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(req.run),'REQUEST');
  const expected={run:req.run,source:plan(host),count:101,binding:req.binding,digest:req.digest};
  must(raw.equals(Buffer.from(JSON.stringify(expected,null,2)+'\n')),'REQUEST_BYTES');
  must(binding(dir,host)===req.binding,'BINDING');
  checkData(dir,req.run,req.count,req.digest);
  return {req,raw};
}
module.exports={host,base,returns,install,spki,exact,safe,issueRoot,issued,createFile,request};
