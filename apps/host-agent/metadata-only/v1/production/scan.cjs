'use strict';
const fs=require('node:fs');
const {randomUUID,randomBytes,createHmac}=require('node:crypto');
const {fromHeader,assemble}=require('../../model.cjs');
const {headerOnly}=require('../../projection.cjs');
const {row,must,encode,common}=require('../protocol.cjs');
const {audit,preview,requireMode}=require('./guard.cjs');
const C=fs.constants;
const flags=C.O_NOFOLLOW|C.O_NONBLOCK|C.O_RDONLY;
const child=(fd,name)=>'/proc/self/fd/'+fd+'/'+name;
const levels=[/^\d{4}$/, /^(0[1-9]|1[0-2])$/, /^(0[1-9]|[12]\d|3[01])$/];
const rollout=/^rollout-[a-z0-9T_-]{1,180}\.jsonl$/i;
const suffix=/-([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\.jsonl$/i;
const stat=name=>fs.lstatSync(name,{bigint:true});
const info=fd=>fs.fstatSync(fd,{bigint:true});
const same=(s,t)=>['dev','ino','size','ctimeNs','mtimeNs','birthtimeNs'].every(k=>s[k]===t[k]);
const owned=s=>s.uid===BigInt(process.getuid()) && !(s.mode&0o022n);

// Project IDs are the only projection of cwd. Do not resolve arbitrary cwd outside approved roots.
function mapping(c) {
  const projects=c.projects.slice().sort((a,b)=>b.root.length-a.root.length);
  for(const {root} of projects)must(fs.realpathSync.native(root)===root&&stat(root).isDirectory(),'PROJECT');
  return cwd=>{
    if(typeof cwd!=='string')return null;
    const match=projects.find(({root})=>cwd===root||cwd.startsWith(root+'/'));
    if(!match)return null;
    if(cwd===match.root)return match.projectId;
    let dir=match.root;
    for(const part of cwd.slice(dir.length+1).split('/')){
      if(!part||part==='.'||part==='..'||part.includes('\0')||/writer.lock/i.test(part))return null;
      dir+='/'+part;
      try { if(!stat(dir).isDirectory())return null; }
      catch(e){if(e.code==='ENOENT')return null;throw e;}
    }
    return match.projectId;
  };
}
function collect(g,key=randomBytes(32)){
  requireMode(g,audit,preview);
  const {c,p}=g,project=mapping(c);
  const profile={profileId:p.profileId,projects:new Set(p.projectIds)};
  const cfg={serverId:p.serverId,physicalNodeId:p.nodeId,hostId:p.hostId,profiles:[profile]};
  const summary={files:0,bytes:0,readCalls:0,overread:0,confirmed:0,conflicts:0,timeConflicts:0,
    omitted:0,projects:Object.create(null),fields:Object.create(null)};
  const digest=parts=>createHmac('sha256',key).update(JSON.stringify(parts)).digest('hex');
  const scratch=Buffer.alloc(65536),items=[],seen=new Set();
  function first(fd){
    let n=0;
    try {
      while(n<scratch.length){
        g.check();
        const len=Math.min(c.readBlock,scratch.length-n,c.maxBytes-summary.bytes);
        must(len>0,'BUDGET');
        const r=fs.readSync(fd,scratch,n,len,null);
        must(r>0,'INCOMPLETE');
        summary.bytes+=r;summary.readCalls++;
        const lf=scratch.subarray(n,n+r).indexOf(10);
        if(lf>=0){
          summary.overread+=r-lf-1;
          return headerOnly(scratch.subarray(0,n+lf));
        }
        n+=r;
      }
      must(false,'INCOMPLETE');
    } finally { scratch.fill(0,0,Math.min(n+c.readBlock,scratch.length)); }
  }
  function readFile(parent,name,rel){
    must(++summary.files<=c.maxFiles,'BUDGET');
    const loc=child(parent,name),s=stat(loc);
    must(s.isFile()&&owned(s)&&s.nlink===1n,'INCOMPLETE');
    const fd=fs.openSync(loc,flags);
    try {
      must(same(s,info(fd)),'INCOMPLETE');
      const h=first(fd);
      const entry=fromHeader(h,name.match(suffix)?.[1],{projectId:project(h.cwd)});
      must(same(s,info(fd))&&same(s,stat(loc)),'INCOMPLETE');
      const ref=digest(['file',rel,name]);
      const record=assemble(cfg,profile,ref.slice(0,32),entry);
      if(entry.evidence==='conflict'||(record.nativeThreadUUID&&seen.has(record.nativeThreadUUID)))summary.conflicts++;
      if(record.nativeThreadUUID){seen.add(record.nativeThreadUUID);summary.confirmed++;}
      if(record.timeConflict)summary.timeConflicts++;
      const item=row(cfg,p,record,randomUUID(),summary);
      item.observedAt=new Date().toISOString();
      // A signed opt-in weak sort key carries no runtime or writer semantics.
      if(c.activity==='mtime'&&!record.timeConflict){
        const ms=Number(s.mtimeNs/1000000n);
        if(ms>=0&&ms<=Date.parse(item.observedAt)&&(!item.createdAt||ms>=Date.parse(item.createdAt))){
          item.lastActivityAt=new Date(ms).toISOString();
          item.activitySource='mtime';
        }else summary.omitted++;
      }
      encode('events',{...common(p,randomUUID()),type:'session.discovery',seq:1,scanId:randomUUID(),
        batchId:randomUUID(),sync:'full',page:1,final:true,sessions:[item]},p);
      for(const k of Object.keys(item))summary.fields[k]=(summary.fields[k]||0)+1;
      summary.projects[item.projectId]=(summary.projects[item.projectId]||0)+1;
      if(g.mode===preview)items.push({ref,ino:digest(['inode',String(s.dev),String(s.ino)]),
        birth:String(s.birthtimeNs),item});
    } finally { fs.closeSync(fd); }
  }
  let entries=0;
  function walk(path,depth,rel){
    g.check();
    const fd=fs.openSync(path,flags|C.O_DIRECTORY);
    try{
      const before=info(fd);
      must(owned(before),'INCOMPLETE');
      const dir=fs.opendirSync(child(fd,'.'));
      try{
        for(let e;(e=dir.readSync());){
          g.check();
          must(++entries<=c.maxFiles*5+128,'BUDGET');
          if(levels[depth]?.test(e.name)){
            must(e.isDirectory(),'INCOMPLETE');
            walk(child(fd,e.name),depth+1,rel+e.name+'/');
          } else if(rollout.test(e.name)){
            must(e.isFile(),'INCOMPLETE');readFile(fd,e.name,rel);
          } else if(e.isSymbolicLink()||e.isDirectory()||e.name.endsWith('.jsonl'))must(false,'INCOMPLETE');
        }
      }finally{dir.closeSync();}
      must(same(before,info(fd))&&same(before,stat(path)),'INCOMPLETE');
    }finally{fs.closeSync(fd);}
  }
  must(fs.realpathSync.native(c.home)===c.home,'INCOMPLETE');
  const root=fs.openSync(c.home,flags|C.O_DIRECTORY);
  try{
    const before=info(root);
    must(owned(before),'INCOMPLETE');
    walk(child(root,'sessions'),0,'');
    must(same(before,stat(c.home)),'INCOMPLETE');
  }finally{fs.closeSync(root);}
  g.check();
  summary.confirmedRatio=summary.files?summary.confirmed/summary.files:null;
  summary.whitelistValidated=true;
  return {summary,items};
}
module.exports={collect};
