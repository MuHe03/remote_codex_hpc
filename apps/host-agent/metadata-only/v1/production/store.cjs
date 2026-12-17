'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {common,encode,must,api}=require('../protocol.cjs');
const {requireMode,preview,publish,hash,privateDir,read,sync,writeNew,checkFile}=require('./guard.cjs');

const digest=obj=>hash(JSON.stringify(obj));
const maxDB=128*1024*1024;
const zero={nextSeq:1,fullComplete:false,openScan:null};
function checksum(file){
  const s=checkFile(file,maxDB),fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
  const h=crypto.createHash('sha256'),buf=Buffer.alloc(65536);
  try{
    for(let i=0;i<s.size;){
      const n=fs.readSync(fd,buf,0,Math.min(s.size-i,buf.length),null);
      must(n>0,'STATE');h.update(buf.subarray(0,n));i+=n;
    }
    return h.digest('hex');
  }finally{buf.fill(0);fs.closeSync(fd);}
}
function copy(src,dst,expected){
  must(checksum(src)===expected,'SNAPSHOT');
  fs.copyFileSync(src,dst,fs.constants.COPYFILE_EXCL);
  fs.chmodSync(dst,0o600);
  sync(dst);
  must(checksum(dst)===expected,'SNAPSHOT');
}
function queue(db,g,h,scan){
  const {summary,items}=scan;
  must(!summary.conflicts && items.length>0,'CONFLICT');
  const byRef=db.prepare('SELECT * FROM source WHERE ref=?'),byInode=db.prepare('SELECT ref FROM source WHERE ino=?');
  const byNative=db.prepare('SELECT ref FROM source WHERE native=?');
  const save=db.prepare('INSERT OR REPLACE INTO source VALUES(?,?,?,?,?,?,?)');
  const previous=db.prepare('SELECT count(*) AS n FROM source').get().n;
  let matched=0;
  const syncMode=!h.progress.fullComplete||Date.now()-h.fullAt>=g.c.fullSeconds*1000?'full':'delta';
  const scanId=crypto.randomUUID(),ids=common(g.p,crypto.randomUUID()),changes=[];
  for(const {ref,ino,birth,item} of items){
    g.check();
    const old=byRef.get(ref),native=item.nativeThreadId||null;
    const inode=byInode.get(ino),confirmed=native&&byNative.get(native);
    must((!inode||inode.ref===ref)&&(!confirmed||confirmed.ref===ref),'CONFLICT');
    // Absent birth times cannot disambiguate an unconfirmed inode on reuse.
    must((BigInt(birth)>0n||native)&&(!old||
      (old.ino===ino&&old.birth===birth&&(!old.native||old.native===native))),'CONFLICT');
    if(old){item.sessionId=old.id;matched++;}
    const {observedAt,...rest}=item,fp=digest(rest);
    if(syncMode==='delta'&&fp===old?.digest)continue;
    must(!old||observedAt>old.stamp,'CONFLICT');
    save.run(ref,ino,birth,item.sessionId,native,fp,observedAt);
    changes.push(item);
  }
  // Missing historical files require explicit review before allowing a full final.
  must(matched===previous,'INCOMPLETE');
  db.exec('DELETE FROM pages');
  const add=db.prepare('INSERT INTO pages VALUES(?,?)');
  const hashPages=crypto.createHash('sha256');
  let pages=0;
  for(let pos=0;pos<changes.length;){
    const sessions=changes.slice(pos,pos+api.limits.maxSessions);
    pos+=sessions.length;
    const body={...ids,type:'session.discovery',seq:h.progress.nextSeq+pages,batchId:crypto.randomUUID(),
      scanId,sync:syncMode,page:++pages,final:pos===changes.length,sessions};
    const raw=encode('events',body,g.p);
    hashPages.update(raw);
    add.run(pages,raw.toString());
  }
  h.preview=pages?hashPages.digest('hex'):null;
  h.pages=pages;h.cursor=0;h.scanTime=Date.now();h.sync=syncMode;
  h.config=g.t.config;
  return {...summary,changed:changes.length,sync:syncMode};
}
function open(file,readOnly=false){
  const db=new DatabaseSync(file,{readOnly});
  try{
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;');
    if(!readOnly)db.exec('PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; BEGIN EXCLUSIVE');
    must(db.prepare('PRAGMA integrity_check').get().integrity_check==='ok','STATE');
    return db;
  }catch(e){db.close();throw e;}
}
// Each SQLite generation is immutable after commit. Only the small, separate
// head changes on ACK. A crash before head promotion leaves an unused image.
async function operation(g,signal){
  requireMode(g,preview,publish,'provision','restore');
  const {dir,c,t,mode,binding}=g;
  const head=dir+'/head.json',init=dir+'/enrolled';
  privateDir(c.state);privateDir(c.archive);
  must([0x58465342,0xef53].includes(fs.statfsSync(c.state).type),'STATE');
  const fresh=mode==='provision';
  let h;
  if(fresh){
    must(!fs.existsSync(head)&&!fs.readdirSync(c.state).length&&!fs.readdirSync(c.archive).length,'STATE');
    writeNew(init,binding);
    h={version:1,binding,epoch:crypto.randomUUID(),revision:0,progress:zero,fullAt:0,
      scanTime:0,preview:null,pages:0,cursor:0};
  }else{
    must(read(init).toString()===binding,'STATE');
    const raw=read(head);
    must(hash(raw)===t.head,'HEAD');
    h=api.parse(raw);
    must(h.version===1&&h.binding===binding&&/^[a-f0-9]{64}$/.test(h.image),'STATE');
  }
  const local=()=>c.state+'/'+h.image+'.sqlite';
  const snapshot=()=>c.archive+'/'+h.image+'.snapshot';
  function commit(){
    g.check();
    const temp=head+'.'+crypto.randomUUID();
    h.revision++;
    writeNew(temp,JSON.stringify(h));
    fs.renameSync(temp,head);sync(dir);
  }
  const report=()=>({head:hash(read(head)),preview:h.preview,pages:h.pages,cursor:h.cursor,revision:h.revision});
  if(mode==='restore'){
    must(!fs.existsSync(local()),'STATE');
    copy(snapshot(),local(),h.image);sync(c.state);
    return {...report(),restored:true};
  }
  if(!fresh){
    must(checksum(local())===h.image&&checksum(snapshot())===h.image,'STATE');
    for(const suffix of ['-journal','-shm','-wal'])must(!fs.existsSync(local()+suffix),'STATE');
  }
  if(mode===publish){
    must(h.preview===t.preview&&h.config===t.config&&h.cursor<h.pages,'HEAD');
    const db=open(local(),true);
    try{
      const query=db.prepare('SELECT body FROM pages WHERE page=?');
      function page(n){return api.parse(Buffer.from(query.get(n).body));}
      const hp=crypto.createHash('sha256');
      for(let n=1;n<=h.pages;n++){
        g.check();hp.update(encode('events',page(n),g.p));
      }
      must(hp.digest('hex')===t.preview,'HEAD');
      const result=await require('./wire.cjs').deliver(g,h,page,commit,signal);
      return {...report(),...result};
    }finally{db.close();}
  }
  must(!h.preview,'BUSY');
  must(fresh||!h.scanTime||Date.now()-h.scanTime>=c.deltaSeconds*1000,'NOT_DUE');
  const work=c.state+'/'+crypto.randomUUID()+'.new';
  if(fresh)writeNew(work,'');
  else copy(local(),work,h.image);
  let summary={};
  try{
    const db=open(work);
    try{
      if(fresh){
        db.exec('CREATE TABLE source(ref TEXT PRIMARY KEY,ino TEXT UNIQUE,birth TEXT,id TEXT UNIQUE,native TEXT UNIQUE,digest TEXT,stamp TEXT);'+
          'CREATE TABLE pages(page INTEGER PRIMARY KEY,body TEXT); CREATE TABLE settings(salt TEXT)');
        db.prepare('INSERT INTO settings VALUES(?)').run(crypto.randomBytes(32).toString('hex'));
      }else{
        const key=Buffer.from(db.prepare('SELECT salt FROM settings').get().salt,'hex');
        must(key.length===32,'STATE');
        summary=queue(db,g,h,require('./scan.cjs').collect(g,key));
      }
      g.check();db.exec('COMMIT');
    }finally{db.close();}
    const image=checksum(work);
    if(image!==h.image){
      h.image=image;
      for(const name of [snapshot(),local()]){
        if(!fs.existsSync(name))copy(work,name,image);
        must(checksum(name)===image,'SNAPSHOT');
      }
      sync(c.archive);sync(c.state);
    }
    commit();
    return {...report(),...summary};
  }finally{fs.rmSync(work,{force:true});}
}
module.exports={operation};
