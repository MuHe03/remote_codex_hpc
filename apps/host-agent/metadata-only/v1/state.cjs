'use strict';
const {DatabaseSync}=require('node:sqlite');
const {randomUUID,randomBytes,createHash}=require('node:crypto');
const fs=require('node:fs');
const {isDeepStrictEqual:same}=require('node:util');
const {must,fail,encode,common,row}=require('./protocol.cjs');
const {authorized}=require('./sandbox.cjs');
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const init={nextSeq:1,openScan:null,fullComplete:false};
function fit(list,measure,max=262144){
  let n=Math.min(list.length,100);
  while(n&&measure(list.slice(0,n))>max)n--;
  must(n||!list.length,'TOO_LARGE');
  return n;
}
function state(c,provision=false){
  must(authorized(c),'DENIED');
  return openState(c,provision);
}
// Distinct capability. A remote grant cannot authorize loopback transport.
function syntheticState(c,provision=false){
  must(require('./synthetic/approval.cjs').authorized(c),'DENIED');
  return openState(c,provision);
}
function openState(c,provision){
  const p=c.policy,base=c.state+'/'+p.hostId;
  function check(file){
    const st=fs.lstatSync(file);
    must(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&!(st.mode&0o077),'STATE_UNSAFE');
  }
  const file=base+'.sqlite',mutex=base+'.mutex';
  if(provision){
    for(const f of [file,mutex])must(!fs.existsSync(f),'STATE_EXISTS');
    for(const f of [file,mutex])fs.closeSync(fs.openSync(f,'wx',0o600));
  }
  for(const f of [file,mutex])check(f);
  const lock=new DatabaseSync(mutex);
  let db;
  const close=()=>{db?.close();lock.close();};
  const sql=s=>db.prepare(s);
  const get=k=>JSON.parse(sql('SELECT value FROM kv WHERE name=?').get(k).value);
  const set=(k,val)=>sql('INSERT OR REPLACE INTO kv VALUES(?,?)').run(k,JSON.stringify(val));
  function atomic(fn){
    db.exec('BEGIN IMMEDIATE');
    try {const v=fn();db.exec('COMMIT');return v;}
    catch(e){db.exec('ROLLBACK');throw e;}
  }
  try {
    lock.exec('BEGIN EXCLUSIVE');
    db=new DatabaseSync(file);
    db.exec('PRAGMA synchronous=FULL; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF');
    const identity=[1,p.hostId,p.serverId,p.nodeId,p.profileId,c.role];
    if(provision)atomic(()=>{
      db.exec('CREATE TABLE kv(name TEXT PRIMARY KEY,value TEXT);'+
        'CREATE TABLE source(id TEXT PRIMARY KEY, native TEXT, stamp INTEGER);'+
        'CREATE TABLE aliases(ref TEXT PRIMARY KEY,id TEXT);'+
        'CREATE TABLE pending(pos INTEGER PRIMARY KEY,id TEXT UNIQUE, body TEXT, digest TEXT);'+
        'CREATE TABLE acknowledged(id TEXT PRIMARY KEY,digest TEXT);'+
        'CREATE TABLE committed(id TEXT PRIMARY KEY,digest TEXT);');
      set('identity',identity);set('salt',randomBytes(32).toString('hex'));
      set('progress',init); set('scan',null);set('page',null); set('paused',false);set('fullTime',0);
    });
    must(sql('PRAGMA integrity_check').get().integrity_check==='ok'&&same(get('identity'),identity),'STATE_INVALID');
    must(/^[0-9a-f]{64}$/.test(get('salt')),'STATE_INVALID');
  }catch(e){close();throw e;}
  function expected(b){
    return {nextSeq:b.seq+1,fullComplete:get('progress').fullComplete||b.sync==='full'&&b.final,
      openScan:b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1}};
  }
  function reconcile(remote){
    const local=get('progress'),head=get('page'),scan=get('scan');
    const r={nextSeq:remote.nextSeq,fullComplete:remote.fullComplete,openScan:remote.openScan};
    const size=sql('SELECT count(*) n FROM pending').get().n;
    must(scan?size===scan.remaining&&(!scan.remaining||size>0):!head&&!size&&!local.openScan,'STATE_INVALID');
    const accepted=sql('SELECT count(*) AS n FROM acknowledged').get().n;
    must(scan?.page>1?accepted>0:accepted===0,'STATE_INVALID');
    if(scan)must(same(local.openScan,scan.page===1?null:{scanId:scan.scanId,sync:scan.sync,nextPage:scan.page}),'STATE_INVALID');
    if(head)must(head.digest===hash(head.body)&&head.body.seq===local.nextSeq&&head.body.page===scan.page&&
      head.body.scanId===scan.scanId&&head.body.sync===scan.sync,'STATE_INVALID');
    if(head){
      const queued=sql('SELECT body FROM pending ORDER BY pos LIMIT ?').all(head.body.sessions.length);
      must(same(queued.map(x=>JSON.parse(x.body)),head.body.sessions)&&
        head.body.final===(size===head.body.sessions.length),'STATE_INVALID');
    }
    if(same(local,r))return false;
    must(head?.sent&&same(expected(head.body),r),'PROGRESS_CONFLICT');
    return true; // replay in-flight page, require duplicate ACK
  }
  function prepare(cfg,result,full=false){
    const {metrics,records,identities}=result;
    must(!get('scan')&&c.role==='index'&&!metrics.invalidRows&&!metrics.errors&&!metrics.unstable&&!metrics.skipped,'INCOMPLETE');
    const sync=full||!get('progress').fullComplete?'full':'delta';
    const counters={omitted:0,changed:0};
    const find=sql('SELECT id FROM aliases WHERE ref=?'),insert=sql('INSERT OR IGNORE INTO aliases VALUES(?,?)');
    const source=sql('SELECT * FROM source WHERE id=?'),save=sql('INSERT OR REPLACE INTO source VALUES(?,?,?)');
    const previous=sql('SELECT digest FROM committed WHERE id=?');
    const add=sql('INSERT INTO pending(id,body,digest) VALUES(?,?,?)');
    const seen=new Set();
    atomic(()=>{
      for(const r of records){
        must(r.threadEvidence!=='conflict','IDENTITY_CONFLICT');
        const ref=r.observationRef,ino=identities.get(ref),old=find.get(ref)?.id,linked=ino&&find.get(ino)?.id;
        const native=r.nativeThreadUUID;
        const known=native&&find.get(hash(['native',native]))?.id;
        const ids=new Set([old,linked,known].filter(Boolean));
        must(ids.size<=1,'IDENTITY_CONFLICT');
        const id=old||linked||known||randomUUID();
        const before=source.get(id);
        must(!seen.has(id)&&(!before?.native||!native||native===before.native),'IDENTITY_CONFLICT');
        if(ino&&old&&!linked)must(native&&before?.native===native,'REPLACEMENT_REVIEW');
        if(linked&&!old&&!known)must(!before?.native||native===before.native,'MOVE_REVIEW');
        seen.add(id);
        insert.run(ref,id);if(ino)insert.run(ino,id);
        if(native)insert.run(hash(['native',native]),id);
        const item=row(cfg,p,r,id,counters),digest=hash(item);
        if(sync==='delta'&&previous.get(id)?.digest===digest)continue;
        const stamp=Date.now();
        must(stamp>(before?.stamp??-1),'CLOCK');
        item.observedAt=new Date(stamp).toISOString();
        save.run(id,native||before?.native||null,stamp);
        add.run(id,JSON.stringify(item),digest);counters.changed++;
      }
      if(counters.changed||sync==='full')set('scan',{scanId:randomUUID(),sync,page:1,remaining:counters.changed,limit:100});
    });
    return counters;
  }
  function page(instance){
    const scan=get('scan');if(!scan)return null;
    let h=get('page');
    if(!h){
      const rows=sql('SELECT id,body,digest FROM pending ORDER BY pos LIMIT ?').all(scan.limit).map(x=>{
        const item=JSON.parse(x.body),{observedAt,...metadata}=item;
        const stamp=sql('SELECT stamp FROM source WHERE id=?').get(x.id)?.stamp;
        must(item.sessionId===x.id&&hash(metadata)===x.digest&&Date.parse(observedAt)===stamp,'STATE_INVALID');
        return item;
      });
      const build=sessions=>({...common(p,instance),type:'session.discovery',batchId:batch,seq:get('progress').nextSeq,
        scanId:scan.scanId,sync:scan.sync,page:scan.page,final:sessions.length===scan.remaining,sessions});
      const batch=randomUUID();
      const count=fit(rows,a=>Buffer.byteLength(JSON.stringify(build(a))));
      const body=build(rows.slice(0,count));
      encode('events',body,p);
      h={body,sent:false,digest:hash(body)};set('page',h);
    }
    must(hash(h.body)===h.digest,'STATE_INVALID');
    return {...h.body,agentInstanceId:instance};
  }
  function sent(){const h=get('page');h.sent=true;set('page',h);}
  function split(){
    const h=get('page'),s=get('scan');
    must(h.body.sessions.length>1,'UNSPLITTABLE');
    atomic(()=>{s.limit=Math.floor(h.body.sessions.length/2);set('scan',s);set('page',null);});
  }
  function ack(reply,duplicateRequired=false){
    const h=get('page'),b=h.body,next=expected(b);
    must(h.sent&&reply.ackSeq===b.seq&&(!duplicateRequired||reply.duplicate)&&
      Object.keys(next).every(k=>same(reply[k],next[k])),'ACK_CONFLICT');
    atomic(()=>{
      const s=get('scan');
      // Leave the previous completed snapshot intact until the last valid ACK.
      const n=b.sessions.length;
      sql('INSERT INTO acknowledged SELECT id,digest FROM pending ORDER BY pos LIMIT ?').run(n);
      sql('DELETE FROM pending WHERE pos IN (SELECT pos FROM pending ORDER BY pos LIMIT ?)').run(n);
      s.page++;s.remaining-=n;
      if(b.final){
        if(s.sync==='full'){db.exec('DELETE FROM committed');set('fullTime',Date.now());}
        db.exec('INSERT OR REPLACE INTO committed SELECT id,digest FROM acknowledged; DELETE FROM acknowledged');
      }
      set('progress',next);set('page',null);set('scan',b.final?null:s);
    });
  }
  return {close,prepare,reconcile,page,sent,split,ack,get,paused:x=>set('paused',x),file};
}
module.exports={state,fit,syntheticState};
