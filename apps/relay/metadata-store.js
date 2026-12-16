'use strict';
// Reuse r1's state lock, connection, transactions and origin/source/notes tables.
// No Relay event dispatch, command store, agents, tails or transcript subsystem here.
const {createHash,randomUUID}=require('node:crypto');
const wire=require('../../cloud/metadata-v1.cjs');
const {check,limits}=wire;
const hash=(...parts)=>createHash('sha256').update(JSON.stringify(parts)).digest('hex');
const ms=s=>s==null?null:Date.parse(s);
const max=(a,b)=>a==null?b:b==null?a:Math.max(a,b);
const min=(a,b)=>a==null?b:b==null?a:Math.min(a,b);
function digest(batch){
  const {agentInstanceId,...stable}=batch;
  const sorted=JSON.stringify(stable,(k,v)=>v && typeof v==='object' && !Array.isArray(v)
    ? Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])) : v);
  return hash('metadata-page-v1',sorted);
}
const schema=`
CREATE TABLE IF NOT EXISTS meta_stream(
  origin TEXT PRIMARY KEY REFERENCES origins(id), hostId TEXT UNIQUE NOT NULL,
  nextSeq INTEGER NOT NULL DEFAULT 1, fullComplete INTEGER NOT NULL DEFAULT 0,
  scanId TEXT, sync TEXT, nextPage INTEGER);
CREATE TABLE IF NOT EXISTS meta_batch(
  origin TEXT NOT NULL REFERENCES meta_stream(origin), seq INTEGER NOT NULL,
  batchId TEXT NOT NULL, scanId TEXT NOT NULL, page INTEGER NOT NULL, digest TEXT NOT NULL,
  PRIMARY KEY(origin,seq), UNIQUE(origin,batchId), UNIQUE(origin,scanId,page));
CREATE TABLE IF NOT EXISTS meta_observation(
  sourceId TEXT PRIMARY KEY REFERENCES sources(id), origin TEXT NOT NULL REFERENCES meta_stream(origin),
  projectId TEXT NOT NULL, createdAt INTEGER, createdSource TEXT,
  lastActivityAt INTEGER, activitySource TEXT, lastObservedAt INTEGER NOT NULL,
  lastScan TEXT NOT NULL, presence TEXT NOT NULL, registration TEXT,
  runtimeStatus TEXT NOT NULL, evidenceAt INTEGER, expiresAt INTEGER, writerActive INTEGER);
CREATE INDEX IF NOT EXISTS meta_by_origin ON meta_observation(origin,lastScan);
`;
const sourceQuery=`SELECT s.*,m.projectId,m.createdAt,m.createdSource,m.lastActivityAt,m.activitySource,
 m.lastObservedAt,m.presence,m.registration,m.runtimeStatus,m.evidenceAt,m.expiresAt,m.writerActive
 FROM sources s LEFT JOIN meta_observation m ON s.id=m.sourceId ORDER BY s.updated DESC,s.id`;

class MetadataStore {
  constructor(lib){
    this.lib=lib;
    this.live=new Map();
    this.lib.transaction(()=>lib.db.exec(schema));
  }
  q(sql){return this.lib.stmt(sql);}
  lease(origin,now){
    const lease=this.live.get(origin);
    return lease && now<lease.until ? lease : null;
  }
  cursor(origin){
    const r=this.q('SELECT * FROM meta_stream WHERE origin=?').get(origin);
    return {nextSeq:r.nextSeq,fullComplete:Boolean(r.fullComplete),
      openScan:r.scanId?{scanId:r.scanId,sync:r.sync,nextPage:r.nextPage}:null};
  }
  ingest(action,b,p){
    const now=this.lib.clock();
    wire.validate(action,b,p,now);
    const origin=hash('metadata-v1',p.hostId,p.serverId,p.profileId,p.nodeId);
    const agent=b.agentInstanceId;
    const cur=this.lease(origin,now);
    if(action==='register'){
      check(!cur||cur.agent===agent,'INSTANCE_BUSY');
    } else check(cur?.agent===agent,'REGISTER_REQUIRED');
    if(action==='release'){
      this.lib.lastPoll=null;
      this.live.delete(origin);
      return {...wire.base,released:true};
    }
    if(action==='events'){
      const result=this.lib.transaction(()=>this.page(origin,b,cur,now));
      if(!result.duplicate){
        this.lib.lastPoll=null;
        this.lib.pages.sync();
        // A completed empty full scan can change presence without touching sources.
        this.lib.pages.seq++;
      }
      return result;
    }
    const progress=this.lib.transaction(()=>{
      const prior=this.q('SELECT origin FROM meta_stream WHERE hostId=?').get(p.hostId);
      check(!prior||prior.origin===origin,'IDENTITY_CONFLICT');
      this.q(`INSERT INTO origins(id,hostId,instanceId,heartbeat,serverId,profileId,nodeId,defaultProject)
        VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET
        heartbeat=excluded.heartbeat,instanceId=excluded.instanceId,defaultProject=excluded.defaultProject`)
        .run(origin,p.hostId,agent,now,p.serverId,p.profileId,p.nodeId,p.defaultProject);
      this.q('INSERT OR IGNORE INTO meta_stream(origin,hostId) VALUES(?,?)').run(origin,p.hostId);
      this.q(`INSERT INTO instances VALUES(?,?,?,?) ON CONFLICT(origin,instanceId)
         DO UPDATE SET heartbeat=excluded.heartbeat`).run(origin,agent,now,now);
      return this.cursor(origin);
    });
    if(!cur)this.lib.lastPoll=null;
    this.live.set(origin,{agent,stamp:cur?.stamp||randomUUID(),since:cur?.since??now,until:now+limits.leaseMs});
    return {...wire.base,...(action==='register'?{capabilities:[wire.capability],...limits}:{}),...progress};
  }
  page(origin,b,lease,now){
    const sum=digest(b);
    const ack=duplicate=>({...wire.base,ackSeq:b.seq,duplicate,...this.cursor(origin)});
    const prior=this.q('SELECT digest FROM meta_batch WHERE origin=? AND (seq=? OR batchId=?)').get(origin,b.seq,b.batchId);
    if(prior){
      check(prior.digest===sum,'BATCH_CONFLICT');
      return ack(true);
    }
    const {nextSeq,openScan,fullComplete}=this.cursor(origin);
    check(b.seq===nextSeq && (fullComplete||b.sync==='full'),'OUT_OF_ORDER');
    check(openScan ? b.scanId===openScan.scanId && b.sync===openScan.sync && b.page===openScan.nextPage :
      b.page===1,'OUT_OF_ORDER');
    if(!openScan)check(!this.q('SELECT 1 FROM meta_batch WHERE origin=? AND scanId=?').get(origin,b.scanId),'BATCH_CONFLICT');
    check(b.final||b.page<2147483647,'OUT_OF_ORDER');
    for(const s of b.sessions)this.record(origin,s,b.scanId,lease,now);
    if(b.final&&b.sync==='full'){
      this.q("UPDATE meta_observation SET presence='not_seen' WHERE origin=? AND lastScan<>? AND presence='seen'")
        .run(origin,b.scanId);
    }
    this.q('INSERT INTO meta_batch VALUES(?,?,?,?,?,?)').run(origin,b.seq,b.batchId,b.scanId,b.page,sum);
    this.q(`UPDATE meta_stream SET nextSeq=?,fullComplete=?,scanId=?,sync=?,nextPage=? WHERE origin=?`)
      .run(b.seq+1,Number(fullComplete||b.final&&b.sync==='full'),b.final?null:b.scanId,
        b.final?null:b.sync,b.final?null:b.page+1,origin);
    return ack(false);
  }
  record(origin,s,scanId,lease,now){
    const id=hash('source',origin,s.sessionId);
    const prev=this.q(`SELECT m.*,s.confirmed,s.proof FROM meta_observation m
      JOIN sources s ON s.id=m.sourceId WHERE m.sourceId=?`).get(id);
    check(!prev||prev.lastScan!==scanId,'BATCH_CONFLICT');
    check(!prev?.confirmed||!s.nativeThreadId||prev.confirmed===s.nativeThreadId,'IDENTITY_CONFLICT');
    const observed=ms(s.observedAt);
    if(prev&&observed<=prev.lastObservedAt){
      this.q("UPDATE meta_observation SET lastScan=?,presence='seen' WHERE sourceId=?").run(scanId,id);
      return;
    }
    const confirmed=prev?.confirmed||s.nativeThreadId||'';
    const evidence=prev?.proof||(s.nativeThreadId?s.threadEvidence:'');
    const created=min(prev?.createdAt,ms(s.createdAt));
    const activity=max(prev?.lastActivityAt,ms(s.lastActivityAt));
    const source=created===prev?.createdAt?prev.createdSource:s.createdSource??null;
    const activitySource=activity===prev?.lastActivityAt?prev.activitySource:s.activitySource??null;
    check(created==null||activity==null||created<=activity,'INVALID');
    const at=ms(s.evidenceAt);
    const valid=at!=null&&at>=lease.since-5000 && at+limits.evidenceMs>now &&
      (prev?.evidenceAt==null||at>prev.evidenceAt);
    const expiry=valid?Math.min(now,at)+limits.evidenceMs:null;
    // Keep a high-water mark of evidence times to prevent a stale writer from reviving.
    const high=max(prev?.evidenceAt,at);
    this.q(`INSERT INTO sources VALUES(?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET updated=excluded.updated,candidate=excluded.candidate,
        confirmed=excluded.confirmed,proof=excluded.proof,reportedBy=excluded.reportedBy`)
      .run(id,origin,s.sessionId,'Session '+s.sessionId.slice(0,8),activity??created??0,
        confirmed,confirmed,evidence,lease.agent);
    this.q(`INSERT INTO meta_observation VALUES (?,?,?,?,?,?,?,?,?,'seen',?,?,?,?,?)
      ON CONFLICT(sourceId) DO UPDATE SET projectId=excluded.projectId,createdAt=excluded.createdAt,
        createdSource=excluded.createdSource,lastActivityAt=excluded.lastActivityAt,
        activitySource=excluded.activitySource,lastObservedAt=excluded.lastObservedAt,lastScan=excluded.lastScan,
        presence='seen',registration=excluded.registration,runtimeStatus=excluded.runtimeStatus,
        evidenceAt=excluded.evidenceAt,expiresAt=excluded.expiresAt,writerActive=excluded.writerActive`)
      .run(id,origin,s.projectId,created,source,activity,activitySource,observed,scanId,lease.stamp,
        valid?s.runtimeStatus:'unknown',high,expiry,valid&&s.writerActive!=null?Number(s.writerActive):null);
  }
  project(row,origin,legacy,now){
    const isV1=Boolean(origin.metadataOnly);
    const lease=isV1?this.lease(row.origin,now):null;
    const fresh=isV1?lease && lease.stamp===row.registration && row.expiresAt>now :
      origin.online && legacy?.valid && legacy.expires>now;
    const status=fresh?(isV1?row.runtimeStatus:legacy.status):'unknown';
    const writer=fresh?(isV1?row.writerActive:legacy.writer):null;
    // Never expose internal registration epochs, hashes, or lease material.
    const {registration,expiresAt,...out}=row;
    out.runtimeStatus=status;
    out.evidenceAt=fresh?(isV1?row.evidenceAt:legacy.at):null;
    out.writerActive=writer==null?null:Boolean(writer);
    out.running=status==='running';
    out.writer=out.writerActive;
    out.explicit=out.writerActive!==null;
    out.nodeId=origin.nodeId;
    out.runningNode=out.running?origin.nodeId:null;
    return out;
  }
}
function summarize(sources){
  const nodes=rows=>[...new Set(rows.map(s=>s.nodeId).filter(Boolean))].sort();
  const active=sources.filter(s=>s.running);
  const runningNodes=nodes(active);
  const writers=sources.filter(s=>s.writerActive===true);
  const times=field=>sources.map(s=>s[field]).filter(t=>t!=null);
  const gather=(field,op)=>times(field).reduce(op,null);
  return {
    observedNodes:nodes(sources),runningNodes,
    runningNode:runningNodes.length===1?runningNodes[0]:null,
    runtimeStatus:active.length?'running':sources.every(s=>s.runtimeStatus==='stopped')?'stopped':'unknown',
    writerActive:writers.length?true:sources.every(s=>s.writerActive===false)?false:null,
    writerConflict:nodes(writers).length>1,
    createdAt:gather('createdAt',min),lastActivityAt:gather('lastActivityAt',max),
    lastObservedAt:gather('lastObservedAt',max)
  };
}
module.exports={MetadataStore,sourceQuery,summarize};
