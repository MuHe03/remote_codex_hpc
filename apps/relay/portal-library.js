'use strict';
// No reference to command queues, runners, transcript stores, connectors or HPC files.
const { DatabaseSync } = require('node:sqlite');
const { createHash } = require('node:crypto');
const { MetadataStore,sourceQuery,summarize }=require('./metadata-store');
const { join } = require('node:path');
const key = (...parts) => createHash('sha256').update(JSON.stringify(parts)).digest('hex');
const uuid = value => typeof value === 'string' &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value) ? value.toLowerCase() : '';
function check(ok, status = 400) {
  if (!ok) throw Object.assign(new Error('Invalid catalogue operation'), {status});
}
function label(value, optional = false) {
  check(typeof value === 'string' && value.length <= 100 && !/[\x00-\x1f\x7f]/.test(value));
  check(optional || value.trim().length);
  return value.trim();
}
function slug(value) {
  check(typeof value === 'string' && /^[a-z0-9][a-z0-9_.-]{0,62}$/.test(value));
  return value;
}
function timeOf(s) {
  const t = Date.parse(s.lastUpdatedAt || s.updatedAt || s.createdAt);
  return Number.isFinite(t) ? t : 0;
}
function identity(source, origin) {
  return origin.serverId && source.confirmed
    ? key('thread',origin.serverId,origin.profileId,source.confirmed)
    : key('pending',source.id);
}
const emptyNote = {alias:'',favorite:false,archived:false,projectId:'',projectName:''};

class PortalLibrary {
  constructor(root, liveLease, clock=Date.now) {
    this.clock=clock;
    this.lease=liveLease;
    this.current=new Map();
    this.runtime=new Map();
    this.lastPoll=null;
    this.db=new DatabaseSync(join(root,'portal-library.sqlite'));
    this.db.exec(`
      PRAGMA trusted_schema=OFF;
      PRAGMA foreign_keys=ON;
      PRAGMA cache_size=-1024;
      PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS origins(
        id TEXT PRIMARY KEY,hostId TEXT NOT NULL, instanceId TEXT, heartbeat INTEGER,
        serverId TEXT, profileId TEXT, nodeId TEXT, defaultProject TEXT);
      CREATE TABLE IF NOT EXISTS instances(
        origin TEXT NOT NULL REFERENCES origins(id),instanceId TEXT NOT NULL,
        firstSeen INTEGER NOT NULL,heartbeat INTEGER NOT NULL,PRIMARY KEY(origin,instanceId));
      CREATE TABLE IF NOT EXISTS labels(id TEXT PRIMARY KEY, name TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS sources(
        id TEXT PRIMARY KEY,origin TEXT NOT NULL REFERENCES origins(id),sessionId TEXT NOT NULL,
        title TEXT NOT NULL,updated INTEGER NOT NULL,candidate TEXT NOT NULL,confirmed TEXT NOT NULL,
        proof TEXT NOT NULL,reportedBy TEXT NOT NULL, UNIQUE(origin,sessionId));
      CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY, data TEXT NOT NULL, seq INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS version(v INTEGER NOT NULL);
      INSERT INTO version SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM version);
    `);
    this.sql=new Map();
    this.metadata=new MetadataStore(this);
    this.pages=new (require('./catalog-pages').CatalogPages)(this,identity);
  }
  stmt(sql) {
    if (!this.sql.has(sql)) this.sql.set(sql,this.db.prepare(sql));
    return this.sql.get(sql);
  }
  transaction(fn) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result=fn();
      this.db.exec('COMMIT');
      return result;
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  // Only call after successful registration or a lease-validated heartbeat.
  heartbeat(host,instanceId) {
    if (typeof host?.hostId!=='string' || typeof instanceId!=='string' || !instanceId.trim()) return;
    instanceId=instanceId.trim().slice(0,512);
    const id=key('origin',host.hostId,host.codexHome || '');
    const t=this.clock();
    const prev=this.current.get(host.hostId);
    if (!prev || prev.id!==id || prev.instanceId!==instanceId || t-prev.saved>=60000) {
      this.stmt(`INSERT INTO origins(id,hostId,instanceId,heartbeat) VALUES(?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET instanceId=excluded.instanceId,heartbeat=excluded.heartbeat`)
        .run(id,host.hostId,instanceId,t);
      this.stmt(`INSERT INTO instances VALUES(?,?,?,?) ON CONFLICT(origin,instanceId)
        DO UPDATE SET heartbeat=excluded.heartbeat`).run(id,instanceId,t,t);
      // This object identifies a continuous registration, even across a repeated instance ID.
      if (!prev || prev.id!==id || prev.instanceId!==instanceId) {
        this.lastPoll=null;
        this.current.set(host.hostId,{id,instanceId,heartbeat:t,saved:t});
      } else prev.heartbeat=prev.saved=t;
    } else prev.heartbeat=t;
    return id;
  }
  release(hostId) {
    this.lastPoll=null;
    this.current.delete(hostId);
  }
  // Seed historical records only if there is no ambiguity about the home.
  seed(hostId,records) {
    const current=this.current.get(hostId);
    if (!current || this.stmt('SELECT count(*) n FROM origins WHERE hostId=?').get(hostId).n!==1) return;
    this.transaction(()=>{
      for (const s of records) {
        if (s.hostId!==hostId || !s.sessionId) continue;
        const id=key('source',current.id,s.sessionId);
        if (!this.stmt('SELECT 1 FROM sources WHERE id=?').get(id)) this.observe(hostId,s,null,true);
      }
    });
  }
  observe(hostId,s,raw=null,seed=false) {
    const cur=this.current.get(hostId);
    if (!cur || !s || typeof s.sessionId!=='string' || !s.sessionId || s.sessionId.length>512) return;
    this.lastPoll=null;
    const id=key('source',cur.id,s.sessionId);
    const prev=this.stmt('SELECT * FROM sources WHERE id=?').get(id);
    // Upstream also synthesizes nativeThreadId from sessionId. Never infer proof from it.
    const candidate=uuid(raw?.nativeThreadId || s.nativeThreadId) || prev?.candidate || '';
    const proof=raw && ['session_meta','thread.id'].includes(raw.threadEvidence) &&
      uuid(raw.nativeThreadId) && uuid(raw.nativeThreadId)===candidate ? raw.threadEvidence : '';
    const changed=Boolean(prev?.candidate && candidate!==prev.candidate);
    const confirmed=proof ? candidate : changed ? '' : prev?.confirmed || '';
    const evidence=proof || (changed ? '' : prev?.proof || '');
    const reportedBy=seed?'':cur.instanceId;
    const updated=Math.max(prev?.updated || 0,timeOf(s));
    const title=String(s.title || prev?.title || s.sessionId).slice(0,320);
    if (!prev || prev.updated!==updated || prev.title!==title || prev.candidate!==candidate ||
        prev.confirmed!==confirmed || prev.proof!==evidence || prev.reportedBy!==reportedBy) {
      this.stmt(`INSERT INTO sources VALUES(?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET title=excluded.title,updated=excluded.updated,
        candidate=excluded.candidate,confirmed=excluded.confirmed,proof=excluded.proof,reportedBy=excluded.reportedBy`)
        .run(id,cur.id,s.sessionId,title,updated,candidate,confirmed,evidence,reportedBy);
    }
    if (!seed) {
      // Legacy rows never imply a writer from managed state, mtime or agent presence.
      const live=raw?.live===true && s.live===true && s.source==='managed' && !s.readOnly;
      const status=live?'running':'unknown';
      const at=this.clock();
      const last=this.runtime.get(id);
      if(raw || !s.live || last?.registration!==cur){
        this.pages.mark(id);
        this.runtime.set(id,{registration:cur,at,expires:at+60000,status,
          createdAt:Date.parse(s.createdAt)||null,activity:timeOf(s)||null,
          writer:live && typeof raw?.writerActive==='boolean'?raw.writerActive:null});
      }
    }
  }
  labelId(...ids) { return key('label',...ids); }
  name(ids,name) {
    if(ids.length===3 && this.stmt("SELECT name FROM labels WHERE id=?").get(this.labelId(...ids))?.name!==name)this.stmt('INSERT OR IGNORE INTO dirty SELECT sid FROM links WHERE id IN (SELECT id FROM membership WHERE project=?)').run(ids[2]);
    this.stmt('INSERT INTO labels VALUES(?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name')
      .run(this.labelId(...ids),label(name));
  }
  context() {
    const labels=new Map(this.stmt('SELECT * FROM labels').all().map(x=>[x.id,x.name]));
    const name=(...ids)=>labels.get(this.labelId(...ids)) || '';
    const now=this.clock();
    const origins=this.stmt('SELECT o.*,m.origin IS NOT NULL AS metadataOnly FROM origins o LEFT JOIN meta_stream m ON m.origin=o.id ORDER BY o.hostId,o.id').all();
    for (const o of origins) {
      const cur=this.current.get(o.hostId);
      const lease=this.lease(o.hostId);
      const active=cur?.id===o.id && cur?.instanceId===o.instanceId;
      if (active) o.heartbeat=cur.heartbeat;
      o.metadataOnly=Boolean(o.metadataOnly);
      o.online=o.metadataOnly?Boolean(this.metadata.lease(o.id,now)):Boolean(active && lease && lease===o.instanceId);
      o.serverName=name(o.serverId)||o.serverId||'';
      o.profileName=name(o.serverId,o.profileId)||o.profileId||'';
      o.projectName=name(o.serverId,o.profileId,o.defaultProject)||o.defaultProject||'';
    }
    return {origins,name,now,revision:this.stmt('SELECT v FROM version').get().v,expires:Infinity};
  }
  view(ctx=this.context(),group=null) {
    const {origins,name,now,revision}=ctx;
    const byOrigin=new Map(origins.map(o=>[o.id,o]));
    const groups=new Map();
    const where=' WHERE s.id IN (SELECT sid FROM links WHERE id IN (SELECT value FROM json_each(?))) ORDER BY';
    const selected=group?this.stmt(sourceQuery.replace(' ORDER BY',where)).all(group):null;
    const rows=selected||this.stmt(sourceQuery).iterate();
    const keys=selected&&JSON.stringify([...JSON.parse(group),...selected.map(s=>key('pending',s.id))]);
    const notes=new Map((keys?this.stmt('SELECT * FROM notes WHERE id IN (SELECT value FROM json_each(?))').all(keys):
      this.stmt('SELECT * FROM notes').all()).map(n=>[n.id,n]));
    for (const s of rows) {
      const o=byOrigin.get(s.origin);
      const id=identity(s,o);
      const pending=!s.confirmed || !o.serverId;
      const run=this.runtime.get(s.id);
      const src=this.metadata.project(s,o,run && {...run,valid:run.registration===this.current.get(o.hostId)},now);
      if(src.runtimeStatus!=='unknown'){
        Object.defineProperty(src,'until',{value:o.metadataOnly?s.expiresAt:run.expires});
        ctx.expires=Math.min(ctx.expires,src.until);
      }
      if(!o.metadataOnly){
        src.createdAt=run?.createdAt??null;
        src.lastActivityAt=run?.activity??(s.updated||null);
        src.lastObservedAt=run?.at??null;
      }
      if (!groups.has(id)) groups.set(id,{id,pending,title:s.title,updated:s.updated,
        thread:pending?'':s.confirmed, sources:[],note:notes.get(id)});
      const g=groups.get(id);
      g.sources.push(src);
      // Unconfirmed records retain annotations on promotion to a confirmed UUID.
      const old=notes.get(key('pending',s.id));
      if (old && (!g.note || old.seq>g.note.seq)) g.note=old;
    }
    const items=[];
    for (const g of groups.values()) {
      const o=byOrigin.get(g.sources[0].origin);
      const note=g.note ? JSON.parse(g.note.data) : {...emptyNote};
      delete g.note;
      const status=summarize(g.sources);
      const defaults=[...new Set(g.sources.map(s=>s.projectId||byOrigin.get(s.origin).defaultProject).filter(Boolean))];
      const projectId=note.projectId || (defaults.length===1?defaults[0]:'');
      items.push({...g,...note,assignedProject:note.projectId,serverId:o.serverId,profileId:o.profileId,projectId,
        projectName:name(o.serverId,o.profileId,projectId) || note.projectName || projectId,
        projectIds:defaults,
        ...(defaults.length>1 && !note.projectId ? {projectNames:defaults.map(p=>name(o.serverId,o.profileId,p)||p)} : {}),
        ...status,running:status.runtimeStatus==='running', conflict:status.writerConflict});
    }
    return {revision,origins,items};
  }
  // Heartbeats update per-host timestamps without re-sending an unchanged list.
  poll(previous) {
    // Cache only a digest. Check both lease transitions and evidence expiry
    // even when no new event arrives. No catalogue rows are retained here.
    const ctx=this.context();
    const state=key(ctx.revision,ctx.origins.map(o=>[o.id,o.instanceId,o.online,o.defaultProject]));
    const last=this.lastPoll;
    if(last && previous===last.stamp && last.state===state && ctx.now>=last.at && ctx.now<last.expires){
      return {revision:ctx.revision,origins:ctx.origins,stamp:previous};
    }
    const snapshot=this.view(ctx);
    const stamp=key('items',snapshot.revision,snapshot.items);
    this.lastPoll={stamp,state,at:ctx.now,expires:ctx.expires};
    if (previous===stamp) delete snapshot.items;
    return {...snapshot,stamp};
  }
  edit(body) {
    check(body && typeof body==='object' && !Array.isArray(body));
    const ctx=this.pages.sync();
    check(typeof body.id==='string' && /^[0-9a-f]{64}$/.test(body.id));
    return this.transaction(()=>{
      const snapshot=this.view(ctx,JSON.stringify([body.id]));
      check(body.revision===snapshot.revision,409);
      const rev=body.revision+1;
      const origin=snapshot.origins.find(o=>o.id===body.id);
      const item=snapshot.items.find(g=>g.id===body.id);
      const allowed=fields=>check(Object.keys(body).every(k=>['revision','id','action',...fields].includes(k)));
      if (body.action==='bind') {
        allowed(['serverId','profileId','nodeId','projectId','serverName','profileName','projectName']);
        check(origin,404);
        check(!origin.metadataOnly || (origin.nodeId===body.nodeId && origin.defaultProject===body.projectId),403);
        const server=slug(body.serverId),profile=slug(body.profileId),project=slug(body.projectId);
        // Stable IDs are not editable labels. Never silently re-parent a known home.
        check(!origin.serverId || (server===origin.serverId && profile===origin.profileId),409);
        this.name([server],body.serverName);
        this.name([server,profile],body.profileName);
        this.name([server,profile,project],body.projectName);
        this.stmt('UPDATE origins SET serverId=?,profileId=?,nodeId=?,defaultProject=? WHERE id=?')
          .run(server,profile,slug(body.nodeId),project,origin.id);
      } else if (body.action==='confirm') {
        allowed(['uuid']);
        const row=this.stmt('SELECT * FROM sources WHERE id=?').get(body.id);
        check(row && row.candidate && uuid(body.uuid)===row.candidate && !row.confirmed,409);
        this.stmt("UPDATE sources SET confirmed=candidate, proof='owner' WHERE id=?").run(row.id);
      } else {
        check(item,404);
        const n={alias:item.alias,favorite:item.favorite,archived:item.archived,
          projectId:item.assignedProject,projectName:item.assignedProject?item.projectName:''};
        if (body.action==='edit') {
          allowed(['alias','projectId','projectName']);
          n.alias=label(body.alias,true);
          if (body.projectId) {
            check(item.serverId && item.profileId);
            n.projectId=slug(body.projectId);
            n.projectName=label(body.projectName);
            this.name([item.serverId,item.profileId,n.projectId],n.projectName);
          } else { n.projectId=''; n.projectName=''; }
        } else {
          allowed(['value']);
          check(['archived','favorite'].includes(body.action) && typeof body.value==='boolean');
          n[body.action]=body.value;
        }
        this.stmt('INSERT OR REPLACE INTO notes VALUES(?,?,?)').run(item.id,JSON.stringify(n),rev);
      }
      this.stmt('UPDATE version SET v=?').run(rev);
      return {revision:rev};
    });
  }
  close() {
    for (const o of this.current.values()){
      this.stmt('UPDATE origins SET heartbeat=? WHERE id=?').run(o.heartbeat,o.id);
      this.stmt('UPDATE instances SET heartbeat=? WHERE origin=? AND instanceId=?').run(o.heartbeat,o.id,o.instanceId);
    }
    this.db.close();
  }
}
module.exports={PortalLibrary};
