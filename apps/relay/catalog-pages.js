'use strict';
// Connection-local, rebuildable projection. No persistent triggers on r1 tables.
const {createHash,randomUUID}=require('node:crypto');
const digest=v=>createHash('sha256').update(JSON.stringify(v)).digest('hex');
const check=(ok,status=400)=>{if(!ok)throw Object.assign(Error('Invalid catalogue query'),{status});};
const schema=`
 PRAGMA temp_store=MEMORY;
 PRAGMA temp.cache_size=-12288;
 CREATE TEMP TABLE links(sid TEXT PRIMARY KEY,id TEXT,origin TEXT,node TEXT,expires INTEGER) WITHOUT ROWID;
 CREATE INDEX by_group ON links(id);
 CREATE INDEX by_node ON links(node,id);
 CREATE INDEX by_expiry ON links(expires) WHERE expires IS NOT NULL;
 CREATE TEMP TABLE cards(id TEXT PRIMARY KEY,s TEXT,p TEXT,t INTEGER,old INTEGER,
 archived INTEGER,favorite INTEGER,pending INTEGER,running INTEGER,conflict INTEGER,unc INTEGER,search TEXT) WITHOUT ROWID;
 CREATE INDEX recent ON cards(t DESC,id);
 CREATE INDEX oldest ON cards(old,id);
 CREATE INDEX hierarchy ON cards(s,p,t DESC,id);
 CREATE INDEX visible ON cards(archived,t DESC,id);
 CREATE INDEX stars ON cards(favorite,t DESC,id);
 CREATE INDEX active ON cards(running,t DESC,id);
 CREATE TEMP TABLE membership(id TEXT,project TEXT,PRIMARY KEY(id,project)) WITHOUT ROWID;
 CREATE INDEX by_project ON membership(project,id);
 CREATE TEMP TABLE totals(s TEXT,p TEXT,project TEXT,total INTEGER,"all" INTEGER, history INTEGER,
 running INTEGER,favorite INTEGER,archived INTEGER,pending INTEGER,conflict INTEGER,unclassified INTEGER,
 PRIMARY KEY(s,p,project)) WITHOUT ROWID;
 CREATE TEMP TABLE dirty(sid TEXT PRIMARY KEY) WITHOUT ROWID;
 CREATE TEMP TRIGGER touch_insert AFTER INSERT ON sources BEGIN INSERT INTO dirty VALUES(new.id) ON CONFLICT DO NOTHING; END;
 CREATE TEMP TRIGGER touch_change AFTER UPDATE ON sources BEGIN INSERT INTO dirty VALUES(new.id) ON CONFLICT DO NOTHING; END;
 CREATE TEMP TRIGGER touch_bind AFTER UPDATE OF serverId,profileId,nodeId,defaultProject ON origins
 WHEN old.serverId IS NOT new.serverId OR old.profileId IS NOT new.profileId OR old.nodeId IS NOT new.nodeId OR old.defaultProject IS NOT new.defaultProject
 BEGIN INSERT INTO dirty SELECT id FROM sources WHERE origin=new.id ON CONFLICT DO NOTHING; END;
 CREATE TEMP TRIGGER touch_note AFTER INSERT ON notes BEGIN INSERT INTO dirty SELECT sid FROM links WHERE id=new.id ON CONFLICT DO NOTHING; END;
 INSERT INTO dirty SELECT id FROM sources;
`;
const filters={all:'archived=0',history:'running=0 AND archived=0',running:'running=1',favorite:'favorite=1',
 archived:'archived=1',pending:'pending=1',conflict:'conflict=1',unclassified:'unc=1'};
const counts='count(*) total,'+Object.entries(filters).map(([k,v])=>'count(*) FILTER(WHERE '+v+') AS "'+k+'"').join(',');
const subset='SELECT value FROM json_each(?)';
const ids=a=>JSON.stringify([...a]);
class CatalogPages {
 constructor(lib,identity){
  this.lib=lib;
  this.identity=identity;
  this.q=sql=>lib.stmt(sql);
  lib.db.exec(schema);
  this.epoch=randomUUID();
  this.seq=0;
  this.sync();
 }
 mark(id){this.q('INSERT OR IGNORE INTO dirty VALUES(?)').run(id);}
 sync(){
  const ctx=this.lib.context();
  const state=digest(ctx.origins.map(o=>[o.id,o.online,o.instanceId,o.metadataOnly?this.lib.metadata.live.get(o.id)?.stamp:null]));
  const changed=this.state!==state;
  if(changed)this.q('INSERT OR IGNORE INTO dirty SELECT sid FROM links WHERE expires IS NOT NULL').run();
  this.q('INSERT OR IGNORE INTO dirty SELECT sid FROM links WHERE expires<=?').run(ctx.now);
  const dirty=this.q('SELECT 1 FROM dirty LIMIT 1').get();
  if(dirty){
   const refresh=()=>{
    const by=new Map(ctx.origins.map(o=>[o.id,o]));
    while(true){
     const rows=this.q('SELECT * FROM sources WHERE id IN (SELECT sid FROM dirty LIMIT 400)').all();
     if(!rows.length)break;
     const refs=ids(rows.map(r=>r.id));
     const affected=new Set(this.q('SELECT id FROM links WHERE sid IN ('+subset+')').all(refs).map(r=>r.id));
     const entries=rows.map(r=>{
       const o=by.get(r.origin),id=this.identity(r,o);
       affected.add(id);
       return [r.id,id,r.origin,o.nodeId||o.hostId];
     });
     this.q(`INSERT OR REPLACE INTO links SELECT value->>0,value->>1,value->>2,value->>3,NULL FROM json_each(?)`).run(ids(entries));
     this.q('DELETE FROM dirty WHERE sid IN ('+subset+')').run(refs);
     this.rebuild(ctx,affected);
    }
   };
   if(this.lib.db.isTransaction)refresh();else this.lib.transaction(refresh);
  }
  if(dirty||changed||this.revision!==ctx.revision)this.seq++;
  this.revision=ctx.revision;this.state=state;
  ctx.version=this.epoch+'-'+this.seq;
  ctx.contact=digest(ctx.origins.map(o=>o.heartbeat)).slice(0,20);
  return ctx;
 }
 // A group contributes once per level and once per distinct project.
 rollup(group,sign){
  const columns=['total',...Object.keys(filters)];
  const updates=columns.map(k=>'"'+k+'"="'+k+'"+('+sign+')*excluded."'+k+'"').join(',');
  for(const [fields,join] of [['@ @ @',''],['s @ @',''],['s p @',''],['s p project','JOIN membership USING(id)']]){
   const keys=fields.split(' ').map(k=>k==='@'?"'@'":k).join(',');
   const sql='INSERT INTO totals SELECT '+keys+','+counts+' FROM cards c '+join+
     ' WHERE c.id IN ('+subset+') GROUP BY 1,2,3 ON CONFLICT DO UPDATE SET '+updates;
   this.q(sql).run(group);
  }
 }
 rebuild(ctx,set){
  const group=ids(set);
  const {items}=this.lib.view(ctx,group);
  const cards=[],projects=[];
  for(const g of items){
   const keys=g.assignedProject?[g.assignedProject]:g.projectIds.length?g.projectIds:['unclassified'];
   const names=keys.map(k=>ctx.name(g.serverId,g.profileId,k)||k);
   for(const k of keys)projects.push([g.id,k]);
   const terms=[g.id,g.alias,g.thread,...keys,...names];
   for(const s of g.sources){
    terms.push(s.title,s.sessionId,s.candidate);
    if(s.until!=null)this.q('UPDATE links SET expires=? WHERE sid=?').run(s.until,s.id);
   }
   const t=g.lastActivityAt;
   cards.push([g.id,g.serverId||'',g.profileId||'',t??-1,t??Number.MAX_SAFE_INTEGER,+g.archived,+g.favorite,
      +g.pending,+g.running,+g.conflict,+keys.includes('unclassified'),terms.join('\n').toLowerCase()]);
  }
  this.rollup(group,-1);
  this.q('DELETE FROM membership WHERE id IN ('+subset+')').run(group);
  this.q('DELETE FROM cards WHERE id IN ('+subset+')').run(group);
  this.q('INSERT INTO cards SELECT '+Array.from({length:12},(_,i)=>'value->>'+i).join(',')+' FROM json_each(?)').run(ids(cards));
  this.q('INSERT INTO membership SELECT value->>0,value->>1 FROM json_each(?)').run(ids(projects));
  this.rollup(group,1);
 }
 request(params,previous){
  const ctx=this.sync();
  const {revision,version,contact,origins}=ctx;
  const arg=Object.fromEntries(params);
  const {view='list',server,profile,project,node,nodeServer,q='',tab='all',sort='recent',size='50',cursor,anchor,id}=arg;
  check([...params].length===Object.keys(arg).length&&Object.keys(arg).every(k=>['view','server','profile','project','node','nodeServer','q','tab','sort','size','cursor','anchor','id'].includes(k)));
  const stamp=version+'.'+contact;
  if(view==='version')return previous===stamp?{same:true}:{version,contact,stamp,revision,origins};
  const validId=v=>/^[a-f0-9]{64}$/.test(v);
  if(view==='detail'){
   check(validId(id));
   const item=this.lib.view(ctx,ids([id])).items[0];check(item,404);
   return {version,revision,item};
  }
  check(['tree','list'].includes(view)&&['25','50','100'].includes(size)&&['recent','oldest'].includes(sort)&&Object.hasOwn(filters,tab)&&q.length<=256);
  for(const v of [server,profile,project,node,nodeServer])check(v===undefined||/^[a-z0-9_.-]{0,128}$/.test(v));
  const where=[],args=[];
  function add(clause,value){where.push(clause);args.push(value);}
  if(nodeServer!==undefined)add('s=?',nodeServer);
  if(node)add('c.id IN (SELECT id FROM links WHERE node=?)',node);
  if(q.trim())add('instr(search,?)>0',q.trim().toLowerCase());
  const select=()=>where.length?' WHERE '+where.join(' AND '):'';
  if(view==='tree'){
   const get=(fields,join='')=>this.q('SELECT '+fields+counts+' FROM cards c '+join+select()+
      (fields?' GROUP BY '+fields.slice(0,-1):'')).all(...args);
   let branches,totals;
   if(where.length){
     branches=[...get('s,'),...get('s,p,'),...get('s,p,project,','JOIN membership USING(id)')];
     totals=get('')[0];
   }else{
     const rows=this.q("SELECT * FROM totals WHERE total>0 ORDER BY s!='@',p!='@',project!='@'").all();
     branches=rows.filter(r=>r.s!=='@');
     totals=rows.find(r=>r.s==='@')||get('')[0];
     for(const r of rows)for(const k of ['s','p','project'])if(r[k]==='@')delete r[k];
   }
   for(const b of branches)b.name=b.project?ctx.name(b.s,b.p,b.project)||b.project:
     b.p!==undefined?ctx.name(b.s,b.p)||b.p||'未绑定 Profile':ctx.name(b.s)||b.s||'待分类';
   return {version,branches,counts:totals};
  }
  if(server!==undefined)add('s=?',server);
  if(profile!==undefined)add('p=?',profile);
  if(project)add('c.id IN (SELECT id FROM membership WHERE project=?)',project);
  const scope=digest([server,profile,project,node,nodeServer,q,tab,sort,size]);
  const recent=sort==='recent',col=recent?'t':'old',op=recent?'<':'>';
  let edge,back=false,reset=false;
  check(!(anchor&&cursor));
  if(cursor){
   check(cursor.length<=512);
   try{edge=JSON.parse(Buffer.from(cursor,'base64url').toString());}catch{check(false);}
   check(Array.isArray(edge)&&edge.length===5&&edge[1]===scope&&Number.isSafeInteger(edge[2])&&validId(edge[3])&&typeof edge[4]==='boolean');
   check(edge[0]===version,409);
   back=edge[4];
  }
  where.push(filters[tab]);
  if(anchor){
   check(validId(anchor));
   const pos=this.q('SELECT '+col+' k FROM cards c'+select()+' AND id=?').get(...args,anchor);
   if(pos)edge=[version,scope,pos.k,anchor,false];else reset=true;
  }
  const order=(rev)=>col+((recent!==rev)?' DESC':' ASC')+',id '+(rev?'DESC':'ASC');
  const cmp=(rev,inclusive=false)=>'('+col+(rev?(recent?'>':'<'):op)+'? OR ('+col+'=? AND id'+(rev?'<':'>')+(inclusive?'=':'')+'?))';
  const sql='SELECT id,'+col+' k FROM cards c'+select();
  const rows=this.q(sql+(edge?' AND '+cmp(back,!!anchor):'')+' ORDER BY '+order(back)+' LIMIT ?')
    .all(...args,...(edge?[edge[2],edge[2],edge[3]]:[]),+size+1);
  const more=rows.length>+size;
  if(more)rows.pop();
  if(back)rows.reverse();
  const token=(r,b)=>Buffer.from(JSON.stringify([version,scope,r.k,r.id,b])).toString('base64url');
  const hasPrev=rows.length&&(back?more:edge&&(!anchor||this.q(sql+' AND '+cmp(true)+' LIMIT 1').get(...args,edge[2],edge[2],edge[3])));
  const selected=this.lib.view(ctx,ids(rows.map(r=>r.id)));
  const byId=new Map(selected.items.map(g=>[g.id,g]));
  const items=rows.map(({id})=>{
    const g=byId.get(id);
    g.sources=g.sources.map(({origin,sessionId,running})=>({origin,sessionId,running}));
    return g;
  });
  return {items,origins,revision,version,contact,stamp,reset,
    next:rows.length&&(back||more)?token(rows.at(-1),false):null,
    previous:hasPrev?token(rows[0],true):null};
 }
}
module.exports={CatalogPages};
