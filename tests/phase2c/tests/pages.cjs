'use strict';
const {source,guard,assert,policy,reg,first,row,batch,randomUUID,wire}=require('./lab.cjs');
const fs=require('fs'),root=fs.mkdtempSync('/tmp/check-');
guard();
const {PortalLibrary}=require(source+'/apps/relay/portal-library');
let now=Date.now()+5000;
const open=()=>new PortalLibrary(root,()=>null,()=>now);
let lib=open();
const list=(params={},prev)=>lib.pages.request(new URLSearchParams(params),prev);
const tree=(a={})=>list({...a,view:'tree'});
const edit=(id,action,value,extras={})=>lib.edit({action,id,revision:list().revision,...(value==null?extras:{value})});
const p={...policy,projectIds:[...policy.projectIds,'unclassified']};
const call=(op,b,perm=p)=>lib.metadata.ingest(op,b,perm);
call('register',reg);
for(let n=1;n<=3;n++){
 const page=batch(n,100,'full',n===3);
 for(const s of page.sessions){
   if(n===1){delete s.lastActivityAt;delete s.activitySource;}
   else s.lastActivityAt=row.lastActivityAt;
 }
 call('events',page);
}
assert.equal(tree().counts.total,300);
for(const size of [25,50,100])for(const sort of ['recent','oldest']){
 let r,got=[];
 do{
  const params={size,sort,...(r?{cursor:r.next}:{})};
  r=list(params);assert.equal(r.items.length,size);
  got.push(...r.items);
 }while(r.next);
 assert.equal(new Set(got.map(g=>g.id)).size,300);
 assert(got.slice(-100).every(g=>g.lastActivityAt===null));
 const prev=list({size,sort,cursor:r.previous});
 assert.equal(prev.items[0].id,got[300-2*size].id);
}
for(const invalid of [{size:101},{size:0},{cursor:'x'},{sort:'x'},{server:'?'}])assert.throws(()=>list(invalid),e=>e.status===400);
const a=list(),id=a.items[0].id,firstDetail=list({view:'detail',id}).item;
assert.equal(list({q:firstDetail.sources[0].sessionId}).items[0].id,id);
assert.equal(list({node:'other'}).items.length,0);
assert.equal(list({node:'g1',size:100}).items.length,100);
assert.equal(list({tab:'unclassified'}).items.length,tree().counts.unclassified);
assert(list({view:'version'},a.stamp).same);
edit(id,'favorite',true);
assert.throws(()=>list({cursor:a.next}),e=>e.status===409);
edit(id,'archived',true);
edit(id,'edit',null,{projectId:'own',projectName:'Quant Lab',alias:'Custom'});
assert.equal(list({tab:'favorite',q:'quant LAB'}).items[0].id,id);
assert.equal(list({tab:'archived',q:'custom'}).items[0].id,id);
assert.equal(list({tab:'archived',project:'own'}).items[0].id,id);
assert.equal(tree().counts.archived,1);assert.equal(tree({node:'g1'}).counts.all,299);
assert.equal(tree().branches.find(r=>r.project==='own').favorite,1);
for(const sql of ['SELECT id FROM cards WHERE archived=0 ORDER BY t DESC,id LIMIT 51','SELECT id FROM cards WHERE s=? AND p=? ORDER BY t DESC,id LIMIT 51',
'SELECT id FROM membership WHERE project=?','SELECT id FROM cards WHERE favorite=1 ORDER BY t DESC,id LIMIT 51','SELECT sid FROM links WHERE id=?','SELECT id FROM cards WHERE running=1 ORDER BY t DESC,id LIMIT 51','SELECT sid FROM links WHERE expires<=?','SELECT id FROM cards WHERE instr(search,?)>0','SELECT * FROM totals WHERE total>0']){
 const rows=lib.db.prepare('EXPLAIN QUERY PLAN '+sql).all(...Array((sql.match(/\?/g)||[]).length).fill('demo'));
 console.log('PLAN',sql,'=>',rows.map(r=>r.detail).join(', '));
}
const before=list().stamp;now+=30000;call('heartbeat',reg);
assert.notEqual(list().stamp,before);
lib.close();lib=open();
assert.equal(list({tab:'favorite'}).items[0].alias,'Custom');
assert.equal(tree().counts.total,300);
lib.close();
console.log('PASS migration restart, 300 items, sort ties, unknown last, forward/back, filters, version conflicts, counts, search, contact');
