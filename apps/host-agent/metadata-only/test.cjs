'use strict';
// No assertion dumps: fixture markers, paths and metadata must never be logged.
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {fixture,example,uuid,row,tag,day}=require('./fixtures.cjs');
const {configure}=require('./config.cjs');
const {createCollector}=require('./collector.cjs');
const {serializeDryRun,project}=require('./adapter.cjs');
const {trustedThreadStarted}=require('./model.cjs');
let count=0,stage='setup';
function check(label,ok) {
  stage=label;
  if(!ok) throw new Error('ASSERTION');
  count++;
}
function clean(f,...values) {
  return values.every(v=>[tag,f.root,'/sessions/','rollout-','thread_name','previewText',
    'assistantCursor','transcriptPreview','base_instructions','latestAgentMessage'].every(k=>!v.includes(k)));
}
function rejected(f,fn) {
  try {fn();return false;}
  catch(e){return clean(f,e.message)&&['UNSAFE_METADATA','INVALID_METADATA_CONFIGURATION',
    'INVALID_LOCAL_DIRECTORY','INVALID_TRUSTED_EVENT'].includes(e.message);}
}
function round(f,cfg,scanner) {
  const result=scanner.scan();
  const wire=serializeDryRun(cfg,result.records);
  check('clean snapshot+delta+cache',clean(f,wire,serializeDryRun(cfg,result.changed),scanner.inspectCache(),JSON.stringify(result)));
  check('writer unknown',result.records.every(r=>r.runtimeStatus==='unknown'&&r.runtimeEvidence==='none'&&
    r.runningNode==='unknown'&&r.writerActive==='unknown'));
  return result;
}
function shared(f) {
  example(f);
  const cfg=configure(f.cfg);
  check('real hostname only',cfg.physicalNodeId===os.hostname().split('.')[0].toLowerCase());
  check('reject forged host',rejected(f,()=>configure({...f.cfg,physicalNodeId:'other'})));
  check('reject path as server',rejected(f,()=>configure({...f.cfg,serverId:f.root})));
  // Independent observer caches. Simulated node labels exist only in this
  // test oracle and never override os.hostname or enter a dry-run packet.
  const grouped=new Map(),pending=new Set();
  const observers=Array.from({length:3},()=>createCollector(cfg));
  for(const [slot,observer] of observers.entries()) {
    const {records,changed}=round(f,cfg,observer);
    check('three observers initial',records.length===4&&changed.length===4);
    for(const record of records) {
      const v=project(cfg,record);
      if(v.confirmed){
        const key=JSON.stringify([v.serverId,v.profileId,v.nativeThreadUUID]);
        if(!grouped.has(key)) grouped.set(key,new Set());
        grouped.get(key).add(slot);
      } else pending.add(v.observationRef);
    }
  }
  check('cross-node grouping oracle',grouped.size===2&&[...grouped.values()].every(s=>s.size===3));
  check('pending independent',pending.size===6);
  const scan=()=>round(f,cfg,observers[0]);
  const result=scan();
  check('unchanged',!result.changed.length&&result.metrics.bytesRead===0&&result.metrics.hits===4);
  const r=result.records.find(r=>r.profileId==='default'&&r.nativeThreadUUID);
  check('longest prefix',r.projectId==='nested'&&r.threadEvidence==='session_meta');
  check('same id secondary',result.records.some(v=>v.profileId==='secondary'&&v.nativeThreadUUID===r.nativeThreadUUID&&v.projectId==='research'));
  check('timestamps',r.activitySource==='index_updated'&&r.createdSource==='meta_timestamp');
  check('fake embedded thread.id',result.records.some(v=>v.candidateUUID===uuid(2)&&v.threadEvidence==='filename'&&!v.nativeThreadUUID));
  check('index fallback',result.records.some(v=>v.candidateUUID===uuid(3)&&v.threadEvidence==='sessionId'));
  const enriched={...r,title:tag,previewText:tag,assistantCursor:{observations:[tag]},
    transcriptPreview:[tag],cwd:f.root,skills:[tag],thread:{id:tag},env:{test:tag},toJSON:()=>tag};
  check('fresh projection',serializeDryRun(cfg,[enriched])===serializeDryRun(cfg,[r]));
  for(const field of Object.keys(r)) {
    check('reject invalid scalar '+field,rejected(f,()=>serializeDryRun(cfg,[{...r,[field]:f.root+'/'+tag}])));
  }
  const note={method:'thread/started',params:{thread:{id:uuid(7),cwd:f.project,
    name:tag,createdAt:1735800000,updatedAt:1735810000,turns:[tag]}}};
  const event=trustedThreadStarted(cfg,cfg.profiles[0],r.observationRef,note);
  check('trusted thread event',event.threadEvidence==='thread.id'&&event.nativeThreadUUID===uuid(7)&&
    event.activitySource==='thread_updated'&&clean(f,serializeDryRun(cfg,[event])));
  check('thread event wrong channel',rejected(f,()=>trustedThreadStarted(cfg,cfg.profiles[0],r.observationRef,{...note,method:'other'})));
  f.write(uuid(1),row(uuid(1),f.project));
  const changed=scan();
  check('one file',changed.changed.length===1&&changed.metrics.opened===1&&changed.changed[0].projectId==='research');
  fs.utimesSync(f.file(uuid(1)),new Date(0),new Date(0));
  check('mtime does not mean activity',scan().changed.length===0);
  f.index([{id:uuid(1),updated_at:'2020-01-01T00:00:00Z'}]);
  const backwards=scan();
  check('time conflict',backwards.changed.length===1&&backwards.changed[0].timeConflict&&backwards.changed[0].lastActivityAt===null);
  observers[0].invalidate();
  check('invalidation',scan().changed.length===3);
  f.index([{id:uuid(1),sessionId:uuid(3),updated_at:'2026-02-03T00:00:00Z'}]);
  check('conflicting index quarantined',scan().records.some(v=>v.threadEvidence==='conflict'&&!v.nativeThreadUUID));
  const separate=configure({...f.cfg,serverId:'cluster-b'});
  check('independent server',round(f,separate,createCollector(separate)).records.every(x=>x.serverId==='cluster-b'));
}
function paths(f) {
  const sym=f.project+'/alias',escape=f.project+'/escape';
  fs.symlinkSync(f.nested,sym);
  fs.symlinkSync(f.other,escape);
  const cfg=configure(f.cfg),p=cfg.profiles[0];
  check('directory boundary',p.projectFor(f.other)===null);
  check('symlink within',p.projectFor(sym)==='nested');
  check('symlink escape',p.projectFor(escape)===null);
  check('lexical traversal',p.projectFor(f.project+'/../project')===null);
  check('no cwd',p.projectFor(null)===null&&p.projectFor('relative')===null);
  const aliasHome=f.root+'/otherHome';
  fs.symlinkSync(f.homes[0],aliasHome);
  const dup=structuredClone(f.cfg);dup.profiles[1].home=aliasHome;
  check('reject duplicate home',rejected(f,()=>configure(dup)));
  const bad=structuredClone(f.cfg);bad.profiles[0].projects.push({root:sym,projectId:'wrong'});
  check('canonical ambiguity',rejected(f,()=>configure(bad)));
  f.write(uuid(12),row(uuid(12),sym));
  const observer=createCollector(cfg);
  check('alias initially mapped',round(f,cfg,observer).records[0].projectId==='nested');
  fs.unlinkSync(sym); fs.symlinkSync(f.other,sym);
  const remap=round(f,cfg,observer);
  check('do not cache alias',remap.changed.length===1&&remap.records[0].projectId===null);
  fs.unlinkSync(f.file(uuid(12)));
  const secret=f.root+'/'+tag;
  const marker=secret+'/data';
  fs.writeFileSync(marker,JSON.stringify(row(uuid(5),f.project))+'\n');
  fs.symlinkSync(marker,f.file(uuid(5)));
  fs.linkSync(marker,f.file(uuid(6)));
  fs.symlinkSync(marker,f.homes[0]+'/session_index.jsonl');
  fs.symlinkSync(f.dirs[0],f.homes[0]+'/sessions/2025');
  const result=round(f,cfg,createCollector(cfg));
  check('skip linked input',!result.records.length&&result.metrics.skipped===4&&result.metrics.bytesRead===0);
}
function broken(f) {
  const cfg=configure(f.cfg);
  f.write('unknown','{"type":"session_meta","payload":{}}\n');
  f.write(uuid(2),'{"type":"session_meta","payload":{"id":"'+uuid(2)+'"}}');
  f.write(uuid(3),'{malformed '+tag+'}\n');
  f.write(uuid(4),row(uuid(99),f.project));
  f.write(uuid(5),{...row(uuid(5),f.other),timestamp:'2026-01-01T00:00:00Z'});
  f.write(uuid(6),{sessionId:uuid(6),payload:{thread:{id:uuid(6)}}});
  f.write(uuid(7),'{"type":"session_meta","payload":{"id":"'+uuid(7)+'","id":"'+uuid(7)+'"}}\n');
  f.write(uuid(8),row(uuid(8),f.project,'2026-02-30T01:02:03Z'));
  f.write(uuid(9),'{"type":"session_meta","payload":{"id":"'+uuid(9)+'","blob":"'+'s'.repeat(70000)+'"}}\n');
  f.write(uuid(10),{...row(uuid(10),f.project),nested:{title:tag,items:[false,null,123,'a\\\\b\\"c']}});
  f.write(uuid(11),JSON.stringify(row(uuid(11),f.project))+'\n'+tag.repeat(25000)+'\n');
  f.write(uuid(12),{method:'thread/started',params:{thread:{id:uuid(12)}}});
  const scanner=createCollector(cfg);
  const {records,metrics}=round(f,cfg,scanner);
  check('copied protocol message untrusted',records.some(x=>x.candidateUUID===uuid(12)&&!x.nativeThreadUUID));
  check('missing',records.some(x=>x.threadEvidence==='unknown'&&x.projectId===null));
  check('invalid unconfirmed',metrics.invalidRows===4&&[2,3,7,9].every(i=>records.some(x=>x.candidateUUID===uuid(i)&&!x.nativeThreadUUID)));
  check('id conflict',records.some(x=>x.threadEvidence==='conflict'&&!x.nativeThreadUUID&&!x.candidateUUID));
  check('header time conflict',records.some(x=>x.nativeThreadUUID===uuid(5)&&x.timeConflict&&!x.projectId));
  check('upstream fallback',records.some(x=>x.candidateUUID===uuid(6)&&x.threadEvidence==='sessionId'));
  check('invalid calendar',records.some(x=>x.nativeThreadUUID===uuid(8)&&x.createdAt===null));
  check('nested ignored',records.some(x=>x.nativeThreadUUID===uuid(10)));
  check('bounded header reads',metrics.bytesRead<80000);
  f.write(uuid(2),row(uuid(2),f.project));
  const next=round(f,cfg,scanner);
  check('truncation repaired',next.changed.length===1&&next.changed[0].nativeThreadUUID===uuid(2));
}
try {
  fixture(shared);fixture(paths);fixture(broken);
  console.log('PASS',count,'offline assertions');
} catch {
  process.stderr.write('OFFLINE_TEST_FAILED '+stage+' '+count+'\n');
  process.exitCode=1;
}
