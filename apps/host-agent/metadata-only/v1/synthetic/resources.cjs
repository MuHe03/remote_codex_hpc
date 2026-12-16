'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const {DatabaseSync}=require('node:sqlite');
const {plan,root,read,checked,binding,sha,authorized}=require('./approval.cjs');
const {must}=require('../protocol.cjs');
const {assemble}=require('../../model.cjs');
const {row,uuid,tag,day}=require('../../fixtures.cjs');

function generate(run,count){
  const lines=[];
  for(let i=1;i<=count;i++){
    const project=['project-a','project-b','unclassified'][(i-1)%3];
    const entry=row(uuid(i),project);
    lines.push(JSON.stringify({run,entry,privateMarker:tag+'-prompt-reply-tool-skills-'+i}));
  }
  return Buffer.from(lines.join('\n')+'\n');
}
function create(hostId,count){
  const source=plan(hostId);
  count??=source.role==='index'?101:0;
  must(Number.isInteger(count)&&(source.role==='index'?count>=1&&count<=1000:count===0),'COUNT');
  const dir=fs.mkdtempSync('/tmp/synthetic-v1-');
  root(dir);
  const run=crypto.randomUUID(),bytes=generate(run,count);
  const put=(name,value)=>fs.writeFileSync(dir+'/'+name,value,{flag:'wx',mode:0o600});
  fs.mkdirSync(dir+'/'+hostId,{mode:0o700});
  if(count)put('generated.ndjson',bytes);
  put('budget.sqlite','');
  const db=new DatabaseSync(dir+'/budget.sqlite');
  try{
    db.exec('PRAGMA synchronous=FULL; CREATE TABLE quota(id INTEGER PRIMARY KEY CHECK(id=1),run TEXT, grant TEXT, spent INTEGER, deadline INTEGER, started INTEGER)');
    db.prepare('INSERT INTO quota VALUES(1,?,NULL,0,NULL,0)').run(run);
  }finally{db.close();}
  const request={run,source,count,binding:binding(dir,hostId),digest:sha(bytes)};
  put('request.json',JSON.stringify(request,null,2)+'\n');
  return dir;
}
function checkData(dir,run,count,digest){
  const expected=generate(run,count);
  must(sha(expected)===digest&&read(dir,'generated.ndjson',1024*1024).equals(expected),'DATA');
}
function records(g){
  must(authorized(g),'DENIED');
  if(g.role==='node')return null;
  checkData(g.dir,g.run,g.count,g.digest);
  // Only regenerated values reach the model. No supplied file is parsed as history.
  const p=g.policy;
  const profile={profileId:p.profileId,projects:new Set(p.projectIds)};
  const cfg={profiles:[profile],serverId:p.serverId,hostId:p.hostId,physicalNodeId:p.nodeId};
  const records=[];
  for(let i=1;i<=g.count;i++){
    records.push(assemble(cfg,profile,sha(g.run+'/'+i).slice(0,32),
      {id:uuid(i),evidence:'session_meta',projectId:p.projectIds[(i-1)%3],
       created:new Date(day).toISOString(),createdSource:'meta_timestamp'}));
  }
  return {cfg,result:{records,identities:new Map(),metrics:{}}};
}
const mono=()=>Number(process.hrtime.bigint()/1000000n);
function budget(g){
  must(authorized(g)&&binding(g.dir,g.policy.hostId)===g.binding,'BINDING');
  const allowed=new Set(['budget.sqlite','budget.sqlite-journal','generated.ndjson','request.json',
    'approval.json','approval.sig','approver.pub','client.key','client.crt','ca.crt',g.policy.hostId]);
  for(const name of fs.readdirSync(g.dir)){
    must(allowed.has(name),'RESOURCE');
    checked(g.dir,name,name===g.policy.hostId);
  }
  for(const name of fs.readdirSync(g.state)){
    must(['.mutex','.sqlite','.sqlite-journal','.mutex-journal'].some(x=>name===g.policy.hostId+x),'RESOURCE');
    const st=fs.lstatSync(g.state+'/'+name);
    must(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&!(st.mode&0o077),'RESOURCE');
  }
  const db=new DatabaseSync(g.dir+'/budget.sqlite');
  try{
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL; PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE');
    const q=db.prepare('SELECT * FROM quota WHERE id=1').get();
    must(q?.run===g.run&&(!q.grant||q.grant===g.approvalHash)&&q.spent>=0&&q.spent<=g.requests,'BUDGET');
    const deadline=Math.min(q.deadline??Infinity,mono()+g.end-Date.now());
    must(deadline>mono()&&Date.now()>=g.start,'EXPIRED');
    db.prepare('UPDATE quota SET grant=?,deadline=?,started=1 WHERE id=1').run(g.approvalHash,deadline);
    db.exec('COMMIT');
    const left=release=>Date.now()<g.start?0:Math.min(deadline-mono(),g.end-Date.now())-(release?0:Math.min(10000,Math.floor((g.end-g.start)/5)));
    const reserve=action=>{
      const release=action==='release';
      must(Date.now()>=g.start&&left(release)>0,'EXPIRED');
      must(q.spent<g.requests-(release?0:1),'BUDGET');
      must(db.prepare('UPDATE quota SET spent=spent+1 WHERE id=1 AND spent=?').run(q.spent).changes===1,'BUDGET');
      q.spent++;
    };
    return {reserve,left,first:q.started===0,used:()=>q.spent,close:()=>db.close()};
  }catch(e){db.close();throw e;}
}
module.exports={checkData,create,records,budget};
