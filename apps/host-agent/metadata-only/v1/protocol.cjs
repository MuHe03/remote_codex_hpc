'use strict';
const api=require('./contract/metadata-v1.cjs');
const {project}=require('../adapter.cjs');
function fail(code){throw Object.assign(Error(code),{code});}
function must(ok,code='INVALID'){if(!ok)fail(code);}
function common(p,agentInstanceId){
  return {version:1,mode:'metadata-only',hostId:p.hostId,serverId:p.serverId,
    profileId:p.profileId,nodeId:p.nodeId,agentInstanceId};
}
function row(cfg,p,record,sessionId,counters){
  const r=project(cfg,record);
  must(r.profileId===p.profileId&&r.serverId===p.serverId&&r.physicalNodeId===p.nodeId,'IDENTITY_CONFLICT');
  const projectId=r.projectId??'unclassified';
  must(p.projectIds.includes(projectId),'DENIED');
  const out={sessionId,projectId,threadEvidence:r.confirmed?r.threadEvidence:'unknown'};
  if(r.confirmed)out.nativeThreadId=r.nativeThreadUUID;
  if(r.timeConflict)counters.omitted++;
  else {
    const now=Date.now();
    const usable=t=>t&&Date.parse(t)>=0&&Date.parse(t)<=now;
    if(usable(r.createdAt)&&['meta_timestamp','header_timestamp','thread_created'].includes(r.createdSource)){
      out.createdAt=r.createdAt;
      out.createdSource=r.createdSource==='thread_created'?'thread.id':'session_meta';
    }else if(r.createdAt)counters.omitted++;
    if(usable(r.lastActivityAt)&&r.activitySource==='thread_updated'){
      out.lastActivityAt=r.lastActivityAt;out.activitySource='thread.id';
    }else if(r.lastActivityAt)counters.omitted++;
  }
  return out;
}
function encode(action,body,p){
  const raw=Buffer.from(JSON.stringify(body));
  const parsed=api.parse(raw);
  api.validate(action,parsed,p);
  if(action==='events')for(const r of parsed.sessions){
    for(const k of ['writerActive','runtimeStatus','runtimeEvidence','evidenceAt'])must(!Object.hasOwn(r,k));
  }
  return raw;
}
function response(action,status,raw){
  let r;
  try{r=api.reply(action,status,api.parse(raw));}catch{fail('BAD_RESPONSE');}
  if(status!==200)fail(r.code);
  return r;
}
module.exports={api,common,row,encode,response,fail,must};
