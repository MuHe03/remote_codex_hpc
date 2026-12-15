'use strict';
// A local dry-run projection, not a V1 wire implementation. No passthrough.
const {uuid,iso}=require('./model.cjs');
const {isId}=require('./config.cjs');
function project(cfg,r) {
  const deny=()=>{throw new Error('UNSAFE_METADATA');};
  const p=cfg.profiles.find(x=>x.profileId===r.profileId);
  if(!p || ![r.serverId,r.profileId,r.hostId,r.physicalNodeId].every(isId) ||
     r.serverId!==cfg.serverId || r.hostId!==cfg.hostId ||
     r.physicalNodeId!==cfg.physicalNodeId || r.observedNode!==cfg.physicalNodeId ||
     !(r.projectId===null || isId(r.projectId)&&p.projects.has(r.projectId)) ||
     typeof r.observationRef!=='string'|| !/^[a-f0-9]{32}$/.test(r.observationRef)) deny();
  const evidence=r.threadEvidence;
  if(!['session_meta','thread.id','sessionId','filename','unknown','conflict'].includes(evidence)) deny();
  const confirmed=['session_meta','thread.id'].includes(evidence);
  const candidate=['sessionId','filename'].includes(evidence);
  if(confirmed ? (!r.nativeThreadUUID || uuid(r.nativeThreadUUID)!==r.nativeThreadUUID) : r.nativeThreadUUID!==null) deny();
  if(candidate ? (!r.candidateUUID || uuid(r.candidateUUID)!==r.candidateUUID) : r.candidateUUID!==null) deny();
  const timeOK=(time,source,allowed)=>time===null ? source==='unknown' :
    typeof time==='string' && iso(time)===time && allowed.includes(source);
  if(!timeOK(r.createdAt,r.createdSource,['meta_timestamp','header_timestamp','index_created','thread_created']) ||
     !timeOK(r.lastActivityAt,r.activitySource,['thread_updated','index_updated']) ||
     (r.lastActivityAt&&r.createdAt&&r.lastActivityAt<r.createdAt) ||
     typeof r.timeConflict!=='boolean' || r.writerActive!=='unknown' ||
     r.runningNode!=='unknown' || r.runtimeStatus!=='unknown' || r.runtimeEvidence!=='none') deny();
  return {
    serverId:r.serverId,profileId:r.profileId,projectId:r.projectId,
    physicalNodeId:r.physicalNodeId,observedNode:r.observedNode,hostId:r.hostId,
    observationRef:r.observationRef,nativeThreadUUID:r.nativeThreadUUID,
    candidateUUID:r.candidateUUID,threadEvidence:evidence,confirmed,
    createdAt:r.createdAt,createdSource:r.createdSource,lastActivityAt:r.lastActivityAt,
    activitySource:r.activitySource,timeConflict:r.timeConflict,
    writerActive:'unknown',runningNode:'unknown',runtimeStatus:'unknown',runtimeEvidence:'none'
  };
}
function serializeDryRun(cfg,records) {
  return JSON.stringify({format:'local-dry-run',records:records.map(r=>project(cfg,r))});
}
module.exports={project,serializeDryRun};
