'use strict';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function uuid(v) {return typeof v==='string' && UUID.test(v)? v.toLowerCase():null;}
function iso(v) {
  if(typeof v!=='string' || !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(v)) return null;
  const t=Date.parse(v);
  if(!Number.isFinite(t) || new Date(v.slice(0,10)+'T00:00:00Z').toISOString().slice(0,10)!==v.slice(0,10)) return null;
  const utc=new Date(t).toISOString();
  return utc.length===24?utc:null;
}
function selectId(meta,fallback,filename) {
  const candidates=[uuid(meta),uuid(fallback),uuid(filename)];
  if(new Set(candidates.filter(Boolean)).size>1) return {id:null,evidence:'conflict'};
  const [native,session,file]=candidates;
  if(native) return {id:native,evidence:'session_meta'};
  if(session) return {id:session,evidence:'sessionId'};
  if(file) return {id:file,evidence:'filename'};
  return {id:null,evidence:'unknown'};
}
function fromHeader(row,fileId,binding) {
  const a=iso(row.created), b=iso(row.headerTime);
  // Keep only the resolved alias; raw cwd never enters a cache.
  return {...selectId(row.metaId,row.fallback,fileId),projectId:binding.projectId,volatile:binding.volatile,
    created:a||b, createdSource:a?'meta_timestamp':b?'header_timestamp':'unknown',
    timeConflict:!!(a&&b&&a!==b)};
}
function fromIndex(row) {
  const a=uuid(row.id), b=uuid(row.fallback);
  const conflict=!!(a&&b&&a!==b);
  return {id:conflict?null:a||b,evidence:conflict?'conflict':a||b?'sessionId':'unknown',
    created:iso(row.created),updated:iso(row.updated)};
}
function assemble(cfg,p,ref,entry,index=null) {
  const confirmed=['session_meta','thread.id'].includes(entry.evidence);
  const created=entry.created || index?.created || null;
  const updated=entry.updated || index?.updated || null;
  const backwards=!!(updated && created && updated<created);
  const conflict=!!(entry.timeConflict || backwards || (entry.created && index?.created && entry.created!==index.created));
  return {
    serverId:cfg.serverId,profileId:p.profileId,projectId:entry.projectId??null,
    physicalNodeId:cfg.physicalNodeId,observedNode:cfg.physicalNodeId,hostId:cfg.hostId,
    observationRef:ref, nativeThreadUUID:confirmed?entry.id:null,
    candidateUUID:confirmed?null:entry.id,threadEvidence:entry.evidence,
    createdAt:created,createdSource:entry.created?entry.createdSource:created?'index_created':'unknown',
    lastActivityAt:backwards?null:updated,
    activitySource:backwards||!updated?'unknown':entry.updated?'thread_updated':'index_updated',
    timeConflict:conflict,writerActive:'unknown',runningNode:'unknown',
    runtimeStatus:'unknown',runtimeEvidence:'none'
  };
}
// Only the caller that owns a verified app-server event stream may use this
// separate entry point. It is never dispatched on JSONL or dry-run inputs.
function trustedThreadStarted(cfg,p,ref,notification) {
  const thread=notification?.params?.thread;
  if(notification?.method!=='thread/started' || !uuid(thread?.id) || !cfg.profiles.includes(p))
    throw new Error('INVALID_TRUSTED_EVENT');
  const seconds=n=>Number.isSafeInteger(n)&&n>0&&n<253402300800?new Date(n*1000).toISOString():null;
  return assemble(cfg,p,ref,{id:uuid(thread.id),evidence:'thread.id',projectId:p.projectFor(thread.cwd),
    created:seconds(thread.createdAt),updated:seconds(thread.updatedAt),createdSource:'thread_created'});
}
module.exports={uuid,iso,fromHeader,fromIndex,assemble,trustedThreadStarted};
