'use strict';
// Dependency-free wire contract. Only allow-list scalar IDs, times and enumerations.
const {isIPv4}=require('node:net');
const {createHmac}=require('node:crypto');
const prefix='/api/agent/metadata/v1/';
const routes=['register','heartbeat','events','release'];
const limits=Object.freeze({leaseMs:90000,evidenceMs:60000,maxSessions:100,maxBytes:262144});
const codes={INVALID:400,MEDIA:415,DENIED:403,REGISTER_REQUIRED:409,INSTANCE_BUSY:409,
  OUT_OF_ORDER:409,BATCH_CONFLICT:409,IDENTITY_CONFLICT:409,TOO_LARGE:413,PROTOCOL:422,UNAVAILABLE:503};
class Refusal extends Error {
  constructor(code){super(code);this.code=code;this.status=codes[code];}
}
function check(ok,code='INVALID'){ if(!ok) throw new Refusal(code); }
function failure(e){
  const code=e instanceof Refusal ? e.code : 'UNAVAILABLE';
  return [codes[code],{ok:false,code}];
}
const base={ok:true,version:1,mode:'metadata-only'};
const capability='metadata.discovery.v1';
function route(method,target){
  check(method==='POST' && routes.some(v=>target===prefix+v),'DENIED');
  return target.slice(prefix.length);
}
function object(v){return v!==null && typeof v==='object' && !Array.isArray(v);}
function exact(o,fields){
  check(object(o)&&Object.keys(o).every(k=>fields.includes(k)));
}
const text=(v,re)=>typeof v==='string' && re.test(v);
const slug=v=>text(v,/^[a-z0-9][a-z0-9_.-]{0,62}$/);
const host=v=>text(v,/^[a-z][a-z0-9-]{0,61}$/);
const uuid=v=>text(v,/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/);
const id=v=>uuid(v)&&v[14]==='4';
const counter=v=>Number.isInteger(v)&&v>0&&v<=2147483647;
function time(v){
  check(text(v,/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/));
  const t=Date.parse(v);
  check(t>=0 && new Date(t).toISOString()===v);
  return t;
}
function parse(bytes){
  check(bytes.length<=limits.maxBytes,'TOO_LARGE');
  let raw,result;
  try {
    raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
    result=JSON.parse(raw);
  } catch {throw new Refusal('INVALID');}
  // JSON.parse checks the grammar; scan keys before accepting its last-value-wins mapping.
  const stack=[];
  for (const match of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]]/g)){
    const s=match[0];
    if(s==='{'||s==='['){check(stack.length<6);stack.push(new Set());}
    else if(s==='}'||s===']')stack.pop();
    else {
      let i=match.index+s.length;
      while(/\s/.test(raw[i]||''))i++;
      if(raw[i]!==':')continue;
      const k=JSON.parse(s), keys=stack.at(-1);
      check(keys&&!keys.has(k));keys.add(k);
    }
  }
  return result;
}
function pins(raw){
  const map=new Map(), hosts=parse(Buffer.from(raw));
  check(object(hosts));
  for(const [hostId,p] of Object.entries(hosts)){
    check(host(hostId));
    const legacy=typeof p==='string';
    if(!legacy){
      exact(p,['mode','fingerprint','serverId','profileId','nodeId','projectIds','defaultProject','allowRuntime','nodeOnly']);
      for(const k of ['allowRuntime','nodeOnly'])check(p[k]===undefined||typeof p[k]==='boolean');
      check(!(p.nodeOnly&&p.allowRuntime));
      check(p.mode===base.mode && [p.serverId,p.profileId,p.nodeId].every(slug));
      check(Array.isArray(p.projectIds)&&p.projectIds.length>0&&p.projectIds.length<=128 &&
        p.projectIds.every(slug)&&new Set(p.projectIds).size===p.projectIds.length&&p.projectIds.includes(p.defaultProject));
    }
    const input=legacy?p:p.fingerprint;
    check(text(input,/^(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})$/));
    const fp=input.replaceAll(':','').toLowerCase();
    check(!map.has(fp));
    map.set(fp,legacy?hostId:Object.freeze({...p,hostId,fingerprint:fp}));
  }
  check(map.size);
  return map;
}
const common=['version','mode','hostId','serverId','profileId','nodeId','agentInstanceId'];
const event=['type','seq','batchId','scanId','sync','page','final','sessions'];
const fields=['sessionId','projectId','observedAt','threadEvidence','nativeThreadId',
  'createdAt','createdSource','lastActivityAt','activitySource','runtimeStatus','runtimeEvidence','evidenceAt','writerActive'];
function row(s,p,now){
  exact(s,fields);
  check(id(s.sessionId)&&slug(s.projectId));
  check(p.projectIds.includes(s.projectId),'DENIED');
  const t=time(s.observedAt);
  check(t<=now+5000);
  const ev=s.threadEvidence===undefined?'unknown':s.threadEvidence;
  check(ev==='unknown'?s.nativeThreadId==null:
    ['session_meta','thread.id'].includes(ev)&&uuid(s.nativeThreadId));
  function pair(stamp,source,allowed){
    if(stamp==null){check(source==null);return null;}
    const at=time(stamp);check(at<=t&&allowed.includes(source));return at;
  }
  const created=pair(s.createdAt,s.createdSource,['session_meta','thread.id']);
  const activity=pair(s.lastActivityAt,s.activitySource,['event','thread.id','mtime']);
  check(created==null||activity==null||created<=activity);
  const evidence=pair(s.evidenceAt,s.runtimeEvidence,['local_runner']);
  const status=s.runtimeStatus===undefined?'unknown':s.runtimeStatus;
  check(s.writerActive==null||typeof s.writerActive==='boolean');
  check(p.allowRuntime===true || (status==='unknown'&&s.writerActive==null&&evidence===null),'DENIED');
  check(status==='unknown'?evidence===null&&s.writerActive==null:
    ['running','stopped'].includes(status)&&evidence!==null&&(s.writerActive!==true||status==='running'));
}
function validate(action,b,p,now=Date.now()){
  check(routes.includes(action)&&p?.mode===base.mode,'DENIED');
  check(object(b)&&b.mode===base.mode&&b.version===1,'PROTOCOL');
  exact(b,action==='events'?[...common,...event]:common);
  check(id(b.agentInstanceId));
  for (const k of ['hostId','serverId','profileId','nodeId']) check(b[k]===p[k],'DENIED');
  if(action==='events'){
    check(!p.nodeOnly,'DENIED');
    check(b.type==='session.discovery','DENIED');
    check(counter(b.seq)&&counter(b.page)&&id(b.batchId)&&id(b.scanId));
    check(['full','delta'].includes(b.sync)&&typeof b.final==='boolean');
    check(Array.isArray(b.sessions)&&(b.final||b.sessions.length));
    check(b.sessions.length<=limits.maxSessions,'TOO_LARGE');
    const seen=new Set();
    for(const s of b.sessions){
      row(s,p,now);check(!seen.has(s.sessionId),'BATCH_CONFLICT');seen.add(s.sessionId);
    }
  }
  return b;
}
function headers(req,internal=false){
  const h=req.headers;
  const keys=['host','content-type','content-length','connection'];
  if(internal)keys.push('x-metadata-pin','x-metadata-proof');
  const seen=new Set();
  for(let i=0;i<req.rawHeaders.length;i+=2){
    const k=req.rawHeaders[i].toLowerCase();
    check(keys.includes(k)&&!seen.has(k),'DENIED');seen.add(k);
  }
  check(typeof h.host==='string' && isIPv4(h.host.replace(internal?/:\d+$/:/:443$/,'')));
  check(h.connection===undefined||/^(?:close|keep-alive)$/i.test(h.connection));
  check(h['content-type']==='application/json','MEDIA');
  check(text(h['content-length'],/^[1-9][0-9]*$/));
  check(Number(h['content-length'])<=limits.maxBytes,'TOO_LARGE');
}
async function read(req){
  const chunks=[];let total=0;
  for await(const c of req){total+=c.length;check(total<=limits.maxBytes,'TOO_LARGE');chunks.push(c);}
  check(total===Number(req.headers['content-length']));
  return Buffer.concat(chunks);
}
// Server-side only. A scoped proof is not a browser or legacy Agent credential.
function proof(secret,fp,target,bytes){
  return createHmac('sha256',secret).update('metadata-v1\n'+fp+'\n'+target+'\n').update(bytes).digest('hex');
}
function reply(action,status,r){
  check(object(r),'UNAVAILABLE');
  if(status!==200){
    exact(r,['ok','code']);
    check(r.ok===false&&typeof r.code==='string'&&Object.hasOwn(codes,r.code)&&codes[r.code]===status,'UNAVAILABLE');
    return r;
  }
  const extra=action==='register'?['capabilities',...Object.keys(limits)]:action==='events'?['ackSeq','duplicate']:[];
  const progress=action==='release'?['released']:['nextSeq','openScan','fullComplete'];
  exact(r,[...Object.keys(base),...extra,...progress]);
  check(r.ok===true&&r.version===1&&r.mode===base.mode,'PROTOCOL');
  if(action==='release'){check(r.released===true);return r;}
  if(action==='register'){
    check(Array.isArray(r.capabilities)&&r.capabilities.length===1&&r.capabilities[0]===capability,'PROTOCOL');
    for(const [k,v] of Object.entries(limits))check(r[k]===v,'PROTOCOL');
  }
  if(action==='events')check(counter(r.ackSeq)&&typeof r.duplicate==='boolean'&&r.ackSeq<r.nextSeq);
  check(Number.isSafeInteger(r.nextSeq)&&r.nextSeq>0&&r.nextSeq<=2147483648&&typeof r.fullComplete==='boolean');
  if(r.openScan!==null){
    const o=r.openScan;exact(o,['scanId','sync','nextPage']);
    check(id(o.scanId)&&['full','delta'].includes(o.sync)&&counter(o.nextPage));
  }
  return r;
}
module.exports={prefix,limits,capability,base,routes,check,route,failure,pins,parse,validate,headers,read,proof,reply};
