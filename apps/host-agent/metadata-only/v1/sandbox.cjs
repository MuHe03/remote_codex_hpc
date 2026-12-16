'use strict';
const fs=require('node:fs'),path=require('node:path');
const {api,must}=require('./protocol.cjs');
const grants=new WeakSet();
function root(dir){
  must(typeof dir==='string'&&/^\/tmp\/catalog-v1-[a-zA-Z0-9_-]{6,48}$/.test(dir),'DENIED');
  const st=fs.lstatSync(dir);
  must(st.isDirectory()&&st.uid===process.getuid()&&(st.mode&0o077)===0&&fs.realpathSync(dir)===dir,'DENIED');
  return dir;
}
function load(dir,dry=false){
  root(dir);
  function local(name,isDir=false){
    must(typeof name==='string'&&/^[a-zA-Z0-9_.-]+$/.test(name)&&!name.startsWith('.'),'DENIED');
    const file=path.join(dir,name),s=fs.lstatSync(file);
    must(s.uid===process.getuid()&&(isDir?s.isDirectory():s.isFile()&&s.nlink===1),'DENIED');
    return file;
  }
  const o=api.parse(fs.readFileSync(local('test.json')));
  const allowed=['approval','hostId','serverId','profileId','nodeId','projects','role','port','ca','cert','key','history','state','intervalMs','fullMs','heartbeatMs','maxFiles','maxBytes'];
  must(Object.keys(o).every(k=>allowed.includes(k))&&o.approval===(dry?'synthetic-dry-v1':'synthetic-loopback-v1')&&
    ['index','node'].includes(o.role)&&Number.isInteger(o.port)&&o.port>0&&o.port<=65535,'DENIED');
  must(Array.isArray(o.projects)&&o.projects.length>0);
  const ids=o.projects.map(r=>r.id);
  const policy=[...api.pins(Buffer.from(JSON.stringify({[o.hostId]:{mode:'metadata-only',
    fingerprint:dry?'00'.repeat(32):new (require('node:crypto').X509Certificate)(fs.readFileSync(local(o.cert))).fingerprint256,serverId:o.serverId,nodeId:o.nodeId,profileId:o.profileId,
    defaultProject:ids[0],projectIds:ids}}))).values()][0];
  const state=local(o.state,true);
  must(!(fs.statSync(state).mode&0o077));
  const c={policy,role:o.role,dir,port:o.port,state};
  if(!dry){
    c.ca=local(o.ca);c.cert=local(o.cert);c.key=local(o.key);
    must(!(fs.statSync(c.key).mode&0o077));
  }
  for(const [k,v] of Object.entries({intervalMs:600000,fullMs:86400000,heartbeatMs:30000,maxFiles:20000,maxBytes:134217728})){
    c[k]=o[k]??v;must(Number.isSafeInteger(c[k])&&c[k]>0);
  }
  must(c.heartbeatMs>=100&&c.heartbeatMs<=30000&&c.intervalMs>=1000&&c.fullMs>=c.intervalMs);
  if(c.role==='index'){
    c.home=local(o.history,true);
    must(c.home!==state && fs.readFileSync(local('synthetic.marker'),'utf8')==='synthetic-v1\n','DENIED');
    c.projects=o.projects.filter(r=>r.id!=='unclassified').map(r=>({projectId:r.id,root:local(r.directory,true)}));
  }
  Object.freeze(policy.projectIds);
  if(c.projects){c.projects.forEach(Object.freeze);Object.freeze(c.projects);}
  if(!dry)grants.add(c);
  return Object.freeze(c);
}
module.exports={load,root,authorized:c=>grants.has(c)};
