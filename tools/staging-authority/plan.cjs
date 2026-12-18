'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {isDeepStrictEqual} = require('node:util');
const v1 = '../../apps/host-agent/metadata-only/v1/';
const {plan, target, sha} = require(v1+'synthetic/approval.cjs');
const {api} = require(v1+'protocol.cjs');
const {row, uuid, tag} = require(v1+'../fixtures.cjs');
const vm = require('../../staging/policy.cjs');
const hosts = ['lab-index-01','lab-node-02','lab-node-03'];
const localMode = 'synthetic-selftest-v1';
const remoteMode = 'synthetic-remote-v1';
const hex = x => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x);
const bytes = o => Buffer.from(JSON.stringify(o,null,2)+'\n','utf8');
function check(ok, code) {
  if (!ok) throw new Error(code);
}
function exact(o, names) {
  check(o && typeof o === 'object' && !Array.isArray(o) &&
    isDeepStrictEqual(Object.keys(o).sort(),names.slice().sort()),'FIELDS');
}
function read(dir,name) {
  const file = path.join(dir,name);
  const s = fs.lstatSync(file);
  check(s.isFile() && s.nlink === 1 && s.size > 0 && s.size <= 32768 &&
    fs.realpathSync(file) === file,'UNSAFE_INPUT');
  return fs.readFileSync(file);
}
const json = (dir,name) => api.parse(read(dir,name));

// Rebuild the exact bytes independently, without reading any supplied data file.
// Even the zero-row generator hashes one LF.
function dataHash(run,count) {
  const lines = [];
  for (let i=1;i<=count;i++) {
    const entry = row(uuid(i),plan(hosts[0]).projectIds[(i-1)%3]);
    lines.push(JSON.stringify({run,entry,privateMarker:tag+'-prompt-reply-tool-skills-'+i}));
  }
  return sha(Buffer.from(lines.join('\n')+'\n'));
}
function request(o,host,count) {
  exact(o,['source','count','run','digest','binding']);
  check(isDeepStrictEqual(o.source,plan(host)) && o.count === count,'SOURCE');
  check(typeof o.run === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(o.run),'RUN');
  check(hex(o.binding) && o.digest === dataHash(o.run,count),'DATA_BINDING');
  return o;
}
function windowOK(start,end) {
  check([start,end].every(Number.isSafeInteger) && start > 0 && end > start &&
    end <= 8640000000000000 && end-start <= 1800000 && end > Date.now(),'WINDOW');
}
function load(dir,local,snapshot) {
  dir = fs.realpathSync(dir);
  const cfg = snapshot ? api.parse(snapshot.target) : json(dir,'target.json');
  const defaults = {sessions:101,sources:1};
  const c = {...defaults,...cfg};
  if (local) {
    c.start ??= null;
  }
  if (c.end === undefined) c.end = c.start === null ? null : c.start+600000;
  if (!local && Object.hasOwn(c,'sourcePolicy')) {
    check(['allowlist','dynamic-mtls'].includes(c.sourcePolicy) && Array.isArray(c.egress) &&
      (c.sourcePolicy==='dynamic-mtls')===(c.egress.length===0),'SOURCE_POLICY');
  }
  exact(c,[...(!local && Object.hasOwn(c,'sourcePolicy')?['sourcePolicy']:[]),'id','vip','egress','nic','wg','portalName','portalIP','peers','sources','sessions','start','end']);
  check(typeof c.id==='string' && /^lab-[a-f0-9]{12}$/.test(c.id) &&
    [1,3].includes(c.sources) && Number.isInteger(c.sessions) && c.sessions>0 && c.sessions<=1000,'CAMPAIGN');
  check(typeof c.portalName === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.test$/.test(c.portalName),'DNS');
  check([c.nic,c.wg].every(x=>typeof x==='string' && /^[a-z][a-z0-9_-]{0,14}$/.test(x)) &&
    c.nic!==c.wg && Array.isArray(c.peers) && Array.isArray(c.egress),'INTERFACES');
  if (local) {
    check(c.vip==='127.0.0.1' && c.portalIP==='127.0.0.3' &&
      !c.peers.length && !c.egress.length,'LOCAL_ONLY');
    if (c.start === null) check(c.end===null,'WINDOW');
  }
  if (!local || c.start !== null) windowOK(c.start,c.end);
  const endpoint = {approval:local?localMode:remoteMode,ip:c.vip,host:c.vip,port:local?19443:443};
  target(endpoint,local);
  const names = hosts.slice(0,c.sources);
  const requests = names.map((host,i)=>request(snapshot ? api.parse(snapshot.request) : json(path.join(dir,host),'request.json'),host,i?0:c.sessions));
  for (const key of ['run','binding']) check(new Set(requests.map(r=>r[key])).size===names.length,'DUPLICATE');
  c.requests = requests.reduce((n,r)=>n+r.source.requests,0);
  c.heartbeatSeconds = 30;
  check(c.requests===(c.sources===1?120:300),'BUDGET');
  if (!local) {
    check(new Set(c.egress).size===c.egress.length,'EGRESS');
    for (const ip of c.egress) target({...endpoint,host:ip,ip},false);
    // The four placeholders never leave this schema check.
    vm.checkConfig({...c,linkCA:'a'.repeat(64),uiCA:'b'.repeat(64),
      linkLeaf:'c'.repeat(64),uiLeaf:'d'.repeat(64)});
  }
  return {c,requests,names,endpoint,dir,local};
}
function codeHash() {
  const root = path.resolve(__dirname,'../..');
  const text = fs.readFileSync(path.join(root,'staging/ctl.py'),'utf8');
  const files = /FILES = """([^"]+)"""\.split\(\)/.exec(text)[1].trim().split(/\s+/).sort();
  // Match Python json.dumps(sort_keys=True), including its separators.
  return sha('{'+files.map(f=>JSON.stringify(f)+': '+JSON.stringify(sha(fs.readFileSync(path.join(root,f))))).join(', ')+'}');
}
function vmApproval(c,raw) {
  return {id:c.id,vip:c.vip,units:['relay','portal','gateway'].map(role=>c.id+'-'+role),
    configSha256:sha(raw),codeSha256:codeHash(),expires:c.end,filtersSha256:'<review-on-vm>',
    siteApproved:false,firewallReviewed:false,authorized:false,releaseLocalState:false};
}
module.exports = {request,load,vmApproval,dataHash,windowOK,read,json,check,sha,bytes,hosts,plan,vm,localMode};
