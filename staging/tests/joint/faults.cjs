'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const {randomUUID}=require('node:crypto');
const {campaign,close,sleep,report}=require('./stack.cjs');
const {syn,vip,ui,der}=require('./fixture.cjs');
const {header}=require('./budget.cjs');
const approval=require(syn+'/approval.cjs');
const {policies,serverTLS}=require('../../policy.cjs');

async function negative(t) {
  const [s]=t.subjects;
  const raw=s.read('approval.json');
  s.save('approval.json',Buffer.concat([raw,Buffer.from('\n')]));
  assert.throws(s.open,{code:'SIGNATURE'});
  s.sign();
  s.save('approval.sig',Buffer.alloc(64));
  assert.throws(s.open,{code:'SIGNATURE'});
  s.sign();
  s.save('approver.pub',Buffer.concat([s.read('approver.pub'),Buffer.from('\n')]));
  assert.throws(s.open,{code:'ANCHOR'});
  s.save('approver.pub',s.read('approver.pub').subarray(0,-1));
  function reject(change,code) {
    s.sign(change);
    assert.throws(s.open,{code});
  }
  reject({host:ui},'HOST');
  reject({host:ui,ip:ui},'TARGET');
  reject({start:Date.now()-5000,end:Date.now()-10},'EXPIRED');
  reject({end:s.grant.start+1800001},'EXPIRED');
  reject({source:{...s.req.source,projectIds:['wrong-project']}},'PLAN');
  reject({clientSha256:t.c.linkLeaf},'CERT');
  reject({caSha256:t.c.uiCA},'CERT');
  const ca=s.read('ca.crt');
  s.save('ca.crt',t.files('ui-ca.crt'));
  reject({caSha256:t.c.uiCA},'CERT');
  s.save('ca.crt',ca);
  t.issue('wrong','link-ca','other','clientAuth');
  t.issue('eku','link-ca',s.host,'serverAuth');
  t.issue('multi','link-ca','gateway','serverAuth','IP:'+vip+',IP:'+ui);
  const original=s.read('client.crt');
  for(const name of ['wrong','eku']) {
    const other=t.files(name+'.crt');
    s.save('client.crt',other);
    reject({clientSha256:der(other)},'CERT');
    const c={...t.c,clients:{[s.host]:der(other)}};
    assert.throws(()=>policies(c,k=>k===s.host+'.crt'?other:t.files(k)));
  }
  s.save('client.crt',original);
  assert.throws(()=>serverTLS({...t.c,linkLeaf:der(t.files('multi.crt'))},n=>t.files(n.replace('gateway','multi'))));
  assert.throws(()=>serverTLS({...t.c,portalName:'wrong.test'},t.files,true));
  assert.throws(()=>serverTLS({...t.c,linkLeaf:s.grant.serverSpkiSha256},t.files));
  s.sign({serverSpkiSha256:t.c.linkLeaf});
  const failure=await t.send(s,'once',true);
  assert.equal(failure.code,1);
  assert.equal(s.spent(),1);
  assert.equal(t.used(),0);
  assert.equal(t.calls.length,0);
  s.sign();
  assert.equal((await t.send(s,'once',true)).error,'BUDGET');
  assert.equal(s.spent(),1);
  console.log('PASS signatures, anchors, identity, CA, SAN, EKU, time, mapping, SPKI vs DER, grant replacement. TLS failure 1 attempt / 0 debits');
}
async function crash(t,kill) {
  const [s]=t.subjects;
  let before;
  const time=()=>t.db('SELECT sum(lastObservedAt) total FROM meta_observation').total;
  t.drop=()=>{
    before=time();
    assert.equal(t.db('SELECT count(*) n FROM sources').n,100);
    assert.equal(t.db('SELECT nextSeq FROM meta_stream').nextSeq,2);
    if(kill) t.last.kill('SIGKILL');
  };
  let result=await t.send(s,'once',kill);
  if(kill) {
    assert.equal(result.signal,'SIGKILL');
    assert.equal(s.spent(),3);
    assert.equal(s.local('SELECT count(*) n FROM pending').n,101);
    await close(t.gateway);
    await close(t.relay);
    await t.startRelay();
    await t.startGateway();
    assert.equal(t.used(),3);
    result=await t.send();
  }
  const events=t.calls.filter(x=>x.op==='events');
  assert.equal(events.length,3);
  assert.equal(result.duplicates,1);
  assert(events[1].reply.duplicate);
  const [{agentInstanceId:first,...a},{agentInstanceId:second,...b}]=events.map(x=>x.body);
  assert.deepEqual(a,b);
  assert.equal(first!==second,kill);
  assert.equal(time()-Date.parse(events[2].body.sessions[0].observedAt),before);
  assert.equal(t.db('SELECT count(*) n FROM sources').n,101);
  assert.equal(s.local('SELECT count(*) n FROM committed').n,101);
  assert.equal(t.db('SELECT nextSeq FROM meta_stream').nextSeq,3);
  assert.equal(JSON.parse(s.local("SELECT value FROM kv WHERE name='progress'").value).nextSeq,3);
  assert.equal(t.used(),s.spent());
  const spent=s.spent();
  const state=s.dir+'/'+s.host+'/'+s.host+'.sqlite';
  fs.unlinkSync(state);
  assert.equal((await t.send(s,'once',true)).code,1);
  assert.equal(s.spent(),spent);
  fs.unlinkSync(s.dir+'/budget.sqlite');
  assert.equal((await t.send(s,'once',true)).code,1);
  assert.equal(t.used(),spent);
  const {gateway,relay}=require('../../servers.cjs');
  await close(t.gateway);
  await close(t.relay);
  fs.unlinkSync(t.dir+'/counter/budget.sqlite');
  fs.unlinkSync(t.dir+'/catalog/portal-library.sqlite');
  assert.throws(()=>gateway(t.c,t.files,t.dir+'/counter',18787));
  assert.throws(()=>relay(t.c,t.files,t.dir+'/catalog'));
  assert(!fs.existsSync(t.dir+'/counter/budget.sqlite'));
  assert(!fs.existsSync(t.dir+'/catalog/portal-library.sqlite'));
  console.log('PASS committed ACK loss, duplicate replay, observed timestamp, state loss denied, kill',kill,'attempts/debits',spent);
}
async function denied(t) {
  const [index,node]=t.subjects;
  await t.send();
  const b=header(node);
  const page=t.calls.find(x=>x.op==='events').body;
  const post=async(s,op,body,status,host=vip)=>assert.equal((await t.post(s,op,body,host)).status,status);
  await post(node,'register',b,403,ui);
  await post(node,'register',b,200);
  await post(node,'events',{...page,...b},403);
  await post(node,'events',{...page,...b,sessions:[],final:true},403);
  await post(node,'release',b,200);
  const src=header(index);
  await post(index,'register',src,200);
  const extra={...page,...src,seq:3,scanId:randomUUID(),batchId:randomUUID(),sync:'delta',final:true,
    sessions:[{...page.sessions[0],sessionId:randomUUID()}]};
  await post(index,'events',extra,403);
  extra.sessions[0].projectId='foreign';
  await post(index,'events',extra,403);
  await post(index,'release',src,200);
  assert.equal(t.db('SELECT count(*) n FROM sources').n,101);
  assert.equal(t.db("SELECT nextSeq FROM meta_stream WHERE hostId='lab-index-01'").nextSeq,3);
  console.log('PASS wrong HTTP Host, Node history and empty full, session overflow, foreign project denied, debits',t.used());
}
async function margin(t) {
  const result=await t.send(t.subjects[0],'hold');
  const left=t.c.end-t.calls.at(-1).time;
  assert(result.released && left>0 && left<5000);
  const count=t.calls.length;
  await sleep(Math.max(1,t.c.end-Date.now()+30));
  assert.equal(t.calls.length,count);
  const s=t.subjects[0];
  const r=await t.post(s,'register',header(s));
  assert.equal(r.status,403);
  assert.equal(t.used(),5);
  assert.throws(s.open,{code:'EXPIRED'});
  console.log('PASS Sender automatic release margin ms',left,'expired synchronization denied');
}
async function main() {
  await campaign({},negative);
  await campaign({},t=>crash(t,false));
  await campaign({},t=>crash(t,true));
  await campaign({sources:3},denied);
  await campaign({ttl:14000},margin);
}
if(require.main===module) main().catch(report);
module.exports={crash};
