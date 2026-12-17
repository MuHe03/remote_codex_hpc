'use strict';
// Protocol stress only. These extra calls intentionally exceed the real
// Sender's per-source allowance in an isolated network.
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
const {syn}=require('./fixture.cjs');
const {campaign,report,close}=require('./stack.cjs');

const baseline=process.argv[2]==='baseline';
function header(s) {
  const {hostId,nodeId,serverId,profileId}=s.req.source;
  return {version:1,mode:'metadata-only',hostId,nodeId,serverId,profileId,agentInstanceId:randomUUID()};
}
async function test(t) {
  for(const [i,s] of t.subjects.entries()) {
    const b=header(s);
    const send=async op=>(await t.post(s,op,b)).status;
    if(baseline && i===1) {
      assert.equal(await send('register'),403);
      console.log('REPRO prior Gateway denied another valid source after Index used all 300');
      break;
    }
    const quota=baseline?300:s.req.source.requests;
    assert.equal(await send('register'),200);
    for(let j=1;j<quota-1;j++) assert.equal(await send('heartbeat'),200);
    if(i===0) {
      const used=t.used();
      await close(t.gateway);
      await t.startGateway();
      assert.equal(t.used(),used);
    }
    assert.equal(await send('heartbeat'),baseline?200:403);
    assert.equal(await send('release'),baseline?403:200);
    assert.equal(await send('register'),403);
    if(baseline) console.log('REPRO prior Gateway accepted heartbeat 300 and denied release');
    else console.log('PASS',s.host,'reserved last request for release, limit',quota);
  }
  assert.equal(t.used(),300);
}
async function single(t) {
  const [s]=t.subjects;
  await t.send();
  const g=s.open(), quota=require(syn+'/resources.cjs').budget(g);
  try {
    const transport=require(syn+'/transport.cjs').transport(g,quota,new AbortController().signal);
    const b=header(s);
    await transport.post('register',b);
    while(quota.used()<119) await transport.post('heartbeat',b);
    await assert.rejects(transport.post('heartbeat',b),{code:'BUDGET'});
    assert.equal(t.used(),119);
    await transport.post('release',b);
    assert.equal(t.used(),120);
    assert.equal(quota.used(),120);
  } finally {quota.close();}
  assert.equal((await t.send(s,'once',true)).error,'BUDGET');
  assert.equal(s.spent(),120);
  assert.equal(t.calls.length,120);
  console.log('PASS real transport and client budget reserved final release, 120/120 and restart refused');
}
async function main() {
  await campaign({sources:3},test);
  if(!baseline) await campaign({},single);
}
if(require.main===module) main().catch(report);
module.exports={header,single};
