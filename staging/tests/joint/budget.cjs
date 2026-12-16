'use strict';
// Protocol stress only. These extra calls intentionally exceed the real
// Sender's per-source allowance in an isolated network.
const assert=require('node:assert/strict');
const {randomUUID}=require('node:crypto');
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
if(require.main===module) campaign({sources:3},test).catch(report);
module.exports={header};
