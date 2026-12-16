'use strict';
const assert=require('node:assert/strict');
const {campaign,report,sleep,close}=require('./stack.cjs');
const {cli,hosts}=require('./fixture.cjs');

async function single(t) {
  const [s]=t.subjects;
  const refused=cli('once',s.dir,s.anchor);
  assert.equal(refused.status,1);
  assert.equal(refused.stderr.trim(),'TARGET');
  assert.equal(s.spent(),0);
  let beats=0;
  t.tick=()=>{if(++beats===2) setTimeout(()=>t.last.kill('SIGTERM'),300);};
  const result=await t.send(s,'hold');
  t.tick=null;
  assert.deepEqual(result,{pages:2,duplicates:0,released:true,requests:6});
  const calls=t.calls;
  assert.deepEqual(calls.map(x=>x.op),['register','heartbeat','events','events','heartbeat','release']);
  assert(calls.every(x=>x.status===200));
  assert.equal(new Set(calls.map(x=>x.socket)).size,6);
  const gap=calls[4].time-calls[1].time;
  assert(gap>=29900 && gap<40000);
  assert.deepEqual(calls.slice(2,4).map(x=>[x.body.sessions.length,x.reply.ackSeq]),[[100,1],[1,2]]);
  assert.equal(calls[2].reply.openScan.nextPage,2);
  assert.equal(calls[3].reply.openScan,null);
  assert.equal(calls[3].reply.fullComplete,true);
  assert.equal(s.spent(),6);assert.equal(t.used(),6);
  assert.equal(s.local('SELECT count(*) n FROM committed').n,101);
  assert.equal(t.db('SELECT count(*) n FROM meta_observation').n,101);
  assert.equal(t.db('SELECT nextSeq FROM meta_stream').nextSeq,3);
  const peer=t.c.peers[1], cookie=await t.login(), other=await t.login(peer);
  assert(cookie!==other);
  assert.equal((await t.page('/api/library',null,cookie,peer)).status,401);
  const first=await t.page('/api/library',null,cookie);
  assert.equal(first.data.items.length,50);
  assert.equal(first.data.origins[0].online,false);
  const tree=await t.page('/api/library?view=tree',null,cookie);
  assert.equal(tree.data.counts.total,101);
  assert.equal(tree.data.counts.running,0);
  const id=first.data.items[0].id;
  const changed=await t.page('/api/library',{id,revision:first.data.revision,action:'edit',alias:'Synthetic label',
    projectId:'project-a',projectName:'Project A'},cookie);
  assert.equal(changed.status,200);
  const marked=async()=>{
    const item=(await t.page('/api/library',null,other,peer)).data.items.find(x=>x.id===id);
    assert.equal(item.alias,'Synthetic label');
    assert.equal(item.assignedProject,'project-a');
  };
  await marked();
  console.log('PASS full 100+1, SQLite/Portal 101, ACK 1/2, TLS sessions',t.tls,'attempts/debits 6/6, heartbeat ms',gap);
  await close(t.gateway);
  await close(t.relay);
  await t.startRelay();
  await t.startGateway();
  assert.equal(t.used(),6);
  await marked();
  const again=await t.send();
  assert.deepEqual(again,{pages:0,duplicates:0,released:true,requests:9});
  assert.equal(t.used(),9);
  assert.equal(s.spent(),9);
  assert.equal(t.db('SELECT count(*) n FROM meta_batch').n,2);
  assert.equal(calls.length,9);
  const last=t.last;
  assert.equal(last.exitCode,0);
  const exited=Date.now();
  console.log('PASS remote CLI refused selftest, second device annotations, Gateway and Relay restart, no repeat full, cumulative 9/9');
  if(process.env.BROWSER) await require('./browser.cjs')(t);
  await sleep(Math.max(0,exited+31000-Date.now()));
  assert.equal(calls.length,9);
  console.log('PASS no post-exit heartbeat over another 31 seconds');
}
async function three(t) {
  const start=performance.now();
  for(const s of t.subjects) await t.send(s);
  const elapsed=performance.now()-start;
  assert.equal(t.used(),11);
  assert.deepEqual(t.subjects.map(s=>s.spent()),[5,3,3]);
  for(const host of hosts.slice(1)) assert.deepEqual(t.calls.filter(x=>x.host===host).map(x=>x.op),
    ['register','heartbeat','release']);
  assert.equal(t.tls,11);
  assert.equal(new Set(t.calls.map(x=>x.socket)).size,11);
  assert.equal(t.db('SELECT count(*) n FROM meta_observation').n,101);
  const ms=t.handshakes.sort((a,b)=>a-b);
  assert(ms.every(Number.isFinite));
  console.log('TLS accepted socket to handshake ms, median/max',ms[5].toFixed(2),ms.at(-1).toFixed(2));
  console.log('PASS three sources 5+3+3, 11/11 attempts/debits, fresh TLS connections',t.tls,'wall ms',Math.round(elapsed));
}
async function main() {
  const which=process.argv[2]||'all';
  if(which==='single'||which==='all') await campaign({sources:1},single);
  if(which==='three'||which==='all') await campaign({sources:3},three);
}
if(require.main===module) main().catch(report);
module.exports={single,three};
