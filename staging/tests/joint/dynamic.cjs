'use strict';
// Offline only. Keep the real loopback peer. Model just the unicast route
// response that the private namespace cannot have for a local connection.
const assert=require('node:assert/strict');
const cp=require('node:child_process');
const net=require('node:net');
const tls=require('node:tls');
const {mock}=require('node:test');
const real=cp.execFileSync;
let routeCount=0,wrong=false;
const lookup=mock.method(cp,'execFileSync',(cmd,args,opts)=>{
  if(cmd!=='ip' || args[2]!=='route' || args[3]!=='get') return real(cmd,args,opts);
  assert.deepEqual(args,['-j','-4','route','get',vip,'from',vip]);
  const [actual]=JSON.parse(real(cmd,args,opts));
  assert.equal(actual.dev,'lo');
  assert.equal(actual.dst,vip);
  assert.equal(actual.from,vip);
  routeCount++;
  return JSON.stringify([{...actual,type:'unicast',dev:wrong?'unexpected':actual.dev}]);
});
const {vip}=require('./fixture.cjs');
const {campaign,report,sleep}=require('./stack.cjs');
const {laptop}=require('./laptop.cjs');
const {header}=require('./budget.cjs');
async function authority(t) {
  await laptop(t);
  // Adapt the local fixture only. There is no remote grant or installed policy.
  Object.assign(t.c,{sourcePolicy:'dynamic-mtls',egress:[],nic:'lo'});
}
async function run(t) {
  const g=t.gateway;
  assert.equal(g.maxConnections,6);
  const connect=()=>net.connect({host:vip,port:19443});
  const silent=[];
  let peak=0,accepted=0;
  g.on('connection',()=>accepted++);
  const sample=()=>new Promise((resolve,reject)=>g.getConnections((e,n)=>{
    if(e) return reject(e);
    peak=Math.max(peak,n);resolve(n);
  }));
  // Slow handshakes and finite bursts with no client leaf.
  const start=performance.now();
  for(let i=0;i<10;i++) {
    const sock=connect();
    sock.on('error',()=>{});
    silent.push(new Promise(resolve=>sock.on('close',resolve)));
    sock.resume();
  }
  await sleep(200);
  assert.equal(await sample(),6);
  const timer=setTimeout(()=>{throw Error('timeout');},8500);
  await Promise.all(silent);
  clearTimeout(timer);
  const delay=Math.round(performance.now()-start);
  assert(delay>=3500 && delay<8500);
  const before=process.cpuUsage();
  const baseline=accepted;
  const began=performance.now();
  for(let i=0;i<24;i++) {
    const sock=tls.connect({host:vip,port:19443,ca:t.files('link-ca.crt'),minVersion:'TLSv1.3',
      rejectUnauthorized:true,checkServerIdentity:(_,peer)=>tls.checkServerIdentity(vip,peer)});
    sock.setTimeout(5000,()=>sock.destroy());
    sock.on('error',()=>{});
    sock.resume();
    await new Promise(done=>sock.on('close',done));
  }
  const elapsed=performance.now()-began;
  const cpu=process.cpuUsage(before);
  const admitted=accepted-baseline;
  assert(admitted>0 && admitted<=8+Math.floor(elapsed/250) && admitted<24);
  assert.equal(t.used(),0);assert.equal(routeCount,0);
  assert.equal(t.tls,0);
  console.log('PASS unauthenticated clients, max sockets',peak,'silent close ms',delay,
    'admitted of 24',admitted,'combined process CPU ms',Math.round((cpu.user+cpu.system)/1000),
    'peak RSS KiB',process.resourceUsage().maxRSS,'debits 0');
  await sleep(2200);
  const result=await t.send();
  assert.equal(result.pages,2);
  assert(result.released && t.used()===result.requests && routeCount===result.requests);
  assert.equal(t.db('SELECT count(*) n FROM meta_observation').n,101);
  assert.equal(t.db('SELECT nextSeq FROM meta_stream').nextSeq,3);
  const cookie=await t.login();
  const tree=await t.page('/api/library?view=tree',null,cookie);
  assert.equal(tree.data.counts.total,101);
  assert.equal(tree.data.counts.running,0);
  wrong=true;
  const [s]=t.subjects;
  const denied=await t.post(s,'register',header(s));
  assert.equal(denied.status,403);
  assert.equal(t.used(),result.requests+1);
  assert.equal(routeCount,result.requests+1);
  assert.equal(t.db('SELECT nextSeq FROM meta_stream').nextSeq,3);
  t.retire();
  console.log('PASS dynamic loopback mTLS, actual Sender, 101 records, release and failed simulated return route denied');
}
campaign({sources:1,laptop:true,authority},run).catch(report).finally(()=>lookup.mock.restore());
