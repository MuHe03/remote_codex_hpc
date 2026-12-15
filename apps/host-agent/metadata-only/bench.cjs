'use strict';
const fs=require('node:fs');
const path=require('node:path');
const {performance}=require('node:perf_hooks');
const {fixture,uuid,row,tag}=require('./fixtures.cjs');
const {configure}=require('./config.cjs');
const {createCollector}=require('./collector.cjs');
const {serializeDryRun}=require('./adapter.cjs');

function measure(f,n) {
  let size=0;
  const index=path.join(f.homes[0],'session_index.jsonl');
  const fd=fs.openSync(index,'wx',0o600);
  try {
    for(let i=1;i<=n;i++) {
      f.write(uuid(i),row(uuid(i),f.project));
      size+=fs.statSync(f.file(uuid(i))).size;
      fs.writeSync(fd,JSON.stringify({id:uuid(i),thread_name:tag,updated_at:'2026-01-03T00:00:00Z'})+'\n');
    }
  } finally { fs.closeSync(fd); }
  size+=fs.statSync(index).size;
  const cfg=configure(f.cfg), scanner=createCollector(cfg);
  function phase(name,expected) {
    const start=performance.now();
    const {records,changed,metrics}=scanner.scan();
    const scanned=performance.now();
    const batch=serializeDryRun(cfg,changed);
    const end=performance.now();
    const peakKiB=process.resourceUsage().maxRSS;
    if(records.length!==n||changed.length!==expected||metrics.errors||metrics.invalidRows||
      metrics.unstable||batch.includes(tag)||batch.includes(f.root)||
      (name==='repeat' && metrics.bytesRead!==0)||(name==='one-change'&&metrics.opened!==1))
      throw new Error();
    const cache=scanner.inspectCache();
    if(cache.includes(tag)||cache.includes(f.root)) throw new Error();
    console.log(JSON.stringify({n,phase:name,fixtureBytes:size,changed:changed.length,
      scanMs:+(scanned-start).toFixed(2),encodeMs:+(end-scanned).toFixed(2),
      peakKiB,outputBytes:Buffer.byteLength(batch),...metrics}));
  }
  phase('initial',n);
  phase('repeat',0);
  f.write(uuid(1),row(uuid(1),f.nested));
  phase('one-change',1);
}
try {
  const n=Number(process.argv[2]);
  if(![1000,5000,10000].includes(n)) throw new Error();
  fixture(f=>measure(f,n));
} catch {
  process.stderr.write('OFFLINE_BENCH_FAILED\n');
  process.exitCode=1;
}
