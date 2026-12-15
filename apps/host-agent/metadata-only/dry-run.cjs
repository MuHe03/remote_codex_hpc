'use strict';
// This entry has no network adapter, no production config path and no H3 import.
const {fixture,example}=require('./fixtures.cjs');
const {configure}=require('./config.cjs');
const {createCollector}=require('./collector.cjs');
const {serializeDryRun}=require('./adapter.cjs');
try {
  if(process.argv.length!==2) throw new Error();
  fixture(f=>{
    example(f);
    const cfg=configure(f.cfg);
    const {records,metrics}=createCollector(cfg).scan();
    if(metrics.errors||metrics.unstable||records.length!==4) throw new Error();
    process.stdout.write(serializeDryRun(cfg,records)+'\n');
  });
} catch {
  process.stderr.write('OFFLINE_DRY_RUN_FAILED\n');
  process.exitCode=1;
}
