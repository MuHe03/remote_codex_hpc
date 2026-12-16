'use strict';
// Synthetic-only. No transport or state import. Only counts leave the process.
const {load}=require('./sandbox.cjs');
const {configure}=require('../config.cjs');
const {createCollector}=require('../collector.cjs');
const {row,must}=require('./protocol.cjs');
const {randomUUID}=require('node:crypto');
try{
  const c=load(process.argv[2],true);
  must(c.role==='index');
  const cfg=configure({serverId:c.policy.serverId,hostSuffix:'catalog',
    profiles:[{profileId:c.policy.profileId,home:c.home,projects:c.projects}]},c.policy.nodeId);
  const result=createCollector(cfg,{strict:true,roots:c.projects.map(r=>r.root),maxFiles:c.maxFiles,maxBytes:c.maxBytes}).scan();
  const counters={omitted:0};
  for(const r of result.records)row(cfg,c.policy,r,randomUUID(),counters);
  const m=result.metrics;
  must(!m.errors&&!m.skipped&&!m.invalidRows&&!m.unstable);
  console.log(JSON.stringify({records:result.records.length,...m,...counters}));
}catch{console.error('DRY_DENIED');process.exitCode=1;}
