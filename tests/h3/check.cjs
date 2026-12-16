const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict'),os=require('node:os'),cp=require('node:child_process');
const js=fs.readFileSync('apps/host-agent/agent.js','utf8');
const base=fs.mkdtempSync('/tmp/h3-check-');
const entry={};
const approved={RELAY_AGENT_MODE:'observe',RELAY_H3_LAUNCH:'approved-profile',RELAY_SYNC_APPROVED:'true'};
for(const env of [approved,{...approved,RELAY_AGENT_MODE:'other'},{...approved,RELAY_H3_LAUNCH:''}]){
 let imports=0;
 assert.throws(()=>vm.runInNewContext(js,{process:{env},module:entry,require:Object.assign(()=>{imports++},{main:env===approved?{}:entry})}),/H3_SYNC_DISABLED/);
 assert.equal(imports,0);
}
async function test(){
 for(const p of ['empty','work','app'])fs.mkdirSync(base+'/'+p);
 const env={RELAY_AGENT_MODE:'observe',RELAY_H3_LAUNCH:'approved-profile'};
 for(const v of [undefined,'','false','0','invalid','true']){
   const cfg=base+'/agent.env';
   fs.writeFileSync(cfg,['PROJECT_SLUG=test','RELAY_AGENT_MODE=observe','AGENT_BASE='+base+'/agents','WORKDIR='+base+'/work','APP_DIR='+base+'/app','CODEX_HOME='+base+'/empty','PUBLIC_IPV4=192.0.2.1',v===undefined?'':'RELAY_SYNC_APPROVED='+v].join('\n'),{mode:0o600});
   const res=cp.spawnSync('/bin/bash',['hpc/start.sh',cfg],{encoding:'utf8',env:{PATH:process.env.PATH,HOME:base,RELAY_SYNC_APPROVED:'true'}});
   assert.equal(res.status,2);
   assert(res.stderr.includes(v==='true'?'Check PUBLIC_IPV4':'Relay sync disabled'));
   let imports=0;
   const e={...env};if(v!==undefined)e.RELAY_SYNC_APPROVED=v;
   assert.throws(()=>vm.runInNewContext(js,{process:{env:e},module:entry,require:Object.assign(()=>{imports++;throw Error('FIRST_IMPORT')},{main:entry})}),v==='true'?/FIRST_IMPORT/:/H3_SYNC_DISABLED/);
   assert.equal(imports,v==='true'?1:0);
 }
 assert.throws(()=>vm.runInNewContext(js,{module:entry,require:{main:entry},process:{env:{RELAY_SYNC_APPROVED:'true'}}}),/H3_SYNC_DISABLED/);
 const calls=[];
 const ctx={module:entry,require:{main:entry},process:{platform:'linux',env:{...env,RELAY_SYNC_APPROVED:'true'}},HOST_ID:'demo',AGENT_INSTANCE_ID:'demo',HOST_LABEL:'demo',RELAY_URL:'mock',CODEX_HOME:base+'/empty',hostSkillInventory:{snapshot:()=>null},relayObservationGeneration:1,fetchJson:async url=>{calls.push(url.split('/').pop());return {body:{}}}};
 for(const f of ['captureRelayResponseContext','managedAgentRequestHeaders','getCodexRuntime','publicCodexMaintenanceState','getCapabilities','managedAgentProcessMetadata','nowIso','observeRelayResponse'])ctx[f]=()=>({});
 const methods=['registerHost','heartbeat'].map(n=>js.match(new RegExp('async function '+n+'\\(\\) \\{[\\s\\S]*?\\n\\}'))[0]);
 await vm.runInNewContext(js.slice(0,js.indexOf('const fs = require'))+methods.join('\n')+'\n;(async()=>{await registerHost();await heartbeat()})()',ctx);
 assert.deepEqual(calls,['register','heartbeat']); console.log('PASS H3 wrapper, pre-import guard, isolated register/heartbeat mock');
}
test().finally(()=>fs.rmSync(base,{recursive:true,force:true})).catch(()=>{console.error('H3_TEST_FAILED');process.exitCode=1});
