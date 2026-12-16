'use strict';
// Offline. This program never reads an Agent home, certificate, or environment value.
const m=require('./metadata-v1.cjs');
const assert=require('node:assert/strict');
const {join}=require('node:path');
const fs=require('node:fs');
const read=name=>fs.readFileSync(join(__dirname,name+'.json'));
const fixture=name=>m.parse(read(name));
const policy=[...m.pins(read('policy')).values()][0];
const clock=Date.parse('2026-12-15T01:00:00.000Z');
const badCases=[
 ['register','codexHome','/synthetic/home'],['heartbeat','cwd','/synthetic/dir'],
 ['register','skillsRevision','synthetic'],['heartbeat','env',{}],
 ['register','capabilities',{anything:true}],['register','version',2],
 ['heartbeat','mode','observe'],['heartbeat','agentInstanceId','path/1'],
 ['register','serverId','different'],['heartbeat','nodeId','different'],
 ['register','hostId','other'],['register','profileId','different'],
 ['events','type','session.transcript'],['events','type','session.discovery.preview'],
 ['events','type','session.state_changed'],['events','type','host.skills.inventory'],
 ['events','messages',[]],['events','event',{}],['events','events',[]],
 ['events','error','synthetic'],['events','sessionId','/any/path'],
 ['row','latestUserMessage','synthetic'],['row','latestAgentMessage','synthetic'],
 ['row','assistantCursor',{observations:[{text:'synthetic'}]}],['row','transcriptPreview',[]],
 ['row','title','synthetic'],['row','cwd','/absolute'],['row','rolloutPath','/a'],
 ['row','apiKey','synthetic'],['row','error',{message:'synthetic'}],
 ['row','projectId','not-allowed'],['row','projectId','/absolute'],
 ['row','nativeThreadId','0191a0bb-2023-7b34-832d-3b1a47ef8470'],
 ['row','threadEvidence','owner'],['row','threadEvidence','session_meta'],
 ['row','writerActive',false],['row','writerActive',true],['row','writerActive',0],
 ['row','runtimeStatus','running'],['row','observedAt','2026-02-31T00:00:00.000Z'],
 ['row','activitySource','mtime'],['row','createdAt','2026-12-15T00:00:00.000Z'],
 ['row','runtimeEvidence','mtime'],['row','sessionId',{nested:{unsafe:true}}],
 ['release','reason','synthetic']
];
function run(){
  for(const name of ['register','heartbeat','full-1','full-2','delta','release']){
    const action=['register','heartbeat','release'].includes(name)?name:'events';
    assert.equal(m.route('POST',m.prefix+action),action);
    const body=fixture(name+'.request');
    if(name==='delta'){
      assert.throws(()=>m.validate(action,body,policy,clock),e=>e.code==='DENIED');
      m.validate(action,body,{...policy,allowRuntime:true},clock);
    }else m.validate(action,body,policy,clock);
    m.reply(action,200,fixture(name+'.response'));
  }
  for(const [where,field,value] of badCases){
    const action=where==='row'?'events':where;
    const body=fixture((action==='events'?'full-1':action)+'.request');
    const target=where==='row'?body.sessions[1]:body;
    target[field]=value;
    assert.throws(()=>m.validate(action,body,policy,clock),undefined,where+' '+field);
  }
  for(const name of ['commands','start','resume','watch','events?x=1','../register','errors']){
    assert.throws(()=>m.route('POST',m.prefix+name));
  }
  assert.throws(()=>m.route('GET',m.prefix+'events'));
  for (const text of ['{"a":1,"a":2}','{"x":[{"x":1,"\\u0078":1}]}','\uFEFF{}','{']) {
    assert.throws(()=>m.parse(Buffer.from(text)));
  }
  assert.throws(()=>m.parse(Buffer.from([0xff])));
  assert.throws(()=>m.reply('register',200,{...fixture('register.response'),capabilities:['observe']}));
  assert.throws(()=>m.reply('heartbeat',200,{...fixture('heartbeat.response'),commands:[]}));
  console.log('PASS 6 request/response pairs, '+badCases.length+' rejected mutations, exact routes, JSON and response checks');
}
if(require.main===module)run();
module.exports={badCases,fixture,policy,clock,run};
