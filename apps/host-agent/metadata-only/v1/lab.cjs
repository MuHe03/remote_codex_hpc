'use strict';
const fs=require('node:fs'),https=require('node:https'),assert=require('node:assert/strict');
const {execFileSync}=require('node:child_process');
const {row,uuid,tag}=require('../fixtures.cjs');
const {api}=require('./protocol.cjs');
const {load}=require('./sandbox.cjs');
const {state}=require('./state.cjs');
const example={approval:'synthetic-loopback-v1',hostId:'demo-g1-home',serverId:'demo',
  profileId:'home',nodeId:'g1',projects:[{id:'analysis',directory:'project'},{id:'nested',directory:'nested'},
  {id:'unclassified'}],role:'index',port:9443,ca:'ca.crt',cert:'client.crt',key:'client.key',history:'history',state:'state'};
function generate(n,opts={},ip='127.0.0.1'){
  process.umask(0o077);
  const dir=fs.mkdtempSync('/tmp/catalog-v1-');
  const o={...example,...opts};
  const save=()=>fs.writeFileSync(dir+'/test.json',JSON.stringify(o,null,2)+'\n');
  const openssl=args=>execFileSync('openssl',args,{cwd:dir,stdio:'ignore'});
  const key=['-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes'];
  const file=i=>dir+'/history/sessions/rollout-'+uuid(i)+'.jsonl';
  const write=(i,project='project',id=uuid(i))=>{
    const r=row(id,dir+'/'+project);
    fs.writeFileSync(file(i),[r,{prompt:tag,assistant:tag,tool:tag,skills:tag,preview:tag,source:tag}].map(x=>JSON.stringify(x)).join('\n')+'\n');
  };
  const cleanup=()=>fs.rmSync(dir,{recursive:true,force:true});
  try{
    for(const d of ['history','history/sessions','state','database','project','nested'])fs.mkdirSync(dir+'/'+d);
    fs.writeFileSync(dir+'/synthetic.marker','synthetic-v1\n');
    openssl(['req','-x509',...key,'-days','1','-subj','/CN=LocalFixtureRoot','-keyout','ca.key','-out','ca.crt']);
    for(const name of ['server','client']){
      const client=name==='client';
      fs.writeFileSync(dir+'/ext','basicConstraints=CA:FALSE\nextendedKeyUsage='+(client?'clientAuth':'serverAuth\nsubjectAltName=IP:'+ip)+'\n');
      openssl(['req','-new',...key,'-subj','/CN='+(client?o.hostId:'mock'),'-keyout',name+'.key','-out',name+'.csr']);
      openssl(['x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key','-set_serial',client?'3':'2','-days','1','-extfile','ext','-out',name+'.crt']);
    }
    for(let i=1;i<=n;i++)write(i);
    save();
    return {dir,o,save,cleanup,file,write};
  }catch(e){cleanup();throw e;}
}
function clean(raw,dir){
  for(const mark of [tag,dir,'/history/','/sessions/','rollout-','base_instructions','thread_name','candidateUUID','assistantCursor']){
    if(raw.includes(mark))throw Error('PRIVACY');
  }
}
function audit(t){
  for(const name of fs.readdirSync(t.dir+'/state'))clean(fs.readFileSync(t.dir+'/state/'+name),t.dir);
}
async function lab(n,options={},ip){
  const t=generate(n,{heartbeatMs:200,...options},ip);
  const read=x=>fs.readFileSync(t.dir+'/'+x);
  const s={...t,events:[],calls:[],samples:{},faults:[],requestBytes:0,commits:0,wireErrors:0};
  let progress={nextSeq:1,openScan:null,fullComplete:false},last,instance;
  const server=https.createServer({ca:read('ca.crt'),key:read('server.key'),cert:read('server.crt'),
    minVersion:'TLSv1.3',maxVersion:'TLSv1.3',requestCert:true,rejectUnauthorized:true},async(req,res)=>{
    try{
      assert(req.socket.authorized&&req.socket.getProtocol()==='TLSv1.3');
      assert.equal(req.socket.getPeerCertificate().subject.CN,t.o.hostId);
      const action=api.route(req.method,req.url);
      api.headers(req);
      const raw=await api.read(req);
      const head=req.method+' '+req.url+' HTTP/1.1\r\n'+req.rawHeaders.reduce((a,v,i)=>a+v+(i%2?'\r\n':': '),'')+'\r\n';
      clean(head,t.dir);clean(raw,t.dir);s.requestBytes+=Buffer.byteLength(head)+raw.length;
      const b=api.parse(raw);api.validate(action,b,s.c.policy);
      s.calls.push(action);s.samples[action]??=b;
      if(action==='events')for(const item of b.sessions)assert(Object.keys(item).every(k=>[
        'sessionId','projectId','nativeThreadId','threadEvidence','observedAt','createdAt','createdSource','lastActivityAt','activitySource'].includes(k)));
      const reply=(status,data)=>{
        const body=Buffer.from(JSON.stringify(data));
        res.writeHead(status,{'Content-Type':'application/json','Content-Length':body.length});res.end(body);
      };
      const reject=(status,code)=>reply(status,{ok:false,code});
      if(action==='register'){
        if(s.busy)return reject(409,'INSTANCE_BUSY');
        instance=b.agentInstanceId;
        return reply(200,{...api.base,...api.limits,capabilities:[api.capability],...progress,...s.negotiation});
      }
      if(b.agentInstanceId!==instance)return reject(409,'REGISTER_REQUIRED');
      if(action==='release'){instance=null;return reply(200,{...api.base,released:true});}
      if(action==='heartbeat'){
        if(s.rejectBeat)return reject(...s.rejectBeat);
        return reply(200,{...api.base,...progress});
      }
      if(n<500||s.commits===0)audit(t);
      const fault=s.faults.shift();
      if(Array.isArray(fault))return reject(...fault);
      if(fault==='restart'){instance=null;return reject(409,'REGISTER_REQUIRED');}
      if(fault==='disconnect')return req.socket.destroy();
      const {agentInstanceId,...stable}=b;
      const duplicate=b.seq===progress.nextSeq-1;
      if(duplicate)assert.deepEqual(stable,last);
      else{
        assert.equal(b.seq,progress.nextSeq);
        if(progress.openScan)assert.deepEqual(progress.openScan,{scanId:b.scanId,sync:b.sync,nextPage:b.page});
        else assert.equal(b.page,1);
        if(!progress.fullComplete)assert.equal(b.sync,'full');
        progress={nextSeq:b.seq+1,fullComplete:progress.fullComplete||b.final&&b.sync==='full',
          openScan:b.final?null:{scanId:b.scanId,sync:b.sync,nextPage:b.page+1}};
        s.commits++;last=stable;
      }
      if(n<500)s.events.push(b);
      if(fault==='lost')return req.socket.destroy();
      reply(200,{...api.base,ackSeq:b.seq,duplicate,...progress});
    }catch(e){s.wireErrors++;req.socket.destroy();}
  });
  try{
    await new Promise((ok,no)=>server.once('error',no).listen(0,'127.0.0.1',ok));
    t.o.port=server.address().port;t.save();
    s.c=load(t.dir);state(s.c,true).close();
    s.end=()=>{server.close();server.closeAllConnections();try{audit(t);assert.equal(s.wireErrors,0);}finally{t.cleanup();}};
    return s;
  }catch(e){server.close();t.cleanup();throw e;}
}
module.exports={generate,lab,example,clean,audit};
if(require.main===module){
  const n=Number(process.argv[2]||101);
  assert(Number.isInteger(n)&&n>=0&&n<=10000);
  const port=Number(process.argv[3]||9443);
  assert(Number.isInteger(port)&&port>0&&port<=65535);
  console.log(generate(n,{port}).dir);
}
