'use strict';
process.umask(0o077);
const fs=require('node:fs'),crypto=require('node:crypto'),os=require('node:os'),path=require('node:path');
const assert=require('node:assert/strict');
const {plan,open,issue,revoke,hash,bytes}=require('./grant.cjs');
const {execute,audit,preview,publish}=require('../../apps/host-agent/metadata-only/v1/production/guard.cjs');
async function test(base){
  const {privateKey,publicKey}=crypto.generateKeyPairSync('ed25519');
  const anchor=hash(publicKey.export({format:'pem',type:'spki'}));
  const live=process.platform==='linux';
  const root=live?base:'/tmp/synthetic-fixture';
  const control=root+'/control',state=root+'/state',archive=root+'/archive',home=root+'/synthetic';
  const cfg={hostId:'sample-index',serverId:'sample-server',profileId:'profile-a',role:'index',home,state,archive,
    nodeId:live?os.hostname().split('.')[0].toLowerCase():'test-node',projects:[],maxBytes:1048576,maxFiles:10,
    maxSeconds:30,deltaSeconds:30,fullSeconds:3600,activity:'omit',readBlock:1};
  const config=bytes(cfg),now=Date.now();
  const req={scope:audit,start:now-100,end:now+30000,control,anchor,config:hash(config),head:null,preview:null,endpoint:null};
  const args=[req,config,null,null];
  const file=path.join(base,'ledger.sqlite');
  let db=open(file);
  const sign=a=>issue(db,privateKey,a,hash(bytes(plan(...a,now))),now);
  try{
    for(const diff of [{scope:'other'},{config:hash('changed')},{head:hash('extra')},{scope:preview},
      {end:now},{start:now-100,end:now+1800000},{endpoint:hash('endpoint')},{network:true}])
      assert.throws(()=>sign([{...req,...diff},config,null,null]));
    assert.throws(()=>issue(db,privateKey,args,'wrong'));
    const result=sign(args), ticket=JSON.parse(result['grant.json']);
    assert.equal(ticket.history,true);assert.equal(ticket.network,false);
    assert.equal(result['grant.sig'].length,64);
    assert(!crypto.verify(null,Buffer.concat([result['grant.json'],Buffer.from(' ')]),publicKey,result['grant.sig']));
    db.close();db=open(file);
    assert.throws(()=>sign(args));
    if(live){
      assert.equal(process.env.RELAY_SYNC_APPROVED,'false');
      for(const d of [control,state,archive,home,home+'/sessions'])fs.mkdirSync(d);
      for(const [name,b] of Object.entries({...result,'config.json':config}))
        fs.writeFileSync(control+'/'+name,b,{flag:'wx',mode:0o600});
      await assert.rejects(execute(publish,control,anchor));
      assert.equal((await execute(audit,control,anchor)).files,0);
      await assert.rejects(execute(audit,control,anchor));
    }
    revoke(db,ticket.nonce);
    assert.throws(()=>revoke(db,ticket.nonce));
    assert.throws(()=>sign(args));
    let next=req.end;
    const later=(scope,h=null,ep=null)=>{
      const raw=h&&bytes(h),endpoint=ep&&bytes(ep);
      const r={...req,scope,start:next,end:next+30000,head:raw&&hash(raw),
        preview:scope===publish?h.preview:null,endpoint:endpoint&&hash(endpoint)};
      next=r.end;
      return [{...r},config,raw,endpoint];
    };
    const h={version:1,epoch:crypto.randomUUID(),revision:1,image:hash('image'),binding:plan(...args).binding,preview:null};
    assert.throws(()=>sign(later('restore',h)));
    sign(later('provision'));assert.throws(()=>sign(later('provision')));
    sign(later(preview,h));
    const h2={...h,revision:2,preview:hash('pages'),cursor:0,pages:1,config:req.config};
    const e={purpose:'production-metadata-v1',hostId:cfg.hostId,ip:'127.0.0.1',
      caDer:hash('ca'),clientDer:hash('client'),serverSpki:hash('server')};
    const bad=later(publish,h2,e);bad[0].preview=hash('wrong');
    assert.throws(()=>sign(bad));
    sign(later(publish,h2,e));
    assert.throws(()=>sign(later('restore',h)));
    assert.throws(()=>sign(later('restore',{...h2,image:hash('fork')})));
    assert.throws(()=>sign(later('restore',{...h2,epoch:crypto.randomUUID(),revision:3})));
    sign(later('restore',h2));
    console.log('PASS five scopes, expiry, digest, ledger restart, rollback and replay. Linux guard:',live);
  }finally{db.close();}
}
const base=fs.mkdtempSync(path.join(os.tmpdir(),'phase2-grant-'));
test(base).finally(()=>fs.rmSync(base,{recursive:true,force:true}));
