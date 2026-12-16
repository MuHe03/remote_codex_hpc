'use strict';
// Executed only in disposable systemd units with separate network namespaces.
const fs=require('node:fs');
const path=require('node:path');
const {execFileSync}=require('node:child_process');
const assert=require('node:assert/strict');
const {listenUntil}=require('../../start.cjs');
const servers=require('../../servers.cjs');
const role=process.argv[2];
assert(process.getuid()!==0);
assert.deepEqual(JSON.parse(execFileSync('ip',['-j','link'])).map(r=>r.ifname),['lo']);
const credentials=process.env.CREDENTIALS_DIRECTORY, dir=process.env.STATE_DIRECTORY;
const files=n=>fs.readFileSync(path.join(credentials,n));
const c=JSON.parse(files('campaign.json'));
assert.deepEqual(JSON.parse(files('approval.json')),{authorized:false});
assert.equal(c.vip,'127.0.0.1');
assert.equal(c.portalIP,'127.0.0.3');
assert.equal(dir,'/var/lib/'+c.id+'-'+role);
assert.equal(fs.statSync(dir).uid,process.getuid());
assert.equal(fs.statSync(dir).mode&0o777,0o700);
assert.throws(()=>fs.accessSync(__filename,fs.constants.W_OK));
const expected={
  gateway:['gateway.crt','gateway.key','link-ca.crt','lab-index-01.crt','link-secret'],
  relay:['link-ca.crt','lab-index-01.crt','link-secret','web-secret'],
  portal:['login-secret','web-secret','ui-ca.crt','portal.crt','portal.key']
};
assert.deepEqual(fs.readdirSync(credentials).sort(),[...expected[role],'approval.json','campaign.json'].sort());
for(const file of fs.readdirSync(credentials)) {
  const f=path.join(credentials,file);
  assert.equal(fs.statSync(f).mode&0o077,0);
  assert.throws(()=>fs.accessSync(f,fs.constants.W_OK));
}
const bindings={gateway:[443,c.vip],relay:[18787,c.vip],portal:[8443,c.portalIP]};
const [port,ip]=bindings[role];
const s=role==='portal'?servers.portal(c,files,18787):servers[role](c,files,dir,18787);
s.once('listening',()=>{
  assert.equal(s.address().address,ip);
  assert.equal(s.address().port,port);
});
listenUntil(s,c,dir,port,ip);
