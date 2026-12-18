'use strict';
const fs = require('node:fs');
const path = require('node:path');
const p = require('./policy.cjs');
const servers = require('./servers.cjs');
const {execFileSync} = require('node:child_process');
const {requireThat:ok} = p;
const port=18787;

function unoccupied(address,n) {
  const lines=execFileSync('ss',['-H','-lnt','sport = :'+n],{encoding:'utf8'});
  for (const line of lines.trim().split('\n').filter(Boolean)) {
    const local=line.trim().split(/\s+/)[3].replace(/%[^:]+:/,':');
    ok(![address,'*','0.0.0.0','[::]','[::ffff:'+address+']'].includes(local.slice(0,local.lastIndexOf(':'))));
  }
}
function main() {
  const role=process.argv[2], check=role==='check';
  const root=check ? process.argv[3] : process.env.CREDENTIALS_DIRECTORY;
  const files=n=>fs.readFileSync(path.join(root,n));
  const raw=files('campaign.json'), c=JSON.parse(raw), a=JSON.parse(files('approval.json'));
  p.checkConfig(c);
  ok(a.authorized===true && a.siteApproved===true && a.firewallReviewed===true);
  ok(a.id===c.id && a.vip===c.vip && a.configSha256===p.digest(raw) && a.expires===c.end);
  ok(check || (p.active(c) && process.getuid()!==0 && process.env.INVOCATION_ID));
  const bindings={gateway:[443,c.vip],relay:[port,'127.0.0.1'],portal:[8443,c.portalIP]};
  for (const name of check ? Object.keys(bindings) : [role]) {
    ok(Object.hasOwn(bindings,name));
    const [n,addr]=bindings[name];
    unoccupied(addr,n);
    if(name==='gateway') {
      p.checkVIP(c,p.guest(c));
      p.serverTLS(c,files);
    }
    if(name==='portal') {
      p.checkPortal(c);
      p.serverTLS(c,files,true);
    } else p.policies(c,files);
  }
  if(check) {
    const secrets=['link','web','login'].map(k=>files(k+'-secret').toString().trim());
    ok(new Set(secrets).size===3 && secrets.every(v=>/^[a-f0-9]{64}$/.test(v)));
    ok(c.end>Date.now());
    return console.log('PASS local routes, bindings, campaign and credentials');
  }
  const dir=process.env.STATE_DIRECTORY;
  ok(dir==='/var/lib/'+c.id+'-'+role && fs.statSync(dir).uid===process.getuid());
  const [n,addr]=bindings[role];
  const server=role==='portal' ? servers.portal(c,files,port) : servers[role](c,files,dir,port);
  listenUntil(server,c,dir,n,addr);
}
function listenUntil(server,c,dir,n,addr) {
  const record=state=>fs.appendFileSync(path.join(dir,'service.log'),Date.now()+' '+process.pid+' '+state+'\n',{mode:0o600});
  const stop=()=>{
    record('stopping');
    server.close(()=>process.exit(0));
    server.closeAllConnections();
    setTimeout(()=>process.exit(1),3000).unref();
  };
  process.once('SIGTERM',stop);
  ok(p.active(c));
  setTimeout(stop,c.end-Date.now());
  server.listen({host:addr,port:n,exclusive:true,backlog:32},()=>record('ready'));
}
function refuse() {
  console.error('Staging refused or stopped after a local failure');
  process.exit(1);
}
if(require.main===module) {
  process.on('uncaughtException',refuse);
  process.on('unhandledRejection',refuse);
  main();
}
module.exports={listenUntil};
