'use strict';
// Read-only checks. Raw addresses, peer keys and routes never enter the report.
const {execFileSync}=require('node:child_process');
const fs=require('node:fs');
const {requireThat:ok,sourcePolicy,guest,checkConfig,checkVIP,checkPortal}=require('./policy.cjs');
const exec=(cmd,...args)=>execFileSync(cmd,args,{encoding:'utf8',timeout:6000,stdio:['ignore','pipe','ignore']}).trim();
const ip=(...args)=>JSON.parse(exec('ip','-j',...args));
const metadata=field=>exec('curl','-q','--noproxy','*','-fsS','--max-time','3','-H','Metadata-Flavor: Google',
  'http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/'+field);
function bindings(port) {
  return exec('ss','-H','-lnt','sport = :'+port).split('\n').filter(Boolean)
    .map(x=>x.trim().split(/\s+/)[3].replace(/%[^:]+:/,':').slice(0,-String(port).length-1));
}
function same(a,b) {
  ok(JSON.stringify([...a].sort())===JSON.stringify([...b].sort()));
}
function ensureSockets(primary,tunnel,ports,live) {
  same(ports[443],live?[primary,tunnel,live.vip]:[primary,tunnel]);
  same(ports[8443],live?[tunnel]:[]);
  same(ports[18787],live?['127.0.0.1']:[]);
}
function approvedPeers(wg) {
  const entries=exec('wg','show',wg,'allowed-ips').split('\n').map(x=>x.trim().split(/\s+/));
  ok(entries.length===2 && entries.every(r=>r.length===2 && r[1].endsWith('/32')) &&
    entries[0][0]!==entries[1][0]);
  return entries.map(x=>x[1].split('/')[0]);
}
function network(nic,wg,c,live=false) {
  ok([nic,wg].every(x=>/^[a-z][a-z0-9_-]{0,14}$/.test(x)) && nic!==wg);
  ok(metadata('')==='0/');
  const primary=metadata('0/ip');
  const addresses=n=>ip('-4','addr','show','dev',n).flatMap(d=>d.addr_info.map(a=>a.local));
  ok(addresses(nic).includes(primary));
  const tunnel=addresses(wg);
  ok(tunnel.length===1);
  const peers=approvedPeers(wg);
  if(c) {
    checkConfig(c);
    ok(c.portalIP===tunnel[0] && c.nic===nic && c.wg===wg);
    same(c.peers,peers);
  }
  checkPortal({wg,nic,portalIP:tunnel[0],peers});
  ok(exec('timedatectl','show','-p','NTPSynchronized','--value')==='yes');
  ok(fs.readFileSync('/proc/sys/net/ipv4/ip_nonlocal_bind','utf8').trim()==='0');
  ensureSockets(primary,tunnel[0],{443:bindings(443),8443:bindings(8443),18787:bindings(18787)},live?c:null);
  if(c) {
    const facts=guest(c);
    checkVIP(c,facts);
    if(sourcePolicy(c)==='dynamic-mtls') return live ?
      'PASS live listeners, VIP, default route and WireGuard peers. Peer route checked per authenticated request' :
      'PASS dynamic VIP, default route and existing listeners. Actual peer return path pending';
  }
  return c?(live?'PASS live listeners, VIP, return paths and WireGuard peers':
    'PASS candidate routes, exact existing listeners and WireGuard peers'):
    'PASS baseline exact dual 443, two WireGuard peers, free staging ports, clock. VIP NOT CHECKED';
}
if(require.main===module) {
  try {
    const [action,first,second,...extra]=process.argv.slice(2);
    ok(!extra.length);
    if(action==='before') console.log(network(first,second));
    else {
      ok(['after','live'].includes(action) && !second);
      const c=JSON.parse(fs.readFileSync(first));
      console.log(network(c.nic,c.wg,c,action==='live'));
    }
  } catch {
    console.error('REFUSED staging network evidence incomplete or mismatched');
    process.exitCode=1;
  }
}
module.exports={ensureSockets};
