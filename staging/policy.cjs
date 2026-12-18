'use strict';
const fs = require('node:fs');
const net = require('node:net');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');
const wire = require('../cloud/metadata-v1.cjs');

function requireThat(ok) {
  if (!ok) throw Error('STAGING_PREFLIGHT_FAILED');
}
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const projects = ['project-a', 'project-b', 'unclassified'];
const names = ['lab-index-01', 'lab-node-02', 'lab-node-03'];
const regular = ip => net.isIPv4(ip) &&
  !/^(?:0|10|127)\.|^(?:169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|198\.1[89])\.|^(?:192\.0\.[02]|198\.51\.100|203\.0\.113)\./.test(ip) &&
  Number(ip.split('.')[0]) < 224;
const privateIP = ip => net.isIPv4(ip) && /^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip);
const ip = (...args) => JSON.parse(execFileSync('ip', ['-j', '-4', ...args], {encoding:'utf8',timeout:1500,stdio:['ignore','pipe','ignore']}));
function nic(name) {
  return ip('addr','show','dev',name).flatMap(x => x.addr_info.map(y => y.local));
}
function metadata(field) {
  // Only public routing fields for the primary interface. Never request credentials.
  return execFileSync('curl', ['-q','--noproxy','*','-fsS','--max-time','3','-H','Metadata-Flavor: Google',
    'http://metadata.google.internal/computeMetadata/v1/instance/network-interfaces/0/'+field],
    {encoding:'utf8',stdio:['ignore','pipe','ignore']}).trim();
}
// An absent field supports existing nonempty allowlists only. Never infer
// public exposure from an empty list, a typo, or a failed lookup.
function sourcePolicy(c) {
  const mode=c.sourcePolicy===undefined?'allowlist':c.sourcePolicy;
  requireThat(Array.isArray(c.egress) && (mode==='allowlist' ?
    c.egress.length>0 && c.egress.length<=8 && new Set(c.egress).size===c.egress.length :
    mode==='dynamic-mtls' && c.egress.length===0));
  return mode;
}
function route(c,addr,r) {
  requireThat(net.isIPv4(addr) && r && r.dev===c.nic && r.from===c.vip && r.dst===addr &&
    (!r.type || r.type==='unicast') && !r.nexthops && !r.encap);
}
function returnPath(c,peer) {
  // Only after mTLS, pin verification and a durable budget debit.
  if(sourcePolicy(c)==='dynamic-mtls') {
    requireThat(net.isIPv4(peer));
    const result=ip('route','get',peer,'from',c.vip);
    requireThat(result.length===1);
    route(c,peer,result[0]);
  } else requireThat(c.egress.includes(peer));
}
function guest(c) {
  const routes = ip('route','show','table','local');
  return {
    nat: metadata('access-configs/0/external-ip'),
    internal: metadata('ip'),
    targets: Object.values(JSON.parse(metadata('forwarded-ips/?recursive=true&alt=json'))),
    local: routes.filter(r => r.type === 'local' && r.dev === c.nic && (!r.dst.includes('/') || r.dst.endsWith('/32'))).map(r => r.dst.split('/32')[0]),
    addresses: ip('addr','show').flatMap(x => x.addr_info.map(y => y.local)),
    nic: nic(c.nic), nonlocal: fs.readFileSync('/proc/sys/net/ipv4/ip_nonlocal_bind','utf8').trim(),
    defaults: sourcePolicy(c)==='dynamic-mtls' ? ip('route','show','table','main','default') : [],
    returns: c.egress.map(addr => ip('route','get',addr,'from',c.vip)[0])
  };
}
function checkVIP(c, facts) {
  requireThat(regular(c.vip) && regular(facts.nat) && c.vip !== facts.nat &&
    c.vip !== facts.internal && facts.nic.includes(facts.internal) &&
    !facts.addresses.includes(c.vip) && facts.nonlocal === '0' &&
    facts.targets.includes(c.vip) && facts.local.includes(c.vip) &&
    Array.isArray(facts.returns) && facts.returns.length===c.egress.length &&
    !c.egress.includes(facts.nat));
  if(sourcePolicy(c)==='dynamic-mtls') {
    // A default route alone is insufficient. Verify the actual peer on each
    // authenticated request, including after a change in source address.
    requireThat(facts.defaults?.length===1);
    const r=facts.defaults[0];
    requireThat(r.dst==='default' && r.dev===c.nic && (!r.type || r.type==='unicast') &&
      !r.nexthops && !r.encap && privateIP(r.gateway) && r.gateway!==facts.internal &&
      !r.flags?.includes('linkdown'));
  } else facts.returns.forEach((r,i)=>route(c,c.egress[i],r));
}
function checkPortal(c) {
  const address = nic(c.wg);
  requireThat(privateIP(c.portalIP) && address.includes(c.portalIP) && !nic(c.nic).includes(c.portalIP));
  const links = JSON.parse(execFileSync('ip',['-j','-d','link','show','dev',c.wg],{encoding:'utf8',timeout:1500,stdio:['ignore','pipe','ignore']}));
  requireThat(links[0]?.linkinfo?.info_kind === 'wireguard');
  for (const peer of c.peers) requireThat(ip('route','get',peer)[0].dev === c.wg);
}
function checkConfig(c) {
  requireThat(/^lab-[a-f0-9]{12}$/.test(c.id) && regular(c.vip) && privateIP(c.portalIP));
  sourcePolicy(c);
  requireThat(c.egress.every(a=>regular(a) && a!==c.vip));
  requireThat(Array.isArray(c.peers) && c.peers.length === 2 && new Set(c.peers).size === 2 &&
    c.peers.every(p => privateIP(p) && p !== c.portalIP));
  requireThat([c.wg,c.nic].every(n => /^[a-z][a-z0-9_-]{0,14}$/.test(n)) && c.wg !== c.nic);
  requireThat(/^[a-z0-9][a-z0-9-]{0,62}\.test$/.test(c.portalName));
  requireThat([c.start,c.end].every(Number.isSafeInteger) && c.end > c.start && c.end-c.start <= 1800000);
  requireThat(Number.isInteger(c.requests) && c.requests > 0 && c.requests <= 300);
  requireThat(Number.isInteger(c.sessions) && c.sessions > 0 && c.sessions <= 1000);
  requireThat([1,3].includes(c.sources) && c.heartbeatSeconds === 30);
  requireThat(c.linkCA !== c.uiCA && [c.linkCA,c.uiCA,c.linkLeaf,c.uiLeaf].every(x => /^[a-f0-9]{64}$/.test(x)));
}
function active(c, now = Date.now()) {
  return now >= c.start && now < c.end;
}
function certificate(raw, until) {
  const x = new crypto.X509Certificate(raw);
  requireThat(Date.parse(x.validFrom) <= Date.now() && Date.parse(x.validTo) >= until);
  return x;
}
function trust(c, files, ui = false) {
  const raw = files(ui ? 'ui-ca.crt' : 'link-ca.crt');
  const ca = certificate(raw,c.end);
  requireThat(ca.ca && digest(ca.raw) === (ui ? c.uiCA : c.linkCA) &&
    ca.verify(ca.publicKey) && raw.toString().split('BEGIN CERTIFICATE').length === 2);
  return ca;
}
function leaf(raw, ca, end, purpose) {
  const x = certificate(raw,end);
  requireThat(!x.ca && x.checkIssued(ca) && x.verify(ca.publicKey) &&
    x.keyUsage?.length === 1 && x.keyUsage[0] === '1.3.6.1.5.5.7.3.'+purpose);
  return x;
}
function serverTLS(c, files, ui = false) {
  const name = ui ? 'portal' : 'gateway';
  const cert = files(name+'.crt'), key = files(name+'.key');
  const ca = trust(c,files,ui), x = leaf(cert,ca,c.end,1);
  requireThat(digest(x.raw)===(ui ? c.uiLeaf : c.linkLeaf));
  requireThat(x.checkPrivateKey(crypto.createPrivateKey(key)));
  requireThat(ui ? x.subjectAltName === 'DNS:'+c.portalName && x.checkHost(c.portalName) :
    x.subjectAltName === 'IP Address:'+c.vip && x.checkIP(c.vip));
  return {cert,key,ca:ca.toString(),minVersion:'TLSv1.3'};
}
function policies(c, files) {
  const ca = trust(c,files);
  const all = {};
  const keys = new Set();
  for (const [i,host] of names.slice(0,c.sources).entries()) {
    const x = leaf(files(host+'.crt'),ca,c.end,2);
    requireThat(x.subject === 'CN='+host && digest(x.raw) === c.clients[host]);
    const key = digest(x.publicKey.export({type:'spki',format:'der'}));
    requireThat(!keys.has(key));
    keys.add(key);
    all[host] = {fingerprint:digest(x.raw),mode:'metadata-only',serverId:'lab-synthetic',
      profileId:'profile-a',nodeId:'node-0'+(i+1),projectIds:projects,defaultProject:projects[0],
      nodeOnly:i !== 0,allowRuntime:false};
  }
  requireThat(Object.keys(c.clients).length === c.sources);
  const data = Buffer.from(JSON.stringify(all));
  return {data,pins:wire.pins(data)};
}
module.exports = {sourcePolicy,returnPath,route,requireThat,digest,guest,checkVIP,checkPortal,checkConfig,active,serverTLS,policies};
