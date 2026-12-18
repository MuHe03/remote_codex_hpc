'use strict';
// This policy is loaded by both production roles. There is no test CA fallback.
const fs = require('node:fs');
const path = require('node:path');
const {isIPv4} = require('node:net');
const {createHash, createHmac, X509Certificate} = require('node:crypto');
const wire = require('../cloud/metadata-v1.cjs');
const hash = data => createHash('sha256').update(data).digest('hex');
function check(value) {
  if (!value) throw new Error('Production check refused');
}
function privateIP(ip) {
  return isIPv4(ip) && /^(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)/.test(ip);
}
function cert(bytes) {
  const x = new X509Certificate(bytes);
  check(bytes.toString().replaceAll('\r','').trim() === x.toString().trim());
  check(Date.parse(x.validFrom) <= Date.now() && Date.now() < Date.parse(x.validTo));
  return x;
}
function fromDirectory(dir) {
  return name => fs.readFileSync(path.join(dir,name));
}
function load(read) {
  const raw = read('production.json'), cfg = wire.parse(raw);
  check(Object.keys(cfg).sort().join() === 'legacySha256,metadataSha256,portalOrigin,rootSha256,version');
  check(cfg.version === 1 && typeof cfg.portalOrigin === 'string');
  const ip = cfg.portalOrigin.slice(8);
  check(privateIP(ip) && cfg.portalOrigin === 'https://' + ip);
  const ca = cert(read('link-root.crt'));
  check(ca.ca && ca.subject === 'CN=Codex Relay link-root' && ca.verify(ca.publicKey));
  check(hash(ca.raw) === cfg.rootSha256);
  const legacy = read('hosts.json'), metadata = read('metadata.json');
  check(hash(legacy) === cfg.legacySha256 && hash(metadata) === cfg.metadataSha256);
  const h3 = wire.parse(legacy), v1 = wire.parse(metadata);
  check([h3,v1].every(v => v && typeof v === 'object' && !Array.isArray(v)));
  check(Object.keys(h3).length && Object.values(h3).every(v => typeof v === 'string'));
  for (const [name,p] of Object.entries(v1)) {
    check(!Object.hasOwn(h3,name) && p && typeof p === 'object' && typeof p.nodeOnly === 'boolean');
    check(p.allowRuntime === undefined || p.allowRuntime === false);
    check(!/^lab[-_.]|^synthetic(?:[-_.]|$)/i.test(p.serverId));
  }
  // The v1 parser rejects duplicate normalized DER fingerprints across modes.
  const pins = wire.pins(JSON.stringify({...h3,...v1}));
  const indexes = new Set();
  for (const p of pins.values()) {
    const host = typeof p === 'string' ? p : p.hostId;
    check(!/^(lab-|synthetic-|gateway$|ui$|portal$)/.test(host));
    if (typeof p === 'object' && !p.nodeOnly) {
      const k = JSON.stringify([p.serverId,p.profileId]);
      check(!indexes.has(k));
      indexes.add(k);
    }
  }
  return {pins, ca, cfg, ip, h3, v1, policyHash:hash(raw)};
}
function checkServer(policy,bytes,ip) {
  const leaf = cert(bytes);
  check(isIPv4(ip) && !privateIP(ip) && !/^(0|127|169\.254)\./.test(ip) && Number(ip.split('.')[0]) < 224);
  check(!leaf.ca && leaf.subject === 'CN=gateway' && leaf.subjectAltName === 'IP Address:'+ip);
  check(leaf.checkIP(ip) === ip && leaf.checkIssued(policy.ca) && leaf.verify(policy.ca.publicKey));
  check(leaf.keyUsage?.join() === '1.3.6.1.5.5.7.3.1' && !policy.pins.has(hash(leaf.raw)));
  return leaf;
}
function controls(policy,read,gates) {
  const secret = read('metadata.key');
  check(secret.length === 32);
  const proof = createHmac('sha256',secret).update('metadata-v1:'+policy.policyHash).digest('hex');
  const marker = name => fs.lstatSync(path.join(gates,name),{throwIfNoEntry:false});
  function open() {
    try { return marker('open')?.isFile() === true; } catch { return false; }
  }
  function allowed(host) {
    try {
      return open() && (Object.hasOwn(policy.h3,host) || Object.hasOwn(policy.v1,host)) &&
        !marker('deny-'+host);
    } catch { return false; }
  }
  function admit(raw,p) {
    const host = typeof p === 'string' ? p : p?.hostId;
    if (!allowed(host)) return false;
    const x = new X509Certificate(raw);
    return policy.pins.get(hash(x.raw)) === p && !x.ca && x.subject === 'CN='+host &&
      x.checkIssued(policy.ca) && x.verify(policy.ca.publicKey) &&
      Date.parse(x.validFrom)<=Date.now() && Date.now()<Date.parse(x.validTo) &&
      x.keyUsage?.join() === '1.3.6.1.5.5.7.3.2';
  }
  function permits(pin) {
    const p = policy.pins.get(pin);
    return p?.mode === 'metadata-only' && allowed(p.hostId);
  }
  const legacy = host => typeof host==='string' && Object.hasOwn(policy.h3,host) && allowed(host);
  return {open,legacy,allowed,permits,admit,proof,origin:policy.cfg.portalOrigin,origins:new Map()};
}
module.exports={hash,check,privateIP,fromDirectory,load,checkServer,controls};
