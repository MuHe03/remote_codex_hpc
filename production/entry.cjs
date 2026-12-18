'use strict';
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {check,load,controls,checkServer,fromDirectory,privateIP} = require('./policy.cjs');
function start(role,env) {
  check(process.getuid() !== 0 && env.INVOCATION_ID);
  const read=fromDirectory(env.CREDENTIALS_DIRECTORY);
  const p=load(read);
  const access=controls(p,read,env.RELAY_GATE_DIR);
  if (role === 'gateway') {
    const bind=env.GATEWAY_BIND;
    check(privateIP(bind) && bind!==p.ip && Object.values(os.networkInterfaces()).flat().some(
      nic=>nic && !nic.internal && nic.address===bind));
    const cert=read('gateway.crt');
    checkServer(p,cert,env.PUBLIC_IPV4);
    const gw=require('../cloud/agent-gateway.cjs').createGateway({
      cert,key:read('gateway.key'),ca:read('link-root.crt'),publicIPv4:env.PUBLIC_IPV4,
      token:read('relay.token').toString().trim(),pins:p.pins,admit:access.admit,metadataSecret:access.proof,
    });
    return gw.listen({host:bind,port:443,exclusive:true});
  }
  check(role==='relay' && env.PORT==='8787' && env.RELAY_AUTH_COOKIE_SECURE==='true');
  check(!env.RELAY_AUTH_TOKEN && !env.RELAY_AUTH_DISABLED && !env.RELAY_TEST_CONTROL_ENABLED);
  check(env.RELAY_LOCAL_AGENT_START_ENABLED==='false' && env.RELAY_LOCAL_AGENT_WATCHDOG_ENABLED==='false');
  for (const name of ['relay-auth-token.txt','relay-auth-account.json']) {
    check(fs.lstatSync(path.join(env.RELAY_STATE_ROOT,name)).isFile());
  }
  const catalog=env.RELAY_CATALOG_ROOT;
  check(fs.realpathSync(catalog)===catalog && path.dirname(catalog)===env.RELAY_STATE_ROOT);
  check(fs.lstatSync(path.join(catalog,'portal-library.sqlite')).isFile());
  env.RELAY_PORTAL_ORIGIN=access.origin;
  delete env.RELAY_METADATA_POLICY_FILE;
  if (Object.keys(p.v1).length) env.RELAY_METADATA_POLICY_FILE=path.join(env.CREDENTIALS_DIRECTORY,'metadata.json');
  module.exports.active={...access,catalog};
  require('../apps/relay/server.js');
}
if (require.main===module) {
  // The inherited server can include request-specific text in diagnostics.
  // Avoid persisting arbitrary values, even on startup and promise failures.
  for (const method of ['debug','info','log','warn','error']) {
    console[method]=method==='error'?()=>process.stderr.write('Service error\n'):()=>{};
  }
  const stop=()=>{process.stderr.write('Production role refused or stopped\n');process.exit(1);};
  process.on('uncaughtException',stop);
  process.on('unhandledRejection',stop);
  try { start(process.argv[2],process.env); } catch { stop(); }
}
