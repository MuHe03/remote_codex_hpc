#!/usr/bin/env python3
"""In a fresh pinned remote_codex checkout: python3 /.../patch.py relay|agent."""
from pathlib import Path
import hashlib,sys
if len(sys.argv)!=2 or sys.argv[1] not in ('relay','agent'): raise SystemExit("use: patch.py relay|agent")
role=sys.argv[1]
name,digest={
 'relay':('apps/relay/server.js','9cc0cc526193e936378156341f9f3693907c031ddb179a318dd3eee41b4eca0d'),
 'agent':('apps/host-agent/agent.js','422ff15c9a2e2b4ad964fabe99669ab69daf73e289b5c3f97727613bea9e1b27')
}[role]
f=Path(name)
if f.is_symlink() or hashlib.sha256(f.read_bytes()).hexdigest()!=digest:
    raise SystemExit('Source mismatch or already patched. Check the pinned checkout and review git diff.')
s=f.read_text(encoding='utf-8')
def change(old,new):
    global s
    if s.count(old)!=1:raise SystemExit("Unexpected upstream layout: "+old[:58])
    s=s.replace(old,new)
if role=='relay':
    change('server.listen(PORT);',"server.listen(PORT, '127.0.0.1');")
else:
    r=Path('apps/host-agent/codex-app-server-runner.js')
    if r.is_symlink() or hashlib.sha256(r.read_bytes()).hexdigest()!='6096bfa751af9cca10d3c6025e5a46943dd5836565eab26e12b711ef4e989cc9':
        raise SystemExit('Runner mismatch. Check pinned checkout.')
    runner=r.read_text(encoding='utf-8')
    old='function normalizeTurnStartParams(threadId, cwd, text, options = {}) {'
    if runner.count(old)!=1:raise SystemExit('Unexpected runner function')
    runner=runner.replace(old,old+"""
  // Site policy also applies to normal turns launched with UI-supplied options.
  if (require('node:fs').realpathSync(cwd)!==require('node:fs').realpathSync(process.env.MANAGED_CWD))
    throw Error('Unapproved working directory');
  const mode = normalizeSandboxMode(options.sandboxMode);
  if (mode === 'dangerFullAccess' || mode === 'externalSandbox') throw Error('Unsafe sandbox mode');
  options = {...options, approvalPolicy:'on-request', approvalsReviewer:undefined, networkAccess:false};
""")
    change('const RELAY_AUTH_TOKEN = loadRelayAuthToken();',r"""
// Use individual certificates. Never read the administrator recovery credential.
const RELAY_AUTH_TOKEN = '';
const LINK_DIR = process.env.RELAY_LINK_DIR;
const LINK_URL = new URL(RELAY_URL);
if (!LINK_DIR || LINK_URL.protocol !== 'https:' || LINK_URL.origin !== RELAY_URL ||
    !require('node:net').isIPv4(LINK_URL.hostname) || LINK_URL.port ||
    process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') throw Error('invalid link configuration');
const linkTLS = {
  key: fs.readFileSync(path.join(LINK_DIR,'host.key')),
  cert: fs.readFileSync(path.join(LINK_DIR,'host.crt')),
  ca: fs.readFileSync(path.join(LINK_DIR,'link-root.crt')),
  minVersion:'TLSv1.3',rejectUnauthorized:true
};
const linkAgent = new https.Agent({...linkTLS,keepAlive:true,maxSockets:6,maxFreeSockets:3});
const limitedMode = process.env.RELAY_AGENT_MODE !== 'managed';
""")
    change("const AUTO_START_SESSION = String(process.env.AUTO_START_SESSION || 'true') !== 'false';",
           "const AUTO_START_SESSION = false;")
    # Observing an existing home must never run maintenance or delete its overlays.
    change("  initializeRecoveredCodexUpdate();", "  if (!limitedMode) initializeRecoveredCodexUpdate();")
    change("  const overlayCleanup = CLEAN_LEGACY_MANAGED_OVERLAYS",
           "  const overlayCleanup = limitedMode ? { removed: 0, diagnostics: [], errors: [] } : CLEAN_LEGACY_MANAGED_OVERLAYS")
    change('const client = parsed.protocol === \'https:\' ? https : http;',"""if (parsed.origin !== LINK_URL.origin || parsed.username || parsed.password ||
      !parsed.pathname.startsWith('/api/agent/')) throw Error('Unexpected link target');
  const client = https;""")
    change('const req = client.request(\n      {',"""const req = client.request(
      { agent: linkAgent,""")
    change('async function handleCommand(command) {',r"""
// Defensive command filter. This is not a process sandbox.
function permittedBySite(command) {
  const type = command?.type;
  if (['session.watch','session.unwatch','session.detail','session.search'].includes(type)) return true;
  if (limitedMode) return false;
  if (type==='session.start') {
    try {
      const root = fs.realpathSync(MANAGED_CWD);
      const requested = fs.realpathSync(command.cwd || MANAGED_CWD);
      if (requested!==root) return false;
      if (command.command && command.command!=='codex-app-server') return false;
      if (command.runtime && !['codex','codex-app-server'].includes(command.runtime)) return false;
      if (command.args?.length || command.apiConfig?.apiKey || command.apiConfig?.baseUrl) return false;
    } catch { return false; }
    return true;
  }
  return ['session.model_list','session.input','session.steer','session.interrupt','session.stop',
          'session.compact','session.request.respond'].includes(type);
}
async function handleCommand(command) {
  if (!permittedBySite(command)) {
    console.warn('[policy] ignored disallowed command', String(command?.type || '').slice(0,64).replace(/[^a-z._]/gi,''));
    return;
  }""")
    change("if (command?.type === 'host.shutdown') {","if (false && command?.type === 'host.shutdown') {")
if role=='agent':s="// H3: require the approved observe launcher before ANY import.\nif (require.main !== module || process.env.RELAY_SYNC_APPROVED !== 'true' ||\n    process.env.RELAY_AGENT_MODE !== 'observe' ||\n    process.env.RELAY_H3_LAUNCH !== 'approved-profile') {\n  throw new Error('H3_SYNC_DISABLED');\n}\n"+s
if role=='agent':r.write_text(runner,encoding='utf-8',newline='\n')
f.write_text(s,encoding='utf-8',newline='\n')
print('Patched',name)
