'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

function requireValid(ok) {
  if (!ok) throw new Error('INVALID_METADATA_CONFIGURATION');
}
function isId(value) {
  return typeof value === 'string' && /^[a-z][a-z0-9-]{0,61}$/.test(value);
}
function keys(obj, allowed) {
  requireValid(obj && Object.getPrototypeOf(obj) === Object.prototype &&
    Object.keys(obj).every(k => allowed.includes(k)));
}
function directory(input) {
  requireValid(typeof input === 'string' && path.isAbsolute(input) &&
    !input.split('/').includes('..'));
  let real;
  try {
    real = fs.realpathSync.native(input);
    requireValid(real !== '/' && fs.statSync(real).isDirectory());
  } catch { throw new Error('INVALID_LOCAL_DIRECTORY'); }
  return real;
}
function configure(config,syntheticNode) {
  keys(config, ['serverId', 'hostSuffix', 'profiles']);
  const physicalNodeId = syntheticNode ?? os.hostname().split('.')[0].toLowerCase();
  const hostId = physicalNodeId + '-' + config.hostSuffix;
  requireValid([physicalNodeId, hostId, config.serverId, config.hostSuffix].every(isId));
  requireValid(Array.isArray(config.profiles) && config.profiles.length > 0);
  const ids = new Set(), homes = new Set();
  const profiles = config.profiles.map(p => {
    keys(p, ['profileId','home','projects']);
    requireValid(isId(p.profileId) && !ids.has(p.profileId) && Array.isArray(p.projects));
    ids.add(p.profileId);
    const home = directory(p.home);
    requireValid(!homes.has(home));
    homes.add(home);
    const roots = new Map();
    for (const rule of p.projects) {
      keys(rule, ['root','projectId']);
      const root = directory(rule.root);
      requireValid(isId(rule.projectId) && !roots.has(root));
      roots.set(root,rule.projectId);
    }
    const sorted = [...roots].sort(([a],[b]) => b.length - a.length);
    const lexical = p.projects.map(rule=>path.resolve(rule.root));
    const bindingFor = cwd => {
      const none={projectId:null,volatile:false};
      if (typeof cwd !== 'string' || !path.isAbsolute(cwd) || cwd.split('/').includes('..')) return none;
      // Only resolve a cwd under a configured lexical or canonical root.
      const inside = root => cwd === root || cwd.startsWith(root + '/');
      if (!sorted.some(([root]) => inside(root)) && !lexical.some(inside)) return none;
      let actual;
      try { actual = directory(cwd); } catch {return {projectId:null,volatile:true};}
      const match=sorted.find(([root]) => actual === root || actual.startsWith(root + '/'));
      // Never reuse a symlink-derived binding across scans.
      return {projectId:match?.[1]??null,volatile:actual!==path.resolve(cwd)};
    };
    const projectFor = cwd => bindingFor(cwd).projectId;
    return { profileId:p.profileId, home, bindingFor, projectFor, projects:new Set(roots.values()) };
  });
  return {serverId:config.serverId, physicalNodeId, hostId, profiles};
}
module.exports = { configure, isId };
