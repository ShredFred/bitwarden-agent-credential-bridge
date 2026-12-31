import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import path from 'node:path';
import { defaultSecretsManagerAllowPath, validateSecretsManagerAllowConfig } from './secrets-manager-allow-config.mjs';
import { SM_DEFAULT_PROJECTS } from './secrets-manager-defaults.mjs';

export class ProjectProfileError extends Error {
  constructor(code) { super(code); this.code = code; }
}
const fail = code => { throw new ProjectProfileError(code); };
const builtin = [
  { alias: 'mivia', projectId: SM_DEFAULT_PROJECTS.mivia, prefix: 'mivia', mode: 'write' },
  { alias: 'private-hq', projectId: SM_DEFAULT_PROJECTS.private_hq, prefix: 'phq', mode: 'write' },
].map(Object.freeze);

function canonical(name) {
  return ['private_hq', 'privatehq'].includes(name) ? 'private-hq' : name;
}

export function projectProfiles(profiles) {
  if (!Array.isArray(profiles) || profiles.length > 16) fail('invalid_profiles');
  const all = [...builtin];
  for (const p of profiles) {
    if (!p || Object.getPrototypeOf(p) !== Object.prototype ||
        Object.keys(p).sort().join() !== 'alias,mode,prefix,projectId' ||
        typeof p.alias !== 'string' || !/^[a-z][a-z0-9_-]{1,31}$/.test(p.alias) ||
        ['constructor','prototype'].includes(p.alias) ||
        typeof p.prefix !== 'string' || !/^[a-z][a-z0-9_]{0,30}$/.test(p.prefix) ||
        typeof p.projectId !== 'string' ||
        !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-8][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(p.projectId) ||
        !['read','write'].includes(p.mode)) fail('invalid_profile');
    if (all.some(x => x.alias === canonical(p.alias) || x.prefix === p.prefix || x.projectId === p.projectId)) {
      fail('profile_conflict');
    }
    all.push(Object.freeze({ ...p }));
  }
  return Object.freeze(all);
}

function profilePath(allowPath) {
  return path.join(path.dirname(allowPath), 'sm-projects.json');
}

function readLocal(file) {
  let fd;
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > 8192) fail('unsafe_profile_file');
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const actual = fs.fstatSync(fd);
    if (stat.ino !== actual.ino || stat.dev !== actual.dev || actual.size > 8192 ||
        (process.platform !== 'win32' && (actual.uid !== process.getuid() || (actual.mode & 0o022)))) {
      fail('unsafe_profile_file');
    }
    return JSON.parse(fs.readFileSync(fd, 'utf8'));
  } catch (e) {
    if (e.code === 'ENOENT') return undefined;
    fail('profile_file_unreadable');
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

export function readProjectProfiles(allowPath = defaultSecretsManagerAllowPath()) {
  const local = readLocal(profilePath(allowPath));
  return projectProfiles(local === undefined ? [] : local);
}

// Resolving a label never authorizes a request. The collector still checks
// the machine allowlist. Built-ins can be used in offline form previews.
export function resolveSmProject(raw, allowPath = defaultSecretsManagerAllowPath()) {
  const name = canonical(raw);
  const known = builtin.find(p => p.alias === name);
  if (known) return known;
  const found = readProjectProfiles(allowPath).find(p => p.alias === name);
  if (!found) fail('unknown_project');
  const allow = validateSecretsManagerAllowConfig(readLocal(allowPath));
  if (!allow.allowed_project_ids.includes(found.projectId)) fail('project_not_allowed');
  return found;
}

export function updateProjectProfile({ add, remove, approved }, allowPath = defaultSecretsManagerAllowPath()) {
  if (approved !== true || (add === undefined) === (remove === undefined)) fail('profile_approval_required');
  const dir = path.dirname(allowPath);
  const file = profilePath(allowPath);
  const lock = file + '.lock';
  const tmp = file + '.' + randomUUID() + '.tmp';
  let locked = false, created = false;
  try {
    if (!fs.lstatSync(dir).isDirectory()) fail('unsafe_profile_directory');
    fs.closeSync(fs.openSync(lock, 'wx', 0o600));
    locked = true;
    const existing = readProjectProfiles(allowPath).slice(builtin.length);
    let next;
    if (add !== undefined) {
      next = projectProfiles([...existing, add]).slice(builtin.length);
      const allow = validateSecretsManagerAllowConfig(readLocal(allowPath));
      if (!allow.allowed_project_ids.includes(add.projectId)) fail('project_not_allowed');
    } else {
      next = existing.filter(p => p.alias !== remove);
      if (next.length === existing.length) fail('unknown_project');
    }
    const fd = fs.openSync(tmp, 'wx', 0o600);
    created = true;
    try {
      fs.writeFileSync(fd, JSON.stringify(next) + '\n');
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    fs.renameSync(tmp, file);
    created = false;
    return { ok: true, custom_profiles: next.length };
  } catch (error) {
    if (error instanceof ProjectProfileError) throw error;
    fail('profile_update_failed');
  } finally {
    if (created) fs.unlinkSync(tmp);
    if (locked) fs.unlinkSync(lock);
  }
}
