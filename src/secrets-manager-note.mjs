import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { resolveBwsExecutable } from './secrets-manager-bws-adapter.mjs';
import { isProjectAllowed, resolveBwsServerOptions } from './secrets-manager-allow-config.mjs';

const exec = promisify(execFile);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const KEY = /^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/;
const TIMEOUT_MS = 90_000;
const UNSAFE_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/u;
const LOCAL_ENV = ['PATH', 'Path', 'SystemRoot', 'WINDIR', 'USERPROFILE', 'HOME',
  'LOCALAPPDATA', 'APPDATA', 'TEMP', 'TMP', 'TMPDIR', 'XDG_CONFIG_HOME'];

export class SmNoteError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export function validNoteLookup({ projectId, secretId, key }) {
  return typeof projectId === 'string' && UUID.test(projectId) &&
    typeof secretId === 'string' && UUID.test(secretId) &&
    typeof key === 'string' && KEY.test(key);
}

async function runBws(file, args, accessToken) {
  // Machine token is scoped to the child environment, never on argv or in
  // the agent environment/transcript. No shell, vendor stdout/stderr is private.
  const env = Object.fromEntries(LOCAL_ENV.filter(name => process.env[name] !== undefined)
    .map(name => [name, process.env[name]]));
  env.BWS_ACCESS_TOKEN = accessToken;
  try {
    const { stdout } = await exec(file, args, {
      env, encoding: 'utf8', windowsHide: true, timeout: TIMEOUT_MS, maxBuffer: 64 * 1024,
    });
    return stdout;
  } finally {
    delete env.BWS_ACCESS_TOKEN;
  }
}

export async function readSmNote(options, run = runBws) {
  const { projectId, secretId, key, allow, accessToken, show = false } = options;
  if (!validNoteLookup(options)) throw new SmNoteError('invalid_target');
  if (!isProjectAllowed(allow, projectId)) throw new SmNoteError('project_not_allowed');
  if (typeof accessToken !== 'string' || accessToken.length < 16 || accessToken.length > 8192) {
    throw new SmNoteError('invalid_token');
  }

  const args = ['secret', 'get', secretId.toLowerCase(), '--output', 'json'];
  const { serverUrlArg } = resolveBwsServerOptions(allow);
  if (serverUrlArg) args.push('--server-url', serverUrlArg);
  let raw;
  try {
    raw = await run(resolveBwsExecutable(), args, accessToken);
  } catch {
    // execFile errors can contain the child command, stdout and stderr.
    throw new SmNoteError('secret_get_failed');
  }
  let record;
  try {
    record = JSON.parse(raw);
  } catch {
    throw new SmNoteError('invalid_response');
  } finally {
    raw = undefined;
  }
  if (!record || Array.isArray(record) ||
      typeof record.id !== 'string' || record.id.toLowerCase() !== secretId.toLowerCase() ||
      typeof record.projectId !== 'string' || record.projectId.toLowerCase() !== projectId.toLowerCase() ||
      record.key !== key || typeof record.note !== 'string' || record.note.length > 10_000 ||
      typeof record.value !== 'string' || !record.value) {
    throw new SmNoteError('target_or_response_mismatch');
  }
  const note = record.note;
  const value = record.value;
  record = undefined;
  if (!show) return { ok: true, notePresent: note.length > 0 };
  // A note is user-provided data, never a command. Block known accidental
  // credential copies and terminal formatting. This cannot identify all PII.
  if (note.includes(value) || note.includes(accessToken) || UNSAFE_CHARS.test(note)) {
    throw new SmNoteError('note_output_blocked');
  }
  return { ok: true, notePresent: note.length > 0, untrustedNote: note };
}
