#!/usr/bin/env node
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { SM_DEFAULT_PROJECTS, SM_RESOLVE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { buildSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';
import { collectSecretsManagerMachineBundle, SecretsManagerTokenCollectorError } from '../src/secrets-manager-token-collector.mjs';
import { SmNoteError, readSmNote, validNoteLookup } from '../src/secrets-manager-note.mjs';

const PROJECTS = new Map([['private-hq', SM_DEFAULT_PROJECTS.private_hq], ['mivia', SM_DEFAULT_PROJECTS.mivia]]);
function reject(code) { return { ok: false, code }; }

export async function runNoteCli(args, { collect = () => collectSecretsManagerMachineBundle(buildSecretsManagerLiveScope()), read = readSmNote } = {}) {
  const [action, ...options] = args;
  // No token collection, stdin handling, or vendor call on the write path.
  if (action === 'write') return reject('note_write_requires_atomic_backend');
  if (action !== 'read') return reject('usage');
  const spec = new Map([['--project', true], ['--id', true], ['--key', true],
    ['--show-untrusted-note', false], [SM_RESOLVE_APPROVAL_FLAG, false]]);
  const parsed = new Map();
  for (let i = 0; i < options.length; i++) {
    const flag = options[i];
    if (!spec.has(flag) || parsed.has(flag)) return reject('usage');
    if (!spec.get(flag)) parsed.set(flag, true);
    else {
      const value = options[++i];
      if (!value || value.startsWith('--')) return reject('usage');
      parsed.set(flag, value);
    }
  }
  if (!parsed.has(SM_RESOLVE_APPROVAL_FLAG)) return reject('approval_flag_required');
  const projectId = PROJECTS.get(parsed.get('--project'));
  const opts = { projectId, secretId: parsed.get('--id'), key: parsed.get('--key'),
    show: parsed.has('--show-untrusted-note') };
  if (!validNoteLookup(opts)) return reject('invalid_target');
  try {
    const { allow, accessToken } = await collect();
    return await read({ ...opts, allow, accessToken });
  } catch (error) {
    return reject(error instanceof SmNoteError || error instanceof SecretsManagerTokenCollectorError ?
      error.code : 'note_read_failed');
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const result = await runNoteCli(process.argv.slice(2));
  process.stdout.write(JSON.stringify(result) + '\n');
  process.exitCode = result.ok ? 0 : 1;
}
