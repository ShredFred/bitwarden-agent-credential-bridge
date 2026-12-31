import { validSecretNameQuery, matchSecretNames } from './sm-secret-name-search.mjs';

const KEY = /^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/;
const PREFIX = /^[a-zA-Z][a-zA-Z0-9_.-]{0,120}_$/;
const error = code => ({ ok: false, code });

// A query can disclose only presence or counts. Human-only search results go
// directly into the native display adapter, never to stdout or process args.
export async function querySmMetadata({ cmd, target, mode = 'contains' }, store, display) {
  if (typeof target !== 'string') return error('usage');
  if (cmd === 'note') {
    if (!KEY.test(target)) return error('invalid_key');
    try {
      const note = await store.note(target);
      if (typeof note === 'boolean') return { ok: true, note_present: note };
    } catch { /* No raw provider or user-authored text, even on failure. */ }
    return { ok: false, note_present: null, code: 'note_unknown' };
  }
  if (cmd === 'search') {
    if (!validSecretNameQuery(target, mode)) return error('invalid_search');
    const matches = matchSecretNames((await store.list()).map(row => row.key), target, mode);
    if (await display(matches) !== true) return error('dialog_failed');
    return { ok: true, matching_count: matches.matching_count, truncated: matches.truncated };
  }
  if (cmd !== 'exists') return error('usage');
  if (target.startsWith('prefix:')) {
    const prefix = target.slice('prefix:'.length);
    if (!PREFIX.test(prefix)) return error('invalid_prefix');
    const count = (await store.list()).filter(row => row.key.startsWith(prefix)).length;
    return { ok: true, exists: count > 0, matching_count: count };
  }
  if (!KEY.test(target)) return error('invalid_key');
  const matches = (await store.list([target])).filter(row => row.key === target);
  if (matches.length > 1) return error('secret_ambiguous');
  return { ok: true, exists: matches.length === 1 };
}
