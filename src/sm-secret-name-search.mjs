// Match only metadata names from an already authorized project; never secret values.
const safeName = /^[\p{L}\p{N} ._\p{Pd}]{1,160}$/u;
const normalize = (s) => s.normalize('NFKC').toLowerCase().replace(/[\p{Pd}\s_]+/gu, '-');
const regexShape = /^\^?(?:[\p{L}\p{N} _\p{Pd}]|\\\.|\.\*)+\$?$/u;
export function validSecretNameQuery(query, mode = 'contains') {
  if (typeof query !== 'string' || query.length > 64 || query !== query.trim() ||
      (query.match(/[\p{L}\p{N}]/gu)?.length ?? 0) < 3) return false;
  if (mode === 'contains' || mode === 'prefix') return safeName.test(query);
  return mode === 'regex' && regexShape.test(query) && (query.match(/\.\*/g)?.length ?? 0) <= 1;
}
export function matchSecretNames(names, query, mode = 'contains') {
  if (!validSecretNameQuery(query, mode)) throw new TypeError('invalid_search');
  const term = normalize(query);
  const regex = mode === 'regex' ? new RegExp(term, 'u') : null;
  const matches = [...new Set(names.filter((name) => {
    if (typeof name !== 'string' || !safeName.test(name)) return false;
    const candidate = normalize(name);
    if (regex) return regex.test(candidate);
    return mode === 'prefix' ? candidate.startsWith(term) : candidate.includes(term);
  }))].sort();
  return { matching_keys: matches.slice(0, 20), matching_count: matches.length,
    truncated: matches.length > 20 };
}
