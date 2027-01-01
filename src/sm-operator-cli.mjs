import { parseArgs } from 'node:util';
import { SM_RESOLVE_APPROVAL_FLAG, SM_WRITE_APPROVAL_FLAG } from './secrets-manager-defaults.mjs';

const read = SM_RESOLVE_APPROVAL_FLAG.slice(2);
const write = SM_WRITE_APPROVAL_FLAG.slice(2);
const flag = { type: 'boolean' };
const text = { type: 'string' };
const readFlags = { [read]: flag, 'approve-read': flag, approve: { ...flag, short: 'y' } };
const writeFlags = { [write]: flag, 'approve-write': flag };
const pair = { project: text, service: text, title: text, info: text };
const specs = new Map([
  ['presets', {}],
  ['exists', readFlags],
  ['note', readFlags],
  ['search', { ...readFlags, mode: text }],
  ['ask', { ...writeFlags, 'public-user': flag }],
  ['ask-pair', { ...writeFlags, ...pair, 'public-user': flag }],
  ['ensure', { [read]: flag, 'approve-read': flag, ...writeFlags, ...pair, 'public-user': flag }],
]);

// Parse once, before invoking any backend, dialog or discovery code. The only
// command combining scopes is ensure, whose read-only form never opens a dialog.
export function parseOperatorCommand(argv) {
  const [cmd, ...args] = argv;
  if (!specs.has(cmd)) throw new TypeError('usage');
  const { values, positionals, tokens } = parseArgs({
    args, options: specs.get(cmd), allowPositionals: true, tokens: true,
  });
  const names = tokens.filter(t => t.kind === 'option').map(t => t.name);
  if (new Set(names).size !== names.length) throw new TypeError('duplicate_flag');
  const reads = [values[read], values['approve-read'], values.approve].filter(Boolean).length;
  const writes = [values[write], values['approve-write']].filter(Boolean).length;
  const needsRead = ['exists', 'note', 'search', 'ensure'].includes(cmd);
  const needsWrite = ['ask', 'ask-pair'].includes(cmd);
  if (reads > 1 || writes > 1) throw new TypeError('duplicate_flag');
  if ((needsRead && !reads) || (needsWrite && !writes)) throw new TypeError('approval_required');

  if (cmd === 'presets' && !positionals.length) return { cmd };
  if (needsRead && cmd !== 'ensure' && positionals.length === 2) {
    return { cmd, project: positionals[0], target: positionals[1], mode: values.mode };
  }
  const opts = { cmd, write: writes === 1, exposeUser: values['public-user'] === true };
  if ((cmd === 'ask' || cmd === 'ensure') && positionals.length === 1 &&
      !Object.keys(pair).some(k => k in values)) return { ...opts, preset: positionals[0] };
  if ((cmd === 'ask-pair' || cmd === 'ensure') && !positionals.length &&
      values.project && /^[a-z][a-z0-9_-]{0,32}$/.test(values.service ?? '')) {
    return { ...opts, project: values.project, service: values.service, title: values.title, info: values.info };
  }
  throw new TypeError('usage');
}

export function buildEntryForm(request, profile, preset) {
  const publiclyVisible = request.exposeUser === true;
  if (preset) {
    return {
      ...preset,
      info: publiclyVisible ? preset.info : 'All values stay private. The agent receives field names and status only.',
      fields: preset.fields.map(field => {
        if (field.kind !== 'text' || field.secret === true) return field;
        return { ...field, secret: !publiclyVisible, hint: publiclyVisible ? 'Visible to agent' : 'Hidden from agent' };
      }),
    };
  }
  const stem = profile.prefix + '_' + request.service;
  return {
    version: 1, project: profile.alias, title: request.title || request.service + ' login',
    info: request.info || 'Enter the username and password locally. Check visibility before saving.',
    fields: [
      { sm_key: stem + '_user', label: 'Username', kind: 'text', secret: !publiclyVisible },
      { sm_key: stem + '_pass', label: 'Password', kind: 'password', secret: true, min_length: 8 },
    ],
  };
}
