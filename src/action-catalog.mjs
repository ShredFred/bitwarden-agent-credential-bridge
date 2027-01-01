import { types } from 'node:util';
import { AGENT_ERROR_CODES } from './bridge-browser-targeting.mjs';
import { validatePolicy } from './policy.js';

const integer = (minimum = 0, maximum = Number.MAX_SAFE_INTEGER) =>
  ({ type: 'integer', minimum, maximum });
const string = { type: 'string' };
const bool = { type: 'boolean' };
const choices = (values) => ({ type: 'string', enum: [...values] });
const object = (properties = {}, required = Object.keys(properties), additionalProperties = false) =>
  ({ type: 'object', properties, required, additionalProperties });
const ok = (fields = {}) => object({ ok: { const: true }, ...fields }, ['ok', ...Object.keys(fields)], true);
const actionErrors = ['access_denied', 'unknown_action', 'unsupported_contract', 'policy_review_required',
  'invalid_input', 'invalid_response', 'action_failed'];

function frozen(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) frozen(child);
    Object.freeze(value);
  }
  return value;
}

function contract(name, method, path, inputSchema, outputSchema, errorCodes = actionErrors) {
  return frozen({ version: 1, name, method, path, inputSchema, outputSchema, errorCodes });
}

// HTTP and browser discovery describe only the already bound policy. A descriptor
// is never an MCP grant. Only explicitly implemented actions below can run.
export function serviceContracts(service, rawPolicy) {
  const p = validatePolicy(rawPolicy);
  if (service.credential_class !== p.credential_class) throw new Error('contract_class_mismatch');
  const errors = ['invalid_request', 'session_closed', 'session_expired',
    'sensitive_response_blocked', 'not_found'];
  const status = contract('status', 'GET', '/status', object(),
    ok({ logged_in: bool, session_id: string, credential_class: string }), errors);
  if (p.credential_class === 'ssh') {
    return frozen([status, contract('exec', 'POST', '/exec',
      object({ command: choices(p.allowed_commands) }), ok({ command: string, output: string }),
      [...errors, 'command_denied', 'exec_failed'])]);
  }
  if (p.credential_class === 'ftp') {
    const paths = choices(p.allowed_paths);
    return frozen([status, ...p.allowed_ops.map((op) => op === 'list'
      ? contract('list', 'POST', '/list', object(), ok({ entries: { type: 'array', items: paths } }),
        [...errors, 'list_failed'])
      : contract('retr', 'POST', '/retr', object({ path: paths }), ok({ size: integer(), body: string }),
        [...errors, 'path_denied', 'retr_failed']))]);
  }
  if (p.credential_class === 'browser_form_login') {
    return frozen([contract('replay', p.replay_method, p.replay_path, object(),
      p.replay_path === '/api/me' ? ok({ role: string }) : string, [...errors, 'replay_failed'])]);
  }
  if (service.runtime !== 'http_broker') throw new Error('contract_class_mismatch');
  return frozen([contract('request', p.method, p.path, object(),
    ok({ service: string, message: string }),
    ['request_denied', 'upstream_failed', 'payload_too_large', 'invalid_request'])]);
}

export function browserContracts(ops, policy, staged = false, images = false) {
  const generation = integer(1);
  const selection = staged
    ? { generation, field_index: { const: 0 }, submit_index: { const: 1 } }
    : { generation, username_index: integer(), password_index: integer(), submit_index: integer() };
  const specs = {
    status: ['GET', object(), ok({ logged_in: bool })],
    contract: ['GET', object(), ok({ allowed_ops: { type: 'array', items: string } })],
    snapshot: ['GET', object(), ok({ generation, candidates: { type: 'array', items: object({}, [], true) } })],
    select_targets: ['POST', object(selection), ok({ generation, selected: bool })],
    inject_login: ['POST', object({ generation }, staged ? ['generation'] : []), ok({ logged_in: bool })],
    goto: ['POST', object({ path: choices(policy.allowed_paths) }), ok({ path: string, title: string })],
    read: ['POST', object({ path: { const: policy.success_path } }), ok({ state: choices(['ready', 'busy']) })],
    screenshot: ['GET', object(), { type: 'string', contentMediaType: 'image/png' }],
  };
  return frozen(ops.filter((op) => op !== 'screenshot' || images).map((op) => {
    if (!Object.hasOwn(specs, op)) throw new Error('unknown_browser_operation');
    const [method, input, output] = specs[op];
    return contract(op, method, '/' + op, input, output, AGENT_ERROR_CODES);
  }));
}

export const SERVICE_STATUS = contract('service_status', 'GET', '/v1/resource',
  object({ max_wait_ms: integer(100, 5000) }, []),
  object({ ok: bool, service: { const: 'fake-sample-api' }, target_mode: { const: 'simulation' } }));
export const GITHUB_QUOTA = contract('github_quota', 'GET', '/rate_limit', object(),
  object({ limit: integer(), remaining: integer(), reset: integer(1) }));

export function isRecord(value) {
  return value !== null && typeof value === 'object' && !types.isProxy(value)
    && Object.getPrototypeOf(value) === Object.prototype
    && Reflect.ownKeys(value).every((key) => {
      const field = Object.getOwnPropertyDescriptor(value, key);
      return typeof key === 'string' && field.enumerable && Object.hasOwn(field, 'value');
    });
}

// The executable catalog has a deliberately small, closed schema vocabulary.
// Reject an unfamiliar schema instead of treating it as unconstrained.
function validScalar(rule, value) {
  if (Object.hasOwn(rule, 'const')) return value === rule.const;
  if (rule.type === 'boolean') return typeof value === 'boolean';
  if (rule.type === 'integer') return Number.isSafeInteger(value)
    && value >= rule.minimum && value <= rule.maximum;
  return false;
}

function checkedFields(schema, raw, project = false) {
  if (!isRecord(raw) || schema.type !== 'object' || schema.additionalProperties !== false
    || schema.required.some((field) => !Object.hasOwn(raw, field))
    || (!project && Object.keys(raw).some((field) => !Object.hasOwn(schema.properties, field)))) {
    return null;
  }
  const clean = {};
  for (const [field, rule] of Object.entries(schema.properties)) {
    if (!Object.hasOwn(raw, field)) continue;
    if (!validScalar(rule, raw[field])) return null;
    clean[field] = raw[field];
  }
  return Object.freeze(clean);
}

export function projectActionResult(action, raw) {
  if (action !== SERVICE_STATUS && action !== GITHUB_QUOTA) return null;
  const result = checkedFields(action.outputSchema, raw, true);
  if (!result || (action === GITHUB_QUOTA && result.remaining > result.limit)) return null;
  return result;
}

export function checkAction(catalog, name, input, version = 1) {
  if (version !== 1) return { ok: false, code: 'unsupported_contract', rule: 'contract.version' };
  const action = catalog.find((entry) => entry.name === name);
  if (!action) return { ok: false, code: 'unknown_action', rule: 'scope.allowed_actions' };
  if (action.version !== version || (action !== SERVICE_STATUS && action !== GITHUB_QUOTA)) {
    return { ok: false, code: 'unsupported_contract', rule: 'contract.version' };
  }
  const args = checkedFields(action.inputSchema, input);
  if (!args) return { ok: false, code: 'invalid_input', rule: 'contract.inputSchema' };
  return { ok: true, action, args };
}

export function explainAction(catalog, name, input, version) {
  const decision = checkAction(catalog, name, input, version);
  if (decision.ok) return { ok: true, decision: 'allowed', rule: 'contract.accepted' };
  return { ...decision, decision: 'denied' };
}

// Compare each complete permission against a single pre-existing grant. Taking
// the union of columns would miss a new method/path or command/host pairing.
const SETS = new Set(['allowed_commands', 'allowed_ops', 'allowed_paths', 'hidden_fields']);
const LIMITS = new Set(['session_ttl_ms', 'idle_ttl_ms', 'max_redirect_hops']);
function normalizePolicies(raw) {
  const items = Array.isArray(raw) ? raw : [raw];
  if (items.length > 64) throw new Error('policy_limit');
  return items.map(validatePolicy);
}

function changes(prior, next) {
  return Object.keys(next).filter((key) => {
    if (LIMITS.has(key)) return !Object.hasOwn(prior, key) || next[key] > prior[key];
    if (SETS.has(key)) return next[key].some((value) => !prior[key]?.includes(value));
    return prior[key] !== next[key];
  }).sort();
}

export function comparePolicyRights(before, after) {
  let prior;
  let next;
  try {
    prior = normalizePolicies(before);
    next = normalizePolicies(after);
  } catch {
    return { ok: false, code: 'invalid_policy', review_required: true };
  }
  const expansions = [];
  for (const [index, item] of next.entries()) {
    const matches = prior.filter((p) => p.service === item.service && p.version === item.version);
    const fields = matches.map((p) => changes(p, item))
      .sort((a, b) => a.length - b.length || a.join().localeCompare(b.join()))[0] ?? ['service'];
    if (fields.length === 0) continue;
    const method = item.method ?? item.replay_method;
    expansions.push({ index, fields, ...(method ? { method } : {}) });
  }
  return { ok: true, review_required: expansions.length > 0, expansions };
}

export function requireReviewedPolicy(approved, candidate) {
  let policy;
  try { policy = validatePolicy(candidate); }
  catch { throw new Error('policy_review_required'); }
  const result = comparePolicyRights(approved, policy);
  if (!result.ok || result.review_required) throw new Error('policy_review_required');
  return policy;
}
