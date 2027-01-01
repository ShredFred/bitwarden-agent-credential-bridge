import { ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { Readable } from 'node:stream';
import { types } from 'node:util';

// Trusted owner code constructs the controller and grants one session to an
// adapter. Never deserialize a controller, grant, caller or executor from RPC.
const publicLabel = /^[a-z][a-z0-9_-]{0,47}$/;
const uuidLike = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const modes = new Set(['read', 'write']);
const errorCodes = new WeakMap();
export class ActionAccessError extends Error {
  constructor(code) {
    super(code);
    this.name = 'ActionAccessError';
    this.code = code;
  }
}
function fault(code) {
  const err = new ActionAccessError(code);
  errorCodes.set(err, code);
  return err;
}
function check(condition, code = 'access_invalid') {
  if (!condition) throw fault(code);
}
function label(value) {
  check(typeof value === 'string' && publicLabel.test(value) && !uuidLike.test(value));
  return value;
}
function count(value, upper) {
  check(Number.isSafeInteger(value) && value >= 1 && value <= upper);
  return value;
}
function record(obj, fields, optional = []) {
  check(obj && typeof obj === 'object' && !types.isProxy(obj) &&
    Object.getPrototypeOf(obj) === Object.prototype);
  check(fields.every(k => Object.hasOwn(obj, k)));
  for (const k of Reflect.ownKeys(obj)) {
    check((fields.includes(k) || optional.includes(k)) &&
      Object.hasOwn(Object.getOwnPropertyDescriptor(obj, k), 'value'));
  }
  return obj;
}
function entries(array) {
  check(!types.isProxy(array) && Array.isArray(array) &&
    Object.getPrototypeOf(array) === Array.prototype &&
    Reflect.ownKeys(array).length === count(array.length, 64) + 1);
  for (let i = 0; i < array.length; i++) {
    check(Object.getOwnPropertyDescriptor(array, i)?.value !== undefined);
  }
  return array;
}

function readProfiles(profiles) {
  const byScope = new Map(), accounts = new Map();
  for (const item of entries(profiles)) {
    const { project, profile, account, mode, actions } =
      record(item, ['project', 'profile', 'account', 'mode', 'actions']);
    const scope = label(project) + ':' + label(profile);
    check(!byScope.has(scope) && modes.has(mode));
    const owner = project + ':' + mode;
    check(!accounts.has(label(account)) || accounts.get(account) === owner, 'account_conflict');
    accounts.set(account, owner);
    const rules = new Map();
    for (const rule of entries(actions)) {
      const { name, alias, effect, requireApproval = false } =
        record(rule, ['name', 'alias', 'effect'], ['requireApproval']);
      check(!rules.has(label(name)) && modes.has(effect) && typeof requireApproval === 'boolean');
      check(effect !== 'write' || mode === 'write', 'write_forbidden');
      rules.set(name, Object.freeze({ name, alias: label(alias), effect,
        prompt: requireApproval || effect === 'write' }));
    }
    byScope.set(scope, { project, profile, account, mode, rules });
  }
  return byScope;
}

// Only data that can be copied without invoking user code may cross the
// approval boundary. Compare a fresh snapshot after consent and at dispatch.
function snapshot(input) {
  let left = 512, budget = 16_384;
  function clone(value, depth) {
    check(--left >= 0 && depth <= 8, 'input_invalid');
    if (typeof value === 'string') {
      budget -= Buffer.byteLength(value);
      check(budget >= 0, 'input_invalid');
      return value;
    }
    if (value === null || typeof value === 'boolean' || Number.isFinite(value)) return value;
    check(value && typeof value === 'object' && !types.isProxy(value), 'input_invalid');
    if (Array.isArray(value)) {
      return Object.freeze(entries(value).map(v => clone(v, depth + 1)));
    }
    const keys = Reflect.ownKeys(value);
    check(Object.getPrototypeOf(value) === Object.prototype && keys.length <= 64 &&
      keys.every(k => typeof k === 'string' && k.length <= 128 &&
        Object.hasOwn(Object.getOwnPropertyDescriptor(value, k), 'value')), 'input_invalid');
    return Object.freeze(Object.fromEntries(keys.map(k => [k, clone(value[k], depth + 1)])));
  }
  check(input && typeof input === 'object' && !types.isProxy(input) && !Array.isArray(input),
    'input_invalid');
  return clone(input, 0);
}

function childPeer(child) {
  check(child && typeof child === 'object' && !types.isProxy(child) &&
    child instanceof ChildProcess && Number.isSafeInteger(child.pid) && child.pid > 0 &&
    child.stdout instanceof Readable && child.stdio?.[1] === child.stdout, 'caller_unverified');
  const pid = child.pid, pipe = child.stdout;
  // Node owns this child's process handle. Never look up a process by an
  // agent-provided PID, accept an independent socket, or hand the handle out.
  return { caller: pipe, live() {
    if (child.pid !== pid || child.stdout !== pipe || child.exitCode !== null ||
        child.signalCode !== null || child.killed) return false;
    try { process.kill(pid, 0); return true; } catch { return false; }
  } };
}

/**
 * Local host API. Public labels identify a policy slot only, never a vault id,
 * secret key, endpoint, username or other private inventory. Each account label
 * must map to a distinct least-privilege machine account in the local resolver.
 */
export function createActionAccess({
  profiles, prompt, auditLimit = 256, approvalTimeoutMs = 30_000,
  maxConcurrent = 8,
}) {
  const owners = readProfiles(profiles);
  const projects = new Set([...owners.values()].map(item => item.project));
  count(auditLimit, 4096);
  count(approvalTimeoutMs, 120_000);
  count(maxConcurrent, 64);
  check(prompt === undefined || typeof prompt === 'function');
  const grants = new Set(), callers = new WeakSet(), jobs = new Map();
  const locked = new Set(), handlers = new Map(), events = [], unresolved = [];
  const observers = new Set();
  let active = 0;
  let approvalHandler = prompt;

  function log(id, grant, action, status) {
    // All non-constant fields in this log come from trusted validated profiles
    // or the host clock / RNG. Never copy client-provided strings or errors.
    events.push(Object.freeze({
      id, time: Date.now(), project: grant?.project ?? null,
      profile: grant?.profile ?? null, action: action?.name ?? null, status,
    }));
    if (events.length > auditLimit) events.splice(0, events.length - auditLimit);
    if (status === 'outcome_unknown') {
      unresolved.push(events.at(-1));
      if (unresolved.length > auditLimit) unresolved.shift();
    }
    for (const fn of observers) {
      try { fn(); } catch { /* a display failure cannot change a decision */ }
    }
  }

  function cancel(job, reason) {
    if (job.abort.signal.aborted) return;
    job.state = job.sent ? 'outcome_unknown' : 'cancelled';
    job.abort.abort(fault(reason));
  }

  function close(grant, reason) {
    if (grant.closed) return;
    grant.closed = reason;
    grants.delete(grant);
    clearTimeout(grant.expire);
    grant.caller.off('close', grant.disconnect);
    grant.child?.off('exit', grant.disconnect);
    for (const job of jobs.values()) {
      if (job.grant === grant) cancel(job, reason);
    }
    log(grant.id, grant, undefined, reason);
  }

  function verify(grant, caller) {
    check(grant.caller === caller, 'caller_denied');
    if (!grant.closed && (caller.destroyed || !grant.live())) close(grant, 'caller_closed');
    if (!grant.closed && (performance.now() >= grant.deadline || Date.now() >= grant.expiresAt)) {
      close(grant, 'session_expired');
    }
    if (grant.closed) throw fault(grant.closed);
    check(!locked.has(grant.project), 'project_locked');
  }

  function wakeQueue() {
    for (const job of jobs.values()) {
      if (active >= maxConcurrent) return;
      if (job.state !== 'queued' || job.abort.signal.aborted) continue;
      job.state = 'ready';
      active++;
      job.slot = true;
      job.wake();
    }
  }

  async function run(grant, caller, request, execute) {
    const id = randomUUID();
    let action, job, approvalTimer;
    try {
      verify(grant, caller);
      record(request, ['name', 'input']);
      action = grant.actions.get(request.name);
      check(action && typeof execute === 'function', 'action_denied');
      check(grant.remaining > 0, 'quota_exhausted');
      check(jobs.size < 128, 'queue_full');
      const input = snapshot(request.input);
      const unchanged = () => {
        record(request, ['name', 'input']);
        check(request.name === action.name && JSON.stringify(snapshot(request.input)) ===
          JSON.stringify(input), 'parameters_changed');
      };
      // Reserve before the first await. Rejection, timeout and failure spend
      // the use; retries require another approved use.
      grant.remaining--;
      const abort = new AbortController(), { signal } = abort;
      job = { grant, action, id, abort, state: 'queued', sent: false, slot: false };
      const ready = new Promise(resolve => { job.wake = resolve; });
      const stopped = new Promise((_, reject) => {
        signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
      jobs.set(id, job);
      grant.expire.ref();
      log(id, grant, action, 'queued');
      wakeQueue();
      await Promise.race([ready, stopped]);
      const recheck = () => {
        signal.throwIfAborted();
        verify(grant, caller);
        unchanged();
      };
      recheck();
      if (action.prompt) {
        check(typeof approvalHandler === 'function', 'approval_required');
        job.state = 'awaiting_approval';
        job.approvalExpiresAt = Math.min(grant.expiresAt, Date.now() + approvalTimeoutMs);
        log(id, grant, action, job.state);
        const preview = Object.freeze({ id, project: grant.project, profile: grant.profile,
          target: action.alias, action: action.name, effect: action.effect,
          fields: Object.keys(input).length, uses: 1 });
        const limit = performance.now() + approvalTimeoutMs;
        approvalTimer = setTimeout(() => cancel(job, 'approval_timeout'), approvalTimeoutMs);
        const allowed = await Promise.race([approvalHandler(preview, signal), stopped]);
        clearTimeout(approvalTimer);
        recheck();
        check(performance.now() < limit, 'approval_timeout');
        check(allowed === true, 'approval_denied');
      }
      job.state = 'running';
      log(id, grant, action, 'allowed');
      recheck();
      const markDispatched = () => {
        recheck();
        check(jobs.get(id) === job && !job.sent, 'dispatch_denied');
        job.sent = true;
        job.state = 'dispatched';
        log(id, grant, action, job.state);
        recheck();
      };
      const result = await Promise.race([execute(Object.freeze({
        signal, markDispatched, input, account: grant.account, alias: action.alias,
      })), stopped]);
      recheck();
      log(id, grant, action, 'completed');
      return result;
    } catch (error) {
      const code = errorCodes.get(error) ?? 'action_failed';
      log(id, grant, action, job?.sent ? 'outcome_unknown' : code);
      throw fault(code);
    } finally {
      clearTimeout(approvalTimer);
      if (job) {
        jobs.delete(id);
        if (![...jobs.values()].some(j => j.grant === grant)) grant.expire.unref();
        if (job.slot) active--;
        wakeQueue();
      }
    }
  }

  function issue(options, childMode) {
    const id = randomUUID();
    let owner;
    try {
      const peerKey = childMode ? 'child' : 'caller';
      const { project, profile, actions, ttlMs = 600_000, maxUses = 1 } =
        record(options, ['project', 'profile', 'actions', peerKey], ['ttlMs', 'maxUses']);
      owner = owners.get(label(project) + ':' + label(profile));
      check(owner, 'profile_denied');
      check(!locked.has(project), 'project_locked');
      const { caller, live } = childMode
        ? childPeer(options.child) : { caller: options.caller, live: () => true };
      check(!types.isProxy(caller) && caller instanceof Readable && !caller.destroyed &&
        !caller.remoteAddress && !callers.has(caller) && live(), 'caller_unverified');
      check(grants.size < 128, 'session_limit');
      const selected = new Map();
      for (const name of entries(actions)) {
        const rule = owner.rules.get(label(name));
        check(rule && !selected.has(name), 'action_denied');
        selected.set(name, rule);
      }
      count(ttlMs, 3_600_000);
      const grant = { id, project, profile, account: owner.account, caller, live,
        child: childMode ? options.child : undefined, actions: selected,
        remaining: count(maxUses, 1000), expiresAt: Date.now() + ttlMs,
        deadline: performance.now() + ttlMs };
      grant.disconnect = () => close(grant, 'caller_closed');
      grant.expire = setTimeout(() => close(grant, 'session_expired'), ttlMs);
      grant.expire.unref();
      callers.add(caller);
      grants.add(grant);
      caller.once('close', grant.disconnect);
      grant.child?.once('exit', grant.disconnect);
      log(id, grant, undefined, 'bound');
      return Object.freeze({
        project, profile,
        list(peer) {
          try {
            verify(grant, peer);
            check(grant.remaining > 0, 'quota_exhausted');
            return Object.freeze([...selected.keys()]);
          } catch (error) {
            log(id, grant, undefined, 'list_denied');
            throw error;
          }
        },
        run: (peer, request, execute) => run(grant, peer, request, execute),
        close: () => close(grant, 'session_closed'),
      });
    } catch (error) {
      log(id, owner, undefined, 'binding_denied');
      throw fault(errorCodes.get(error) ?? 'access_invalid');
    }
  }

  function lock(project) {
    check(projects.has(project), 'project_denied');
    if (locked.has(project)) return;
    locked.add(project);
    for (const grant of grants) if (grant.project === project) close(grant, 'project_locked');
    log(randomUUID(), { project }, undefined, 'project_locked');
    for (const handler of handlers.get(project) ?? []) {
      try {
        Promise.resolve(handler()).catch(() => {
          log(randomUUID(), { project }, undefined, 'cleanup_failed');
        });
      } catch {
        log(randomUUID(), { project }, undefined, 'cleanup_failed');
      }
    }
    handlers.delete(project);
  }

  return Object.freeze({
    bind: options => issue(options, false),
    bindChild: options => issue(options, true),
    lock,
    close() { for (const project of projects) lock(project); },
    onLock(project, handler) {
      check(projects.has(project) && !locked.has(project) && typeof handler === 'function');
      if (!handlers.has(project)) handlers.set(project, new Set());
      handlers.get(project).add(handler);
      return () => handlers.get(project)?.delete(handler);
    },
    stop(id) {
      const job = jobs.get(id);
      if (!job) return false;
      cancel(job, 'job_stopped');
      return true;
    },
    audit() { return events.slice(); },
    overview() {
      return {
        projects: [...projects].map(project => ({
          project, locked: locked.has(project), remote_revocation: 'not_verified',
        })),
        sessions: [...grants].map(g => ({
          id: g.id, project: g.project, profile: g.profile, expiresAt: g.expiresAt,
          remaining: g.remaining, binding: g.child ? 'child_pipe' : 'stream',
        })),
        jobs: [...jobs.values()].map(j => ({
          id: j.id, project: j.grant.project, profile: j.grant.profile,
          action: j.action.name, target: j.action.alias, state: j.state,
          expiresAt: j.state === 'awaiting_approval' ? j.approvalExpiresAt : j.grant.expiresAt,
        })),
        unresolved: unresolved.slice(),
        isolated: false, helper_vault_free: true,
        // These are in-process grants, never proof of a separate OS user.
        boundaries: {
          agent: { resolve_secret: false, edit_policy: false, execute: 'session_only' },
          owner: { resolve_secret: 'separate_sm_gate', edit_policy: 'local', execute: 'grant' },
          helper: { resolve_secret: false, edit_policy: false, execute: false },
          distinct_principal: 'not_verified',
        },
      };
    },
    subscribe(fn) {
      check(typeof fn === 'function');
      observers.add(fn);
      return () => observers.delete(fn);
    },
    attachApproval(handler) {
      check(!approvalHandler && typeof handler === 'function', 'approval_unavailable');
      approvalHandler = handler;
      return () => { if (approvalHandler === handler) approvalHandler = undefined; };
    },
  });
}
