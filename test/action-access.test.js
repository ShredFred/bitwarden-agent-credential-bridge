import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { PassThrough } from 'node:stream';
import { setTimeout as pause } from 'node:timers/promises';
import { createActionAccess } from '../src/action-access.mjs';

const read = { name: 'status', alias: 'service', effect: 'read' };
const write = { name: 'update', alias: 'service', effect: 'write' };
const reader = { project: 'business', profile: 'worker', mode: 'read', account: 'reader', actions: [read] };
const writer = { ...reader, profile: 'admin', account: 'writer', mode: 'write', actions: [write] };
const personal = { ...reader, project: 'personal', account: 'private' };
function setup(t, config = {}) {
  const host = createActionAccess({ profiles: [reader, writer, personal], ...config });
  t.after(() => host.close());
  return host;
}
function grant(overrides = {}) {
  return { caller: new PassThrough(), project: 'business', profile: 'worker',
    actions: ['status'], ...overrides };
}
function start(host, params = {}) {
  const options = grant(params);
  const session = host.bind(options);
  return {
    session, caller: options.caller, invoke: (fn, input = {}) => session.run(
      options.caller, { name: options.actions[0], input }, fn,
    ),
  };
}
const admin = { profile: 'admin', actions: ['update'] };
const never = () => new Promise(() => {});
const run = async ({ account, markDispatched }) => {
  markDispatched();
  return account;
};

test('read-only machine cannot write or auto-switch account and repository can only narrow', async t => {
  assert.throws(() => createActionAccess({ profiles: [{ ...reader, actions: [write] }] }),
    { code: 'write_forbidden' });
  assert.throws(() => createActionAccess({ profiles: [reader, { ...writer, account: 'reader' }] }),
    { code: 'account_conflict' });
  const host = setup(t);
  const worker = start(host);
  assert.throws(() => host.bind(grant({ actions: ['update'] })), { code: 'action_denied' });
  assert.throws(() => host.bind(grant({ target: 'extra' })), { code: 'access_invalid' });
  assert.throws(() => host.bind(grant({ caller: worker.caller, ...admin })), { code: 'caller_unverified' });
  await assert.rejects(worker.session.run(worker.caller, { name: 'update', input: {} }, run),
    { code: 'action_denied' });
  assert.equal(await worker.invoke(run), 'reader');
});

test('same action and alias resolve in distinct project scope. No caller crossing or replay', async t => {
  const host = setup(t);
  const worker = start(host), own = start(host, { project: 'personal' });
  assert.deepEqual(worker.session.list(worker.caller), ['status']);
  assert.throws(() => worker.session.list(own.caller), { code: 'caller_denied' });
  await assert.rejects(worker.session.run(own.caller, { name: 'status', input: {} }, run),
    { code: 'caller_denied' });
  assert.equal(await own.invoke(run), 'private');
  const first = worker.invoke(run);
  await assert.rejects(worker.invoke(run), { code: 'quota_exhausted' });
  assert.equal(await first, 'reader');
  assert.throws(() => worker.session.list(worker.caller), { code: 'quota_exhausted' });
});

test('parent-bound OS pipe admits only the approved child and dies with it', async t => {
  const host = setup(t);
  function fixture() {
    const peer = spawn(process.execPath, ['-e',
      'process.stdout.write("ready"); process.stdin.resume()'], {
      env: {}, stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true,
    });
    t.after(() => { if (peer.exitCode === null) peer.kill(); });
    return peer;
  }
  const first = fixture(), second = fixture();
  await Promise.all([once(first.stdout, 'data'), once(second.stdout, 'data')]);
  const { caller, ...options } = grant({ maxUses: 2 });
  const session = host.bindChild({ ...options, child: first });
  assert.equal(host.overview().sessions[0].binding, 'child_pipe');
  assert.equal(host.overview().isolated, false);
  assert.equal(host.overview().helper_vault_free, true);
  assert.throws(() => host.bindChild({ ...options, child: { pid: first.pid, stdout: caller } }),
    { code: 'caller_unverified' });
  assert.throws(() => session.list(second.stdout), { code: 'caller_denied' });
  await assert.rejects(session.run(second.stdout, { name: 'status', input: {} }, run),
    { code: 'caller_denied' });
  assert.deepEqual(session.list(first.stdout), ['status']);
  assert.equal(await session.run(first.stdout, { name: 'status', input: {} }, run), 'reader');
  const exit = once(first, 'exit');
  first.stdin.end();
  await exit;
  assert.throws(() => session.list(first.stdout), { code: 'caller_closed' });
});

test('closed pipe, expired grant or forged caller cannot start any operation', async t => {
  const host = setup(t);
  for (const spoof of [{}, null, 123, 'stream', { isTrusted: true }]) {
    assert.throws(() => host.bind(grant({ caller: spoof })), { code: 'caller_unverified' });
  }
  const short = start(host, { ttlMs: 8 });
  await pause(25);
  await assert.rejects(short.invoke(run), { code: 'session_expired' });
  const closed = start(host);
  closed.caller.destroy();
  await assert.rejects(closed.invoke(run), { code: 'caller_closed' });
});

test('single-purpose approval binds immutable input, one dispatch and no automatic consent', async t => {
  let asked = 0;
  const host = setup(t, { prompt(preview) {
    assert.equal(preview.project, 'business');
    assert.equal(preview.target, 'service');
    assert.equal(preview.effect, 'write');
    assert.equal(preview.uses, 1);
    assert.equal(preview.fields, 1);
    assert.ok(!JSON.stringify(preview).includes('synthetic-input'));
    asked++;
    return true;
  } });
  const w = start(host, admin);
  const result = await w.invoke(({ markDispatched, input }) => {
    assert.equal(input.key, 'synthetic-input');
    assert.ok(Object.isFrozen(input));
    markDispatched();
    assert.throws(markDispatched, { code: 'dispatch_denied' });
    return 'done';
  }, { key: 'synthetic-input' });
  assert.equal(result, 'done');
  assert.equal(asked, 1);
  const silent = start(setup(t), admin);
  await assert.rejects(silent.invoke(run, { approved: true }), { code: 'approval_required' });
});

test('cancellation, pending field changes and timeouts all prevent writes', async t => {
  let invoked = false;
  const op = () => { invoked = true; };
  const input = { old: { number: 1 } };
  const editor = start(setup(t, { prompt() { input.old.number = 2; return true; } }), admin);
  await assert.rejects(editor.invoke(op, input), { code: 'parameters_changed' });
  const denied = start(setup(t, { prompt: () => false }), admin);
  await assert.rejects(denied.invoke(op), { code: 'approval_denied' });
  const slow = start(setup(t, { prompt: never, approvalTimeoutMs: 12 }), admin);
  await assert.rejects(slow.invoke(op), { code: 'approval_timeout' });
  assert.equal(invoked, false);
});

test('project lock aborts approval, active, and queued calls before cleanup without affecting others', async t => {
  const host = setup(t, { prompt: never, maxConcurrent: 2 });
  const pending = start(host, admin);
  const worker = start(host, { maxUses: 3 }), other = start(host, { project: 'personal' });
  let cleaned = 0, queuedRan = false, delivered;
  host.onLock('business', () => { cleaned++; });
  const sent = worker.invoke(({ signal, markDispatched }) => {
    delivered = signal;
    markDispatched();
    return never();
  });
  const waiting = pending.invoke(run);
  const queued = worker.invoke(() => { queuedRan = true; });
  await pause(2);
  assert.deepEqual(host.overview().jobs.map(j => j.state), ['dispatched', 'awaiting_approval', 'queued']);
  host.lock('business');
  host.lock('business');
  assert.equal(delivered.aborted, true);
  assert.equal(cleaned, 1);
  await Promise.all([sent, waiting, queued].map(p => assert.rejects(p, { code: 'project_locked' })));
  assert.equal(queuedRan, false);
  assert.equal(host.overview().unresolved.length, 1);
  assert.equal(host.overview().projects[0].remote_revocation, 'not_verified');
  assert.equal(host.overview().sessions.length, 1);
  assert.throws(() => host.bind(grant()), { code: 'project_locked' });
  await assert.rejects(worker.invoke(run), { code: 'project_locked' });
  assert.equal(await other.invoke(run), 'private');
});

test('stop only one visible job; audit and overview retain bounded, value-free events', async t => {
  const host = setup(t, { auditLimit: 5 });
  const worker = start(host, { maxUses: 4 });
  const secret = 'FAKE-SENTINEL-' + Math.random();
  const stopped = worker.invoke(never, { secret });
  let finish;
  const active = worker.invoke(() => new Promise(resolve => { finish = resolve; }));
  await pause(1);
  const jobs = host.overview().jobs;
  assert.equal(jobs.length, 2);
  assert.notEqual(jobs[0].id, jobs[1].id);
  assert.equal(host.stop(jobs[0].id), true);
  await assert.rejects(stopped, { code: 'job_stopped' });
  finish('done');
  assert.equal(await active, 'done');
  assert.equal(host.audit().at(-1).id, jobs[1].id);
  await assert.rejects(worker.invoke(() => { throw new Error(secret); }), { code: 'action_failed' });
  await assert.rejects(worker.session.run(worker.caller, { name: secret, input: {} }, run),
    { code: 'action_denied' });
  assert.equal(host.audit().length, 5);
  assert.equal(JSON.stringify([host.overview(), host.audit()]).includes(secret), false);
});

test('reject accessors, inherited tricks, invalid limits and extra policy fields', async t => {
  let touched = false;
  const host = setup(t);
  for (const params of [{ maxUses: 0 }, { ttlMs: NaN }, { ttlMs: 3_600_001 }, { extra: 'no' }]) {
    assert.throws(() => host.bind(grant(params)), { code: 'access_invalid' });
  }
  const worker = start(host);
  await assert.rejects(worker.invoke(run, { get input() { touched = true; } }),
    { code: 'input_invalid' });
  await assert.rejects(worker.invoke(run, new Proxy({}, { ownKeys() { touched = true; } })),
    { code: 'input_invalid' });
  assert.equal(touched, false);
});

test('role boundaries stay narrow after local policy changes and no vault or control API is exposed', async t => {
  const mutable = { ...reader, actions: [{ ...read }] };
  const host = setup(t, { profiles: [mutable] });
  mutable.actions[0].alias = 'changed';
  mutable.actions.push(write);
  mutable.account = 'other';
  assert.throws(() => host.bind(grant({ actions: ['update'] })), { code: 'action_denied' });
  const worker = start(host);
  assert.equal(Object.isFrozen(worker.session), true);
  assert.deepEqual(Object.keys(worker.session).sort(), ['close', 'list', 'profile', 'project', 'run']);
  const { boundaries } = host.overview();
  assert.deepEqual(boundaries.agent, { resolve_secret: false, edit_policy: false, execute: 'session_only' });
  assert.deepEqual(boundaries.helper, { resolve_secret: false, edit_policy: false, execute: false });
  assert.equal(boundaries.owner.resolve_secret, 'separate_sm_gate');
  assert.equal(boundaries.distinct_principal, 'not_verified');
  assert.equal(await worker.invoke(({ alias, account }) => alias + ':' + account), 'service:reader');
  assert.throws(() => createActionAccess({
    profiles: [{ ...reader, project: 'abcdef00-1234-1234-abcd-000000000000' }],
  }), { code: 'access_invalid' });
});

test('timeout aborts stalled work and blocks late dispatch after an expired grant', async t => {
  const host = setup(t, { maxConcurrent: 1 });
  const short = start(host, { ttlMs: 100 });
  const next = start(host, { project: 'personal' });
  let context;
  const inFlight = short.invoke(ctx => { context = ctx; return never(); });
  const queued = next.invoke(run);
  await assert.rejects(inFlight, { code: 'session_expired' });
  assert.equal(context.signal.aborted, true);
  assert.throws(context.markDispatched, { code: 'session_expired' });
  assert.equal(await queued, 'private');
});

test('project lock keeps uncertain outcomes across log rollover and masks cleanup errors', async t => {
  const host = setup(t, { auditLimit: 2 });
  const worker = start(host);
  const inFlight = worker.invoke(({ markDispatched }) => { markDispatched(); return never(); });
  await new Promise(resolve => setImmediate(resolve));
  const sentinel = 'fake-private-' + Math.random();
  host.onLock('business', async () => { throw new Error(sentinel); });
  host.lock('business');
  await assert.rejects(inFlight, { code: 'project_locked' });
  for (let i = 0; i < 4; i++) assert.throws(() => host.bind(grant()), { code: 'project_locked' });
  assert.equal(host.audit().length, 2);
  assert.equal(host.overview().unresolved.length, 1);
  assert.equal(JSON.stringify(host.overview()).includes(sentinel), false);
});
