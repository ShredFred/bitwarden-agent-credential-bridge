import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { EventEmitter, once } from 'node:events';
import { createActionAccess } from '../src/action-access.mjs';
import { desktopSelfTest, superviseDesktop } from '../src/access-desktop.mjs';

function fixtures(t) {
  const host = createActionAccess({ profiles: ['work', 'home'].map(project => ({
    project, profile: 'operator', mode: 'write', account: project + '_private_slot',
    actions: [{ name: 'edit', alias: 'service', effect: 'write' }],
  })) });
  const child = Object.assign(new EventEmitter(), {
    stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(),
  });
  const frames = [];
  child.stdin.on('data', bytes => frames.push(JSON.parse(bytes.toString())));
  t.after(() => child.emit('exit', 0));
  const send = line => child.stdout.write(line + '\r\n');
  const view = () => frames.at(-1);
  const next = async () => {
    await once(child.stdin, 'data', { signal: AbortSignal.timeout(2000) });
    return view();
  };
  function launch(project, fn) {
    const caller = new PassThrough();
    const session = host.bind({ project, profile: 'operator', caller, actions: ['edit'] });
    return session.run(caller, { name: 'edit', input: { hidden: 'FAKE_SENTINEL_input' } }, fn);
  }
  return { host, launch, frames, child, send, next, view };
}

test('Windows desktop validates hidden controls without opening a window',
  { skip: process.platform !== 'win32' }, async () => {
    assert.deepEqual(await desktopSelfTest(), { ok: true, displayed: false });
  });

test('private UI projections, scoped decisions, targeted stop and project lock', async t => {
  const { host, launch, child, frames, send, next, view } = fixtures(t);
  let quit = 0;
  const started = superviseDesktop(host, child, { onQuit: () => quit++ });
  child.stdout.write('re');
  send('ady');
  const ui = await started;
  assert.equal(view().projects.length, 2);
  assert.equal(view().jobs.length, 0);
  let count = 0;
  const work = launch('work', ({ markDispatched }) => {
    count++;
    markDispatched();
    return new Promise(() => {});
  });
  const home = launch('home', () => { count++; });
  const snapshot = await next();
  assert.equal(snapshot.jobs.length, 2);
  const [a, b] = snapshot.jobs;
  assert.equal(a.target, 'service');
  assert.equal(a.state, 'awaiting_approval');
  assert.equal(a.effect, 'write');
  assert.equal(a.fields, 1);
  assert.equal(count, 0);
  send('approve ' + a.id);
  send('approve ' + a.id);
  send('deny ' + b.id);
  await assert.rejects(home, { code: 'approval_denied' });
  assert.equal((await next()).jobs[0].state, 'dispatched');
  assert.equal(count, 1);
  send('stop ' + a.id);
  await assert.rejects(work, { code: 'job_stopped' });
  send('lock work');
  const after = await next();
  assert.equal(after.jobs.length, 0);
  assert.equal(after.uncertain, 1);
  assert.deepEqual(after.projects.map(p => p.locked), [true, false]);
  assert.doesNotMatch(JSON.stringify(frames), /FAKE_SENTINEL|private_slot|hidden/);
  ui.close();
  assert.equal(quit, 1);
  assert.ok(host.overview().projects.every(p => p.locked));
});

test('reject invalid desktop handshakes and close both scopes', async t => {
  const { host, child, send } = fixtures(t);
  const started = superviseDesktop(host, child);
  send('approve all');
  await assert.rejects(started, /desktop_unavailable/);
  assert.ok(host.overview().projects.every(p => p.locked));
});

test('a late, missing or malformed operator response never authorizes a pending edit', async t => {
  for (const disconnect of [
    ({ send }) => send('quit'),
    ({ child }) => child.emit('exit', 1),
    ({ child }) => child.stderr.write('FAKE_SENTINEL_diagnostic'),
    ({ child }) => child.stdout.write(Buffer.from([0xff])),
    ({ child }) => child.stdout.write('x'.repeat(73)),
    ({ send }) => send('approve all'),
  ]) {
    const f = fixtures(t);
    const started = superviseDesktop(f.host, f.child);
    f.send('ready');
    await started;
    let ran = false;
    const pending = f.launch('work', () => { ran = true; });
    const job = (await f.next()).jobs[0];
    disconnect(f);
    f.send('approve ' + job.id);
    await assert.rejects(pending, { code: 'project_locked' });
    assert.equal(ran, false);
    assert.doesNotMatch(JSON.stringify(f.host.audit()), /FAKE_SENTINEL/);
  }
});
