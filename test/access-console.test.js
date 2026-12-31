import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createActionAccess } from '../src/action-access.mjs';
import { operatorCommand } from '../src/access-console.mjs';

const demo = fileURLToPath(new URL('../scripts/run-access-console.mjs', import.meta.url));

test('a process with redirected input cannot answer the operator prompt', () => {
  assert.throws(() => execFileSync(process.execPath, [demo, '--demo'], {
    env: {}, input: 'approve all\n', stdio: 'pipe', windowsHide: true, timeout: 5000,
  }), err => err.status === 1 && err.stdout.length === 0 &&
    err.stderr.toString().trim() === 'Operator terminal required.');
});

test('owner can stop one job and approve another via exact identifiers only', async t => {
  const host = createActionAccess({
    profiles: [{ project: 'demo', profile: 'worker', account: 'reader', mode: 'read',
      actions: [{ name: 'test', alias: 'test', effect: 'read', requireApproval: true }] }],
  });
  t.after(() => host.close());
  const pending = new Map();
  host.attachApproval(({ id }, signal) => new Promise(resolve => {
    signal.addEventListener('abort', () => pending.delete(id), { once: true });
    pending.set(id, allowed => { pending.delete(id); resolve(allowed); });
  }));
  const caller = new PassThrough();
  const session = host.bind({ project: 'demo', profile: 'worker', caller, actions: ['test'], maxUses: 2 });
  const secret = 'FAKE-SENTINEL-' + Math.random();
  const launch = () => session.run(caller, { name: 'test', input: { value: secret } },
    ({ markDispatched }) => { markDispatched(); return 'done'; });
  const a = launch(), b = launch();
  await new Promise(resolve => setImmediate(resolve));
  const [first, second] = [...pending.keys()];
  const type = line => operatorCommand(host, line, pending);
  const jobs = type('jobs');
  assert.match(jobs, /awaiting_approval/);
  assert.ok(jobs.includes(first) && jobs.includes(second) && !jobs.includes(secret));
  assert.equal(type('approve all'), 'No pending confirmation');
  assert.equal(type('stop ' + first), 'Stop requested');
  await assert.rejects(a, { code: 'job_stopped' });
  assert.equal(type('approve ' + first), 'No pending confirmation');
  assert.equal(type('approve ' + second), 'Decision recorded');
  assert.equal(await b, 'done');
  assert.equal(type('approve ' + second), 'No pending confirmation');
  assert.equal(type('audit').includes(secret), false);
  assert.match(type('lock demo'), /Locked locally/);
  assert.match(type('jobs'), /LOCKED remote=not_verified/);
});
