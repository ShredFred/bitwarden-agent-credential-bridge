import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdtemp, rm, readdir, writeFile, readFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createSmQueue, resolveBwsTimeoutMs, withSmSlots } from '../src/sm-operation.mjs';
import { applySecretsManagerWizardSetup } from '../src/macos-sm-wizard.mjs';
import { buildSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';
import { collectSecretsManagerMachineBundle } from '../src/secrets-manager-token-collector.mjs';
import { fetchSecretsManagerSecretValue } from '../src/secrets-manager-bws-adapter.mjs';

const budget = () => ({ deadlineMs: Date.now() + 5000 });
test('FIFO per project, bounded pending requests, independent progress and abort', async () => {
  const queue = createSmQueue({ concurrency: 2, maxWaiting: 10 });
  const sequence = [];
  let active = 0, peak = 0, unblock;
  const barrier = new Promise(resolve => { unblock = resolve; });
  const abort = new AbortController();
  const work = Array.from({ length: 12 }, (_, i) =>
    queue('alpha', { ...budget(), signal: i === 4 ? abort.signal : undefined }, async () => {
      active++;
      peak = Math.max(active, peak);
      sequence.push(i);
      if (i < 2) await barrier;
      await sleep(2);
      active--;
    }));
  const completion = Promise.allSettled(work);
  await assert.rejects(queue('alpha', budget(), () => {}), { code: 'queue_full' });
  assert.equal(await queue('beta', budget(), () => 'ok'), 'ok');
  abort.abort();
  await assert.rejects(work[4], { code: 'operation_aborted' });
  const last = queue('alpha', budget(), () => sequence.push(12));
  unblock();
  const results = await completion;
  await last;
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 11);
  assert.equal(peak, 2);
  assert.deepEqual(sequence, [0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12]);
});

test('filesystem slots bound independent contenders and clean up on abort', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'sm-queue-'));
  const config = path.join(dir, 'config');
  let active = 0, peak = 0;
  try {
    const run = ctx => withSmSlots(config, 'a', ctx, false, async () => {
      active++;
      peak = Math.max(peak, active);
      await sleep(70);
      active--;
    });
    const controllers = Array.from({ length: 6 }, () => new AbortController());
    const jobs = Promise.allSettled(controllers.map(c => run({ ...budget(), signal: c.signal })));
    controllers.at(-1).abort();
    const results = await jobs;
    assert.equal(results.filter(r => r.status === 'fulfilled').length, 5);
    assert.equal(results.at(-1).reason.code, 'operation_aborted');
    assert.equal(peak, 2);
    assert.deepEqual(await readdir(dir), []);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('the token probe and resolution consume the same deadline, with fixed timing labels', async () => {
  assert.equal(resolveBwsTimeoutMs({ BWS_BRIDGE_BWS_TIMEOUT_MS: '2000' }), 2000);
  assert.equal(resolveBwsTimeoutMs({ BWS_BRIDGE_BWS_TIMEOUT_MS: '1' }), 90000);
  const dir = await mkdtemp(path.join(os.tmpdir(), 'sm-budget-'));
  try {
    const projectId = randomUUID();
    const allowConfigPath = path.join(dir, 'allow.json');
    await writeFile(allowConfigPath, JSON.stringify({
      schema_version: 1, machine_id: 'synthetic', allowed_project_ids: [projectId],
    }));
    const timings = [];
    const scope = buildSecretsManagerLiveScope();
    const injected = { allowConfigPath, timings, readToken: async () => randomUUID() };
    const bundle = await collectSecretsManagerMachineBundle(scope, injected);
    const deadlineMs = Date.now() + 30;
    await assert.rejects(collectSecretsManagerMachineBundle(scope, {
      ...injected, readToken: () => new Promise(() => {}), deadlineMs,
    }), { code: 'operation_timeout' });
    let started = false;
    await assert.rejects(fetchSecretsManagerSecretValue({
      projectId, allowConfig: bundle.allow, accessToken: bundle.accessToken, secretKey: 'alpha',
      clientFactory: () => { started = true; }, deadlineMs: Date.now() - 1, timings,
    }), { code: 'operation_timeout' });
    assert.equal(started, false);
    assert.deepEqual(timings.filter(t => t.phase === 'token').map(t => t.outcome), ['ok', 'error']);
    assert.deepEqual(await readdir(dir), ['allow.json']);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a failed SDK preflight never replaces the existing wizard configuration', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'sm-preflight-'));
  try {
    const allowPath = path.join(dir, 'config.json');
    await writeFile(allowPath, 'existing');
    await assert.rejects(applySecretsManagerWizardSetup({
      machineId: 'fake-machine', token: randomUUID(),
    }, { allowPath, clientFactory: () => ({
      auth: () => ({ loginAccessToken: async () => { throw new Error('test failure'); } }),
    }) }), { code: 'sdk_read_failed' });
    assert.equal(await readFile(allowPath, 'utf8'), 'existing');
  } finally { await rm(dir, { recursive: true, force: true }); }
});
test('wizard preflights exactly the supplied custom project before storing anything', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'sm-setup-'));
  try {
    const allowPath = path.join(dir, 'config.json');
    const custom = randomUUID();
    let seen, stored = false;
    const result = await applySecretsManagerWizardSetup({
      machineId: 'fake-machine', token: randomUUID(), allowedProjectIds: [custom],
    }, {
      allowPath,
      storeToken: async () => { stored = true; },
      clientFactory: () => ({
        auth: () => ({ loginAccessToken: async () => {} }),
        projects: () => ({ get: async id => {
          assert.equal(stored, false);
          assert.deepEqual(await readdir(dir), []);
          seen = id;
          return { id, organizationId: randomUUID() };
        }}),
      }),
    });
    assert.equal(result.project_count, 1);
    assert.equal(seen, custom);
    assert.equal(stored, true);
    assert.deepEqual(JSON.parse(await readFile(allowPath)).allowed_project_ids, [custom]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
