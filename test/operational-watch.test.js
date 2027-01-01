import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { fileURLToPath } from 'node:url';
import { machineApproval, operationalOptions, watchOperationalService } from '../src/operational-watch.mjs';
import { loadOperationalBindingsFile, startOperationalBridge } from '../src/operational-bridge.mjs';

test('strict startup options reject unsupported isolation, duplicate views and missing selections', () => {
  for (const flags of [['--isolated'], ['--console','--desktop'], ['--desktop','--desktop'],
    ['--console','--alias=second'], ['samples/../other'], ['--approve-write'], [machineApproval]]) {
    assert.throws(() => operationalOptions([machineApproval, '--alias=one', ...flags], true), /invalid_selection/);
  }
  assert.throws(() => operationalOptions([machineApproval], true));
  assert.throws(() => operationalOptions(['--alias=one'], true));
  assert.throws(() => operationalOptions(['--console']));
  assert.deepEqual(operationalOptions([]).aliases, []);
});

for (const reason of ['lock', 'stop', 'timeout', 'disconnect']) {
  test('foreground control closes the selected loopback service on ' + reason, async t => {
    const repoRoot = fileURLToPath(new URL('../', import.meta.url));
    const options = operationalOptions(['--alias=demo_bearer', '--console']);
    const bindings = await loadOperationalBindingsFile(repoRoot, options.file);
    const bridge = await startOperationalBridge({ repoRoot, bindings, aliases: options.aliases, discoveryBind: 'http://127.0.0.1:0' });
    t.after(() => bridge.close());
    const url = bridge.discoveryUrl + '/services';
    assert.equal((await fetch(url)).status, 200);
    assert.equal((await fetch(url + '?extra')).status, 403);
    const caller = new PassThrough();
    let owner, stopped, closed = 0;
    const watch = await watchOperationalService(options, () => { stopped = bridge.close(); }, {
      caller, ttlMs: reason === 'timeout' ? 100 : 10000,
      attach(controller) { owner = controller; return { close() { closed++; } }; },
    });
    t.after(() => watch.close());
    const [job] = owner.overview().jobs;
    assert.equal(job.project,'demo_bearer');
    if (reason === 'lock') owner.lock(job.project);
    if (reason === 'stop') owner.stop(job.id);
    if (reason === 'disconnect') caller.destroy();
    await watch.done;
    await stopped;
    assert.equal(closed, 1);
    assert.equal(owner.overview().jobs.length, 0);
    await assert.rejects(fetch(url));
  });
}

test('operator UI failure stops startup before control passes to a resolver', async () => {
  await assert.rejects(watchOperationalService(operationalOptions(['--desktop','--alias=test']),
    () => assert.fail(), { attach() { throw new Error('test'); } }), /operator_view_unavailable/);
});
