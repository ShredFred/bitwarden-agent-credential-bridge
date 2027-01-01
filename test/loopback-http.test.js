import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import http from 'node:http';
import { fileURLToPath } from 'node:url';
import { createLoopbackFetch } from '../src/loopback-http.mjs';
import { recentLog } from '../src/broker-log.mjs';
import { loadOperationalBindingsFile, startOperationalBridge } from '../src/operational-bridge.mjs';
import { operationalSelfTest } from '../src/operational-self-test.mjs';
import { demoRuntime } from '../src/action-runtime.mjs';
import { PassThrough } from 'node:stream';

async function fixture(t, serve) {
  const server = http.createServer(serve);
  t.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return 'http://127.0.0.1:' + server.address().port;
}

test('loopback requests pin one exact numeric origin and never follow a redirect', async t => {
  const hits = [];
  const base = await fixture(t, (req, res) => {
    hits.push([req.url, req.headers.connection]);
    res.writeHead(302, { location: '/blocked' });
    res.end();
  });
  const local = createLoopbackFetch(base);
  for (const bad of ['https://example.invalid', 'http://localhost:9000', 'http://127.0.0.1:0',
    'http://127.0.0.1:65536', base + '#fragment', base.replace('://', '://user@')]) {
    assert.throws(() => createLoopbackFetch(bad), /loopback_request_failed/);
    await assert.rejects(local(bad), /loopback_request_failed/);
  }
  for (const options of [{ method: 'CONNECT' }, { headers: { Host: 'example.invalid' } },
    { headers: { 'transfer-encoding': 'chunked' } }, { redirect: 'follow' }]) {
    await assert.rejects(local(base + '/denied', options), /loopback_request_failed/);
  }
  await assert.rejects(local(base + '/first'), /loopback_request_failed/);
  const response = await local(base + '/second', { redirect: 'manual' });
  assert.equal(response.status, 302);
  assert.deepEqual(hits, [['/first', 'close'], ['/second', 'close']]);
});

test('one-shot transport bounds both declared and chunked responses and drops error details', async t => {
  const base = await fixture(t, (req, res) => {
    if (req.url === '/declared') res.setHeader('content-length', 1_048_577);
    res.write(Buffer.alloc(1024 * 1024));
    res.end('x');
  });
  const local = createLoopbackFetch(base);
  for (const path of ['/declared', '/unknown?q=private']) {
    await assert.rejects(local(base + path), { message: 'loopback_request_failed' });
  }
});

test('absolute request deadline and lifetime abort close a stalled body', { timeout: 5000 }, async t => {
  const controller = new AbortController();
  const base = await fixture(t, (req, res) => {
    res.write('partial');
    if (req.url === '/abort') controller.abort();
  });
  await assert.rejects(createLoopbackFetch(base, { timeoutMs: 100 })(base + '/stall'),
    /loopback_request_failed/);
  const local = createLoopbackFetch(base, { signal: controller.signal });
  await assert.rejects(local(base + '/abort'), /loopback_request_failed/);
  await assert.rejects(local(base + '/after'), /loopback_request_failed/);
});

test('fresh operational and action origins never enter the global fetch pool', async t => {
  const globalFetch = t.mock.method(globalThis, 'fetch', () => { throw new Error('unexpected_global_fetch'); });
  const caller = new PassThrough();
  const runtime = demoRuntime(caller);
  try {
    for (let i = 0; i < 3; i++) {
      const result = await operationalSelfTest(['demo_bearer', 'demo_browser']);
      assert.equal(result.ok, true);
      assert.equal((await runtime.call('service_status', {})).ok, true);
    }
    assert.equal(globalFetch.mock.callCount(), 0);
  } finally { runtime.close(); caller.destroy(); }
});

test('concurrent close waits for the same cleanup and stale smoke cannot address recycled ports', async () => {
  const repoRoot = fileURLToPath(new URL('../', import.meta.url));
  const bindings = await loadOperationalBindingsFile(repoRoot, 'samples/operational/bindings.json');
  const bridge = await startOperationalBridge({ bindings, repoRoot, aliases: ['demo_bearer'],
    discoveryBind: 'http://127.0.0.1:0' });
  const first = bridge.close();
  await bridge.close();
  await assert.rejects(bridge.smoke(), { code: 'bridge_closed' });
  await first;
});

test('long-running local brokers retain at most 256 of their latest diagnostic entries', () => {
  const entries = [];
  const log = recentLog(entries);
  for (let i = 0; i < 5000; i++) log(i);
  assert.equal(entries.length, 256);
  assert.equal(entries[0], 5000 - 256);
  assert.equal(entries.at(-1), 4999);
});
