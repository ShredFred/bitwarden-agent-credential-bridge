#!/usr/bin/env node
// Synthetic broker endurance check. Never loads profiles or resolves a real value.
import { setTimeout as sleep } from 'node:timers/promises';
import { performance } from 'node:perf_hooks';
import { operationalSelfTest } from '../src/operational-self-test.mjs';
import { startBridgeOwnedBrowser } from '../src/bridge-owned-browser.mjs';
import { generateFakeSentinel } from '../src/constants.js';
import { loadPolicy, withBind, withLoginOrigin } from '../src/policy.js';
import { fileURLToPath } from 'node:url';

const count = Number(process.argv[2] ?? 30);
// Optional budget for automated soak checks on the same host/runtime.
const limit = /^--max-growth-mib=([1-9]\d{0,3})$/.exec(process.argv[3] ?? '');
const growth_limit_bytes = limit ? Number(limit[1]) * 1024 * 1024 : null;
function sample() {
  const handles = process.getActiveResourcesInfo();
  const memory = process.memoryUsage();
  return { rss_bytes: memory.rss, heap_used_bytes: memory.heapUsed, external_bytes: memory.external,
    servers: handles.filter(k => /TCPServer/i.test(k)).length,
    sockets: handles.filter(k => /TCPSocket/i.test(k)).length,
    children: handles.filter(k => /ProcessWrap/i.test(k)).length };
}

async function cycle() {
  const start = performance.now();
  const result = await operationalSelfTest(['demo_bearer','demo_browser']);
  if (!result.ok || result.live_secret_written !== false) throw new Error('test_failed');
  return Math.round((performance.now() - start) * 100) / 100;
}

async function testAbort() {
  const base = await loadPolicy(fileURLToPath(new URL('../policies/sample-fake-browser-login.json', import.meta.url)));
  const policy = withBind(withLoginOrigin(base, 'http://127.0.0.1:9'), 'http://127.0.0.1:0');
  const credentials = { username: 'test_user', password: generateFakeSentinel() };
  const hung = await startBridgeOwnedBrowser({ policy, credentials, adapter: { close: () => new Promise(() => {}) } });
  const start = performance.now();
  try { await hung.close(); throw new Error('timeout_expected'); }
  catch (error) { if (error.code !== 'adapter_failed') throw error; }
  const elapsed = Math.round(performance.now() - start);
  const next = await startBridgeOwnedBrowser({ policy, credentials });
  await next.close();
  if (elapsed > 8500) throw new Error('cleanup_timeout');
  return elapsed;
}

try {
  if (!Number.isInteger(count) || count < 2 || count > 500 || process.argv.length > 4 || (process.argv.length === 4 && !limit)) throw new Error('invalid_count');
  const before = sample();
  const cold = await cycle();
  const times = [];
  let peak = sample().rss_bytes;
  const checkpoints = [];
  for (let i = 1; i <= count; i++) {
    times.push(await cycle());
    const current = sample();
    peak = Math.max(peak, current.rss_bytes);
    if (i % Math.ceil(count / 5) === 0 || i === count) {
      checkpoints.push({ cycle: i, rss_bytes: current.rss_bytes, heap_used_bytes: current.heap_used_bytes });
    }
  }
  times.sort((a,b) => a-b);
  const hung_cleanup_ms = await testAbort();
  await sleep(100);
  const after = sample();
  peak = Math.max(peak, after.rss_bytes);
  const rss_growth_bytes = after.rss_bytes - before.rss_bytes;
  const ok = (growth_limit_bytes === null || rss_growth_bytes <= growth_limit_bytes) &&
    ['servers','sockets','children'].every(k => after[k] <= before[k]);
  console.log(JSON.stringify({ ok, profile: 'synthetic_loopback', samples: count, cold_cycle_ms: cold,
    median_ms: times.length % 2 ? times[Math.floor(count/2)] : Number(((times[count/2-1] + times[count/2])/2).toFixed(3)),
    p95_ms: times[Math.ceil(count*0.95)-1], before, after, peak_sampled_rss_bytes: peak,
    checkpoints, rss_growth_bytes, growth_limit_bytes, hung_cleanup_ms, restart_passed: true }));
  process.exitCode = ok ? 0 : 1;
} catch {
  console.log(JSON.stringify({ ok: false, code: 'benchmark_failed' }));
  process.exitCode = 1;
}
