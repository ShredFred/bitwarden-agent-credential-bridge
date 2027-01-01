import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { nativeEnv, powershell, powerArgs } from '../src/sm-operator-native.mjs';

const launcher = fileURLToPath(new URL('../scripts/start-windows-contained-demo.ps1', import.meta.url));
const options = { skip: process.platform !== 'win32' || process.arch !== 'x64', timeout: 45000 };
const args = [...powerArgs, '-File', launcher];
// Invalid NODE_OPTIONS must never reach the worker.
const env = { ...nativeEnv(), NODE_OPTIONS: '--bridge-reject-inherited-options' };

test('Windows job verifies admission, orderly shutdown and forced close with stdin still open', options, () => {
  const run = spawnSync(powershell, [...args, '--self-test'], {
    env, encoding: 'utf8', windowsHide: true, timeout: 40000,
  });
  assert.equal(run.status, 0);
  assert.equal(run.stderr, '');
  assert.deepEqual(JSON.parse(run.stdout), {
    ok: true, self_test: true, job_verified: true, clean_exit: true, kill_on_close: true, authorization_ready: false,
  });
});

test('the Windows owner refuses arbitrary arguments before starting the child', options, () => {
  const run = spawnSync(powershell, [...args, '--self-test', '--alias=other'], {
    env, encoding: 'utf8', windowsHide: true, timeout: 10000,
  });
  assert.equal(run.status, 1);
  assert.deepEqual(JSON.parse(run.stdout), { ok: false, code: 'invalid_arguments' });
  assert.equal(run.stderr, '');
});

test('the synthetic service and discovery listener both stop on abrupt Windows owner exit', options, async t => {
  const host = spawn(powershell, args, { env, windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'] });
  const reader = createInterface({ input: host.stdout });
  t.after(() => {
    reader.close();
    if (host.exitCode === null && host.signalCode === null) host.kill();
  });
  const [line] = await once(reader, 'line', { signal: AbortSignal.timeout(30000) });
  const status = JSON.parse(line);
  assert.equal(status.ok, true);
  assert.equal(status.job_verified, true);
  assert.equal(status.isolation, 'same_user');
  assert.equal(status.authorization_ready, false);
  assert.equal(status.target_mode, 'loopback_simulation');
  assert.match(status.discoveryUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  const discovery = status.discoveryUrl + '/services';
  const fetchLocal = url => fetch(url, {
    redirect: 'error', signal: AbortSignal.timeout(2000), headers: { connection: 'close' },
  });
  const { services } = await (await fetchLocal(discovery)).json();
  assert.equal(services.length, 1);
  const [service] = services;
  assert.equal(service.alias, 'demo_bearer');
  assert.equal(service.credential_source, 'synthetic');
  assert.match(service.baseUrl, /^http:\/\/127\.0\.0\.1:\d+$/);
  const action = service.baseUrl + '/v1/resource';
  const response = await fetchLocal(action);
  assert.equal(response.status, 200);
  await response.arrayBuffer();

  const ended = once(host, 'exit', { signal: AbortSignal.timeout(5000) });
  assert.equal(host.kill(), true);
  await ended;
  for (const url of [discovery, action]) {
    const until = Date.now() + 5000;
    for (;;) {
      try {
        await (await fetchLocal(url)).arrayBuffer();
      } catch (error) {
        if (error.cause?.code === 'ECONNREFUSED') break;
        // A connection admitted just before job teardown can be reset.
        // Require a fresh refused connection before accepting shutdown.
        if (!['ECONNRESET', 'UND_ERR_SOCKET'].includes(error.cause?.code)) throw error;
      }
      assert.ok(Date.now() < until, 'contained listener remained active');
      await sleep(50);
    }
  }
});
