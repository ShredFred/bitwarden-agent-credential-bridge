import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadPolicy } from '../src/policy.js';
import { assessPublicBrowserProfile } from '../src/public-browser-preflight.mjs';
import assert from 'node:assert/strict';
import { inspectPublicBrowserPreflight as inspect } from '../src/public-browser-preflight.mjs';

const origin = 'https://portal.example.invalid';
const policy = { enabled: true, origin, readPaths: ['/overview'] };
const request = { url: origin + '/overview', method: 'GET', redirected: false };

test('offline profile validates the actual v5 policy and can never produce live authority', async () => {
  const source = fileURLToPath(new URL('../policies/sample-fake-browser-login.json', import.meta.url));
  const profile = {
    enabled: true, checks: {},
    policy: { ...await loadPolicy(source), login_origin: origin },
    request: { ...request, url: origin + '/api/me' },
  };
  const partial = assessPublicBrowserProfile(profile);
  assert.equal(partial.code, 'evidence_missing');
  assert.ok(partial.missing.includes('challenge_stop'));
  assert.equal(partial.offline_complete, false);
  profile.checks = Object.fromEntries(partial.missing.map((k) => [k, true]));
  const complete = assessPublicBrowserProfile(profile);
  assert.equal(complete.offline_complete, true);
  assert.equal(complete.allowed, false);
  assert.equal(complete.live_test_executed, false);
  assert.equal(complete.authorization_ready, false);
  for (const extra of [{ version: 4 }, { extra: 'unexpected' }, { replay_method: 'POST' },
    { login_path: '/api/me' }, { replay_path: '/home' }, { password_value: 'synthetic-only' }]) {
    assert.equal(assessPublicBrowserProfile({ ...profile, policy: { ...profile.policy, ...extra } }).offline_complete, false);
  }
  const cli = fileURLToPath(new URL('../scripts/inspect-public-browser.mjs', import.meta.url));
  for (const input of [JSON.stringify(profile), '{malformed', 'z'.repeat(17000)]) {
    const child = spawnSync(process.execPath, [cli], { input, encoding: 'utf8' });
    assert.equal(child.stderr, '');
    assert.equal(child.status, input === JSON.stringify(profile) ? 0 : 1);
    assert.equal(JSON.parse(child.stdout).allowed, false);
    assert.equal(child.stdout.includes(origin), false);
  }
});

test('default is disabled and a valid match never conveys live readiness', () => {
  assert.deepEqual(inspect({ ...policy, enabled: false }, request), {
    allowed: false, code: 'disabled', authorization_ready: false,
  });
  assert.deepEqual(inspect(policy, request), {
    matched: true, allowed: false, code: 'preflight_match_only', authorization_ready: false,
  });
});

test('rejects nonexact origins, paths, alternate encodings and credentials', () => {
  for (const url of [
    'https://other.example.invalid/overview', 'http://portal.example.invalid/overview',
    origin + ':443/overview', origin + '/%6fverview', origin + '/other/../overview',
    origin + '/overview?x=y', origin + '/overview#anchor', origin + '/overview/',
    'https://synthetic@portal.example.invalid/overview',
    'https://PORTAL.example.invalid/overview',
  ]) assert.notEqual(inspect(policy, { ...request, url }).matched, true, url);
});

test('redirects, writes, unknown fields, and malformed allowlists fail closed', () => {
  for (const r of [
    { ...request, redirected: true }, { ...request, redirected: undefined },
    { ...request, method: 'POST' }, { ...request, headers: {} },
  ]) assert.notEqual(inspect(policy, r).matched, true);
  for (const origin of ['https://127.0.0.1', 'https://localhost', policy.origin + '/', 'http://portal.example.invalid']) {
    assert.notEqual(inspect({ ...policy, origin }, request).matched, true);
  }
  for (const readPaths of [[], new Array(1), ['/overview', '/overview'], ['/foo/../overview'], ['//overview']]) {
    assert.notEqual(inspect({ ...policy, readPaths }, request).matched, true);
  }
});
