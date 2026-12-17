import { test } from 'node:test';
import assert from 'node:assert/strict';
import { inspectPublicBrowserPreflight as inspect } from '../src/public-browser-preflight.mjs';

const origin = 'https://portal.example.invalid';
const policy = { enabled: true, origin, readPaths: ['/overview'] };
const request = { url: origin + '/overview', method: 'GET', redirected: false };

test('default is disabled and a valid match never conveys live readiness', () => {
  assert.deepEqual(inspect({ ...policy, enabled: false }, request), {
    allowed: false, code: 'disabled', authorization_ready: false,
  });
  assert.deepEqual(inspect(policy, request), {
    allowed: true, code: 'preflight_match_only', authorization_ready: false,
  });
});

test('rejects nonexact origins, paths, alternate encodings and credentials', () => {
  for (const url of [
    'https://other.example.invalid/overview', 'http://portal.example.invalid/overview',
    origin + ':443/overview', origin + '/%6fverview', origin + '/other/../overview',
    origin + '/overview?x=y', origin + '/overview#anchor', origin + '/overview/',
    'https://synthetic@portal.example.invalid/overview',
    'https://PORTAL.example.invalid/overview',
  ]) assert.equal(inspect(policy, { ...request, url }).allowed, false, url);
});

test('redirects, writes, unknown fields, and malformed allowlists fail closed', () => {
  for (const r of [
    { ...request, redirected: true }, { ...request, redirected: undefined },
    { ...request, method: 'POST' }, { ...request, headers: {} },
  ]) assert.equal(inspect(policy, r).allowed, false);
  for (const origin of ['https://127.0.0.1', 'https://localhost', policy.origin + '/', 'http://portal.example.invalid']) {
    assert.equal(inspect({ ...policy, origin }, request).allowed, false);
  }
  for (const readPaths of [[], new Array(1), ['/overview', '/overview'], ['/foo/../overview'], ['//overview']]) {
    assert.equal(inspect({ ...policy, readPaths }, request).allowed, false);
  }
});
