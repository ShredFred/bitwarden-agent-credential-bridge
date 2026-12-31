import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { generateFakeSentinel } from '../src/constants.js';
import { ALLOWED_AGENT_OPS } from '../src/bridge-browser-targeting.mjs';
import {
  SERVICE_STATUS, GITHUB_QUOTA, checkAction, comparePolicyRights, explainAction,
  projectActionResult, requireReviewedPolicy, serviceContracts, browserContracts,
} from '../src/action-catalog.mjs';

const sample = async (name) => JSON.parse(await readFile(
  new URL('../policies/sample-fake-' + name + '.json', import.meta.url), 'utf8'));
const [http, browser, ssh, ftp] = await Promise.all(['service', 'browser-login', 'ssh', 'ftp'].map(sample));

test('each discovery contract has a version, concrete schemas, errors and policy restrictions', () => {
  for (const p of [http, browser, ssh, ftp]) {
    const contracts = serviceContracts({ credential_class: p.credential_class, runtime: 'http_broker' }, p);
    for (const c of contracts) {
      assert.equal(c.version, 1);
      assert.equal(c.inputSchema.additionalProperties, false);
      assert.ok(c.outputSchema.type);
      assert.ok(c.errorCodes.length);
      assert.ok(Object.isFrozen(c.inputSchema.properties));
      if (c.name === 'exec') assert.deepEqual(c.inputSchema.properties.command.enum, ssh.allowed_commands);
      if (c.name === 'retr') assert.deepEqual(c.inputSchema.properties.path.enum, ftp.allowed_paths);
    }
  }
  assert.throws(() => serviceContracts({ credential_class: 'ftp' }, ssh));
  const ops = [...new Set([...ALLOWED_AGENT_OPS, 'read'])];
  const normal = browserContracts(ops, browser);
  const staged = browserContracts(ops, browser, true, true);
  assert.equal(normal.some(c => c.name === 'screenshot'), false);
  assert.equal(staged.find(c => c.name === 'screenshot').outputSchema.contentMediaType, 'image/png');
  assert.deepEqual(staged.find(c => c.name === 'inject_login').inputSchema.required, ['generation']);
  assert.deepEqual(normal.find(c => c.name === 'goto').inputSchema.properties.path.enum, browser.allowed_paths);
  assert.throws(() => browserContracts(['eval'], browser));
});

test('policy review compares complete grants and ignores ordering and narrower scopes', () => {
  const policies = [http, browser, ssh, ftp];
  const reordered = [ftp, { ...ssh, allowed_commands: [...ssh.allowed_commands].reverse() }, browser, http];
  assert.deepEqual(comparePolicyRights(policies, reordered), { ok: true, review_required: false, expansions: [] });
  assert.equal(comparePolicyRights(ssh, { ...ssh, allowed_commands: ['uname'] }).review_required, false);
  assert.equal(comparePolicyRights(browser, { ...browser, idle_ttl_ms: 20000 }).review_required, false);
  for (const [source, candidate, name] of [
    [ssh, { ...ssh, allowed_commands: [...ssh.allowed_commands, 'date'] }, 'allowed_commands'],
    [http, { ...http, method: 'PUT' }, 'method'],
    [http, { ...http, upstream: 'http://127.0.0.1:19871' }, 'upstream'],
    [browser, { ...browser, idle_ttl_ms: 45000 }, 'idle_ttl_ms'],
    [ftp, { ...ftp, allowed_paths: [...ftp.allowed_paths, '/new.txt'] }, 'allowed_paths'],
  ]) {
    const result = comparePolicyRights(source, candidate);
    assert.deepEqual(result.expansions[0].fields, [name]);
    assert.throws(() => requireReviewedPolicy(source, candidate), /policy_review_required/);
    assert.doesNotThrow(() => requireReviewedPolicy(candidate, candidate));
  }
  const old = [http, { ...http, path: '/v1/other', method: 'POST' }];
  const next = [...old, { ...http, method: 'POST' }];
  const result = comparePolicyRights(old, next);
  assert.equal(result.review_required, true);
  assert.equal(result.expansions[0].method, 'POST');
  assert.equal(comparePolicyRights({}, http).review_required, true);
  assert.equal(comparePolicyRights(ssh, []).review_required, false);
});

test('runtime and dry run reject unknown actions, versions and malformed input consistently', () => {
  const catalog = [SERVICE_STATUS];
  for (const [args, allowed] of [[{}, true], [{ max_wait_ms: 100 }, true],
    [{ max_wait_ms: '100' }, false], [{ max_wait_ms: 5001 }, false], [{ max_wait_ms: 0 }, false],
    [{ max_wait_ms: 100.1 }, false], [{ url: generateFakeSentinel() }, false], [[], false],
    [{ get max_wait_ms() { throw new Error('must not invoke'); } }, false],
    [new Proxy({}, { ownKeys() { throw new Error('must not invoke'); } }), false]]) {
    const run = checkAction(catalog, 'service_status', args);
    const dry = explainAction(catalog, 'service_status', args);
    assert.equal(run.ok, allowed);
    assert.equal(dry.ok, run.ok);
    assert.equal(dry.code, run.code);
  }
  assert.equal(checkAction(catalog, 'service_status', {}, 2).code, 'unsupported_contract');
  assert.equal(checkAction([{ ...SERVICE_STATUS, version: 3 }], 'service_status', {}).code, 'unsupported_contract');
  assert.equal(checkAction(catalog, 'github_quota', {}).code, 'unknown_action');
});

test('projection strips private fields and rejects missing, mismatched and out-of-range data', () => {
  const expected = { ok: true, service: 'fake-sample-api', target_mode: 'simulation' };
  const secret = generateFakeSentinel();
  assert.deepEqual(projectActionResult(SERVICE_STATUS, { ...expected, private: secret }), expected);
  for (const raw of [null, {}, { ...expected, ok: 1 }, { ...expected, service: secret },
    { ...expected, target_mode: 'live' }]) assert.equal(projectActionResult(SERVICE_STATUS, raw), null);
  const quota = { limit: 5000, remaining: 4999, reset: 1000000000 };
  assert.deepEqual(projectActionResult(GITHUB_QUOTA, { ...quota, note: secret }), quota);
  for (const bad of [{ remaining: 5001 }, { limit: '5000' }, { reset: -1 }, { remaining: null }]) {
    assert.equal(projectActionResult(GITHUB_QUOTA, { ...quota, ...bad }), null);
  }
});
