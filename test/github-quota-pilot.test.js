import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { randomUUID } from 'node:crypto';
import { PassThrough, Readable } from 'node:stream';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runGithubQuotaPilot } from '../src/github-quota-pilot.mjs';
import { SM_RESOLVE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { isSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';
import { generateFakeSentinel } from '../src/constants.js';

const flags = [SM_RESOLVE_APPROVAL_FLAG, '--i-approve-github-quota-read'];
const quota = { limit: 5000, remaining: 4999, reset: 1800000000 };

function fixture() {
  const credential = 'github_pat_' + generateFakeSentinel().replaceAll('-', '_');
  const machine = generateFakeSentinel();
  const projectId = randomUUID();
  const local = { alias: 'github-pilot', prefix: 'github_pilot', mode: 'read', projectId };
  const allow = { machine_id: 'demo', allowed_project_ids: [projectId] };
  const evidence = { sm_preflight_passed: true };
  const message = { resources: { core: { ...quota, extra: generateFakeSentinel() } }, private: machine };
  const response = { statusCode: 200, complete: true, headers: { 'content-type': 'application/json; charset=utf-8' } };
  const events = [];
  const deps = {
    caller: new PassThrough(), interactive: true,
    confirm: async preview => {
      events.push('confirm');
      assert.equal(preview.action, 'github_quota');
      assert.equal(preview.effect, 'read');
      return true;
    },
    resolveProject: name => { assert.equal(name, local.alias); return local; },
    loadAllowlist: async () => allow,
    collect: async scope => {
      events.push('collect');
      assert.equal(isSecretsManagerLiveScope(scope), true);
      return { evidence, allow, accessToken: machine };
    },
    fetchValue: async options => {
      events.push('fetch');
      assert.equal(options.accessToken, machine);
      assert.equal(options.secretKey, 'github_pilot_quota_readonly');
      assert.equal(options.projectId, projectId);
      assert.equal(options.requireSingleProject, true);
      assert.ok(options.signal instanceof AbortSignal);
      return credential;
    },
    request: (options, receive) => {
      events.push('request');
      assert.equal(options.protocol, 'https:');
      assert.equal(options.port, 443);
      assert.equal(options.rejectUnauthorized, true);
      assert.equal(options.hostname, 'api.github.com');
      assert.equal(options.servername, 'api.github.com');
      assert.equal(options.method, 'GET');
      assert.equal(options.path, '/rate_limit');
      assert.equal(options.headers.authorization, 'Bearer ' + credential);
      const req = new EventEmitter();
      req.end = () => {
        const bytes = Buffer.from(JSON.stringify(message));
        const source = Readable.from([bytes.subarray(0, 3), bytes.subarray(3)]);
        receive(Object.assign(source, response));
      };
      return req;
    },
  };
  return { deps, credential, events, local, allow, evidence, response, message };
}

test('quota pilot requires a real terminal and both explicit approvals before reading local state', async () => {
  for (const argv of [[], [flags[0]], [flags[1]], [...flags, 'other']]) {
    const { deps, events } = fixture();
    deps.resolveProject = () => { events.push('read'); };
    assert.equal((await runGithubQuotaPilot(argv, deps)).code, 'operator_approval_required');
    assert.deepEqual(events, []);
  }
  const file = fileURLToPath(new URL('../scripts/read-github-quota.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [file, ...flags], { encoding: 'utf8', windowsHide: true });
  assert.equal(result.status, 1);
  assert.equal(JSON.parse(result.stdout).code, 'operator_approval_required');
  assert.equal(result.stderr, '');
});

test('one approved quota read returns exactly the numerical projection', async () => {
  const { deps, events } = fixture();
  assert.deepEqual(await runGithubQuotaPilot(flags, deps), { ok: true, target_mode: 'github_quota', value: quota });
  assert.deepEqual(events, ['confirm', 'collect', 'fetch', 'request']);
});

test('ambiguous accounts, bad profiles, declined prompts and mismatched token family cannot dispatch', async () => {
  for (const mutate of [
    f => { f.deps.interactive = false; },
    f => { f.local.mode = 'write'; },
    f => { f.local.prefix = 'other'; },
    f => { f.allow.allowed_project_ids.push(randomUUID()); },
    f => { f.deps.confirm = async () => false; },
    f => { f.deps.confirm = async () => { f.local.projectId = randomUUID(); return true; }; },
    f => { f.deps.confirm = async () => { f.allow.machine_id = 'different'; return true; }; },
    f => { f.deps.confirm = async () => { f.allow.server_url = 'https://other.invalid'; return true; }; },
    f => { f.evidence.sm_preflight_passed = false; },
    f => { f.deps.fetchValue = async () => generateFakeSentinel(); },
    f => { f.deps.fetchValue = async () => { throw new Error(f.credential); }; },
  ]) {
    const f = fixture();
    mutate(f);
    const result = await runGithubQuotaPilot(flags, f.deps);
    assert.equal(result.ok, false);
    assert.ok(!f.events.includes('request'));
    assert.ok(!JSON.stringify(result).includes(f.credential));
  }
});

test('quota pilot refuses redirects, header and body echoes, oversized and invalid results without retry', async () => {
  for (const mutate of [
    f => { f.response.statusCode = 302; },
    f => { f.response.headers.location = 'https://example.invalid/'; },
    f => { f.response.headers['content-type'] = 'text/html'; },
    f => { f.response.complete = false; },
    f => { f.response.headers.extra = f.credential; },
    f => { f.message.secret = Buffer.from(f.credential).toString('base64'); },
    f => { f.message.extra = 'x'.repeat(65536); },
    f => { f.message.resources.core.limit = '5000'; },
    f => { f.message.resources = {}; },
  ]) {
    const f = fixture();
    mutate(f);
    assert.deepEqual(await runGithubQuotaPilot(flags, f.deps), { ok: false, code: 'pilot_denied_or_failed' });
    assert.equal(f.events.filter(e => e === 'request').length, 1);
  }
});
