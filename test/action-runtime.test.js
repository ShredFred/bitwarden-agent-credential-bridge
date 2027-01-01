import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { PassThrough, Readable } from 'node:stream';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { createActionAccess } from '../src/action-access.mjs';
import { createActionRuntime } from '../src/action-runtime.mjs';
import { readActionFrames } from '../src/action-mcp.mjs';
import { generateFakeSentinel } from '../src/constants.js';

const bin = fileURLToPath(new URL('../bin/bridge-actions.mjs', import.meta.url));
const result = { ok: true, service: 'fake-sample-api', target_mode: 'simulation' };
const cli = (...args) => spawnSync(process.execPath, [bin, ...args],
  { timeout: 10000, encoding: 'utf8', windowsHide: true });
const action = 'service_status';
const profile = 'simulation';

test('scoped caller, fixed aliases, project isolation, offline validation and minimal projection', async t => {
  const profiles = ['company', 'personal'].map((project, i) => ({
    project, profile, account: 'reader_' + i, mode: 'read',
    actions: [{ name: action, alias: 'status_demo', effect: 'read' }],
  }));
  const access = createActionAccess({ profiles });
  t.after(() => access.close());
  const caller = new PassThrough();
  const project = 'company';
  const session = access.bind({ caller, project, profile, actions: [action], maxUses: 5 });
  const denied = createActionRuntime({ session, caller: new PassThrough(), project });
  const switched = createActionRuntime({ session, caller, project: 'personal' });
  assert.deepEqual(denied.catalog(), []);
  assert.equal((await denied.call(action, {})).ok, false);
  assert.deepEqual(switched.catalog(), []);
  let count = 0;
  const sentinel = generateFakeSentinel();
  const runtime = createActionRuntime({ session, caller, project, simulate: async c => {
    c.markDispatched();
    assert.equal(c.account, 'reader_0');
    count++;
    if (count === 2) throw new Error(sentinel);
    if (count === 3) return { ...result, service: sentinel };
    return { ...result, more: sentinel };
  } });
  const widened = createActionRuntime({ session, caller, project, candidate: {
    version: 1, service: 'fake-sample-api', credential_class: 'http_bearer', authorization: '{{credential}}',
    bind: 'http://127.0.0.1:0', upstream: 'http://127.0.0.1:0', method: 'DELETE', path: '/v1/resource',
  } });
  assert.deepEqual(widened.catalog(), []);
  assert.equal(widened.explain(action, {}).code, 'policy_review_required');
  assert.equal((await widened.call(action, {})).code, 'policy_review_required');
  for (const [name, input] of [[action, { bad: 2 }], [action, { max_wait_ms: -1 }],
    ['exec', {}], ['github_quota', {}], [action, { max_wait_ms: 9999 }]]) {
    const dry = runtime.explain(name, input);
    assert.equal(dry.ok, false);
    assert.equal(dry.code, (await runtime.call(name, input)).code);
  }
  assert.equal(runtime.explain(action, {}).ok, true);
  assert.equal(count, 0);
  assert.deepEqual(await runtime.call(action, {}), { ok: true, value: result });
  assert.deepEqual(await runtime.call(action, {}), { ok: false, code: 'action_failed' });
  assert.deepEqual(await runtime.call(action, {}), { ok: false, code: 'invalid_response' });
  assert.equal(access.audit().filter(e => e.status === 'completed').length, 1);
  assert.ok(!JSON.stringify(access.audit()).includes(sentinel));
  access.lock(project);
  assert.deepEqual(runtime.catalog(), []);
  assert.equal((await runtime.call(action, {})).ok, false);
  assert.equal(count, 3);
});

test('scoped CLI reads only projected data and rejects ambiguous or free-form tools', () => {
  assert.deepEqual(JSON.parse(cli('call', action).stdout), { ok: true, value: result });
  assert.equal(JSON.parse(cli('explain', action).stdout).decision, 'allowed');
  assert.equal(JSON.parse(cli('catalog').stdout).actions.length, 1);
  for (const args of [['call', action, '{"command":"date"}'], ['call', action, 'null'],
    ['call', action, '{}', 'extra'], ['call', 'github_quota'], ['call', 'fetch'],
    ['explain', action, '{"max_wait_ms":5001}']]) {
    const c = cli(...args);
    assert.equal(c.status, 1);
    assert.equal(JSON.parse(c.stdout).ok, false);
    assert.equal(c.stderr, '');
  }
});

test('CLI policy diff uses exit status 2 on valid privilege expansion', () => {
  const policy = { version: 1, service: 'fake', credential_class: 'http_bearer', authorization: '{{credential}}',
    bind: 'http://127.0.0.1:0', upstream: 'http://127.0.0.1:0', method: 'GET', path: '/test' };
  const diff = (after) => spawnSync(process.execPath, [bin, 'diff'], {
    input: JSON.stringify({ before: policy, after }), timeout: 10000, encoding: 'utf8', windowsHide: true,
  });
  assert.equal(diff(policy).status, 0);
  assert.equal(diff({}).status, 1);
  const added = diff([policy, { ...policy, method: 'POST' }]);
  assert.equal(added.status, 2);
  assert.equal(JSON.parse(added.stdout).expansions[0].method, 'POST');
});

test('PowerShell consumer gets only an action result', { skip: process.platform !== 'win32' }, () => {
  const script = fileURLToPath(new URL('../scripts/Invoke-BridgeAction.ps1', import.meta.url));
  const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command',
    "& '" + script.replaceAll("'", "''") + "' -Action service_status | ConvertTo-Json -Compress"],
  { encoding: 'utf8', timeout: 20000, windowsHide: true });
  assert.equal(child.status, 0);
  assert.equal(child.stderr, '');
  assert.deepEqual(JSON.parse(child.stdout), result);
});

test('stdio frames split across chunks are bounded and strictly UTF-8 encoded', async () => {
  const read = async chunks => {
    const out = [];
    for await (const line of readActionFrames(Readable.from(chunks), 16)) out.push(line);
    return out;
  };
  assert.deepEqual(await read(['{"h', 'i":1}\n{}\n']), ['{"hi":1}', '{}']);
  await assert.rejects(read([Buffer.alloc(17), '{}\n']));
  await assert.rejects(read([Buffer.from([0xff, 10])]));
  await assert.rejects(read(['{}']));
});

for (const [name, revision] of [['codex-fixture', '2025-11-25'], ['claude-fixture', '2025-06-18'],
  ['modern-fixture', '2026-07-28']]) {
  test('stdio MCP ' + name + ' negotiates, discovers and runs only its granted action',
    { timeout: 20000 }, async t => {
    const child = spawn(process.execPath, [bin, 'mcp'], { windowsHide: true });
    const close = once(child, 'close');
    t.after(() => { if (child.exitCode === null) child.kill(); });
    const sentinel = generateFakeSentinel();
    const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
    let stderr = '';
    child.stderr.on('data', chunk => { stderr += chunk; });
    const clientInfo = { name, version: '0.1' };
    const modern = revision === '2026-07-28';
    const meta = modern ? { _meta: {
      'io.modelcontextprotocol/clientInfo': clientInfo,
      'io.modelcontextprotocol/protocolVersion': revision,
      'io.modelcontextprotocol/clientCapabilities': {},
    } } : {};
    const rpc = async (method, params = {}) => {
      const id = randomUUID();
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params: { ...meta, ...params } }) + '\n');
      const line = await lines.next();
      assert.equal(line.done, false);
      assert.ok(!line.value.includes(sentinel));
      const data = JSON.parse(line.value);
      assert.equal(data.id, id);
      return data;
    };
    if (modern) {
      assert.deepEqual((await rpc('server/discover')).result.supportedVersions, [revision]);
      assert.equal((await rpc('tools/list', { _meta: { ...meta._meta,
        'io.modelcontextprotocol/protocolVersion': '1900-01-01' } })).error.code, -32022);
    } else {
      assert.ok((await rpc('tools/list')).error);
      const hello = await rpc('initialize', { protocolVersion: revision, capabilities: {}, clientInfo });
      assert.equal(hello.result.protocolVersion, revision);
      child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
    }
    const tools = (await rpc('tools/list')).result.tools;
    assert.deepEqual(tools.map(tool => tool.name), [action]);
    assert.equal(tools[0].inputSchema.additionalProperties, false);
    const ok = await rpc('tools/call', { name: action, arguments: { max_wait_ms: 5000 } });
    assert.deepEqual(ok.result.structuredContent, result);
    assert.deepEqual(JSON.parse(ok.result.content[0].text), result);
    if (modern) assert.equal(ok.result.resultType, 'complete');
    for (const bad of ['fetch', 'shell', 'resolve', 'github_quota', 'find', 'exec', 'get_secret']) {
      assert.ok((await rpc('tools/call', { name: bad, arguments: {} })).error);
    }
    for (const bad of [{ url: sentinel }, { command: sentinel }, { project: 'personal' },
      { credential: sentinel }, { max_wait_ms: '1' }, null]) {
      const invalid = await rpc('tools/call', { name: action, arguments: bad });
      assert.equal(invalid.result.isError, true);
      assert.equal(invalid.result.content[0].text, 'invalid_input');
    }
    assert.ok((await rpc('tools/call', { name: action, arguments: {}, approval: true })).error);
    assert.ok((await rpc('resources/list')).error);
    child.stdin.end();
    assert.equal((await close)[0], 0);
    assert.equal(stderr, '');
  });
}
