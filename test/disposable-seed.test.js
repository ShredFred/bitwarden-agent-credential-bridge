import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { disposableSeed } from '../src/disposable-seed.mjs';
import { startOperationalBridge, loadOperationalBindingsFile, selectOperationalBindings } from '../src/operational-bridge.mjs';
import { generateFakeSentinel } from '../src/constants.js';

function fixture(overrides = {}) {
  const projectId = randomUUID();
  const records = new Map(), confirmations = [];
  const deps = {
    profile: { alias: 'bridge-demo', mode: 'write', prefix: 'bridge_demo', projectId },
    allow: { allowed_project_ids: [projectId] },
    list: () => [...records.values()],
    inspect: keys => new Map(keys.map(k => [k, { exists: records.has(k), revision: 'a'.repeat(64) }])),
    create(key) {
      assert(!records.has(key));
      records.set(key, { key, id: randomUUID() });
      return { action: 'created', id: records.get(key).id, revision: 'a'.repeat(64) };
    },
    remove({ key, revision, id }) {
      assert.equal(revision, 'a'.repeat(64));
      assert.equal(records.get(key).id, id);
      records.delete(key);
      return { action: 'deleted' };
    },
    confirm(op, keys) {
      assert.deepEqual(keys, ['bridge_demo_bearer', 'bridge_demo_api_key']);
      confirmations.push(op);
      return true;
    },
    ...overrides,
  };
  return { deps, records, confirmations };
}

test('self-test is synthetic, old pruning and implicit write options are refused', () => {
  for (const [file, args, expected] of [
    ['seed-sm-operational', [], true],
    ['seed-sm-operational', ['--prune','--smoke','--i-approve-secrets-manager-machine-write'], false],
    ['seed-sm-operational', ['--disposable'], false],
    ['run-sm-browser-login-demo', [], true],
    ['run-sm-browser-login-demo', ['--i-approve-secrets-manager-machine-resolve'], false],
  ]) {
    const child = spawnSync(process.execPath, ['scripts/' + file + '.mjs', ...args], {
      encoding: 'utf8', windowsHide: true, timeout: 15000,
    });
    const output = JSON.parse(child.stdout);
    assert.equal(output.ok, expected);
    assert.equal(child.status, expected ? 0 : 1);
    if (expected) {
      assert.equal(output.live_secret_written, false);
      assert.equal(output.credential_source, 'synthetic');
    }
  }
});

test('one occupied key blocks the entire seed before prompting', async () => {
  const { deps, records, confirmations } = fixture();
  records.set('bridge_demo_api_key', { key: 'bridge_demo_api_key' });
  await assert.rejects(disposableSeed(deps), /empty_project_required/);
  assert.equal(records.size, 1);
  assert.deepEqual(confirmations, []);
  deps.allow.allowed_project_ids.push(randomUUID());
  await assert.rejects(disposableSeed(deps), /disposable_project_required/);
});

test('cleanup requires a second exact confirmation and a fresh complete inventory', async () => {
  const { deps, records, confirmations } = fixture();
  assert.equal((await disposableSeed(deps)).deleted, 2);
  assert.equal(records.size, 0);
  assert.deepEqual(confirmations, ['create','delete']);
  assert.equal((await disposableSeed({ ...deps, confirm: op => op === 'create' })).deleted, 0);
  assert.equal(records.size, 2);
  const changed = fixture();
  await assert.rejects(disposableSeed({ ...changed.deps, confirm(op) {
    if (op === 'delete') changed.records.get('bridge_demo_bearer').id = randomUUID();
    return true;
  } }), /incomplete_inventory/);
  assert.equal(changed.records.size, 2);
  const incomplete = fixture({ inspect: () => new Map() });
  await assert.rejects(disposableSeed(incomplete.deps), /incomplete_inventory/);
  assert.equal(incomplete.records.size, 2);
});

test('only selected aliases are resolved, simulated and announced', async () => {
  const repoRoot = process.cwd();
  const table = await loadOperationalBindingsFile(repoRoot, 'samples/operational/bindings-sm.example.json');
  const alias = table.bindings[0].alias;
  const seen = [];
  const options = { repoRoot, bindings: table, discoveryBind: 'http://127.0.0.1:0',
    resolveSecret: async binding => {
      seen.push(binding.alias);
      return { credential_class: binding.credential_class, credential: generateFakeSentinel() };
    },
  };
  for (const aliases of [[], ['missing'], [alias, alias], [alias,'unknown']]) {
    assert.throws(() => selectOperationalBindings(table, aliases));
    await assert.rejects(startOperationalBridge({ ...options, aliases }));
  }
  await assert.rejects(startOperationalBridge({ ...options, isolated: true }), /isolation_unavailable/);
  assert.deepEqual(seen, []);
  const bridge = await startOperationalBridge({ ...options, aliases: [alias] });
  try {
    assert.deepEqual(seen, [alias]);
    const info = await (await fetch(bridge.discoveryUrl + '/services')).json();
    assert.equal(info.services.length, 1);
    assert.equal(info.services[0].target_mode, 'loopback_simulation');
    assert.equal(info.services[0].credential_source, 'secrets_manager');
    assert.equal(info.services[0].last_external_contact, null);
    assert.equal(info.services[0].contracts[0].version, 1);
    assert.equal(info.services[0].isolation, 'same_user');
  } finally { await bridge.close(); }
});
