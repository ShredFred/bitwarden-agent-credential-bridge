import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { randomUUID } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { mkdtemp, rm, readdir } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  fetchSecretsManagerSecretValue as get,
  fetchSecretsManagerSecretValues as batch,
  inspectSecretsManagerSecret as preview,
  inspectSecretsManagerSecrets as inspect,
  readSecretsManagerNoteStatus as hasNote,
  listSecretsManagerSecretKeys as list,
  verifySecretsManagerMachineToken as verify,
  deleteSecretsManagerSecret as remove,
  upsertSecretsManagerSecret as save,
} from '../src/secrets-manager-bws-adapter.mjs';
import { buildSecretsManagerResolverGate, resolveSmBindings } from '../src/secrets-manager-resolver.mjs';
import { buildSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';

const projectId = randomUUID();
const other = randomUUID();
const org = randomUUID();
const accessToken = randomUUID();
const secretValue = '--' + randomUUID();
const allowConfig = { allowed_project_ids: [projectId] };
function fake() {
  const calls = [];
  const records = [];
  let tick = Date.now();
  function add(key, value = randomUUID(), note = randomUUID(), id = randomUUID()) {
    const row = { id, key, value, note, projectId, organizationId: org, revisionDate: new Date(tick++) };
    records.push(row);
    return row;
  }
  const projects = {
    get: async id => ({ id, organizationId: org, name: secretValue }),
    list: async () => ({ data: [{ id: projectId }] }),
  };
  const secrets = {
    list: async () => {
      calls.push('list');
      return { data: records.map(({ key, id, organizationId }) => ({ key, id, organizationId })) };
    },
    getByIds: async ids => {
      calls.push('get');
      return { data: records.filter(r => ids.includes(r.id)) };
    },
    create: async (o, k, v, n, ids) => {
      calls.push('create');
      assert.equal(o, org);
      assert.deepEqual(ids, [projectId]);
      return add(k, v, n);
    },
    update: async (o, id, k, v, n, ids) => {
      calls.push('update');
      assert.equal(o, org);
      assert.deepEqual(ids, [projectId]);
      const row = records.find(r => id === r.id);
      records.splice(records.indexOf(row), 1);
      return add(k, v, n, id);
    },
    delete: async ([id]) => {
      calls.push('delete');
      return { data: [{ id, error: null }] };
    },
  };
  const opts = {
    projectId, accessToken, allowConfig, secretKey: 'alpha', secretValue,
    clientFactory: () => ({
      auth: () => ({ loginAccessToken: async t => { assert.ok(t === accessToken); } }),
      projects: () => projects, secrets: () => secrets,
    }),
  };
  return { calls, records, secrets, projects, add, opts };
}
const rejects = (code, outcome = 'not_written') => err => err.code === code && err.outcome === outcome;
describe('Secrets Manager SDK contract', () => {
  it('uses one identifier list per project for an entire startup and forgets the values afterwards', async () => {
    const { opts, add, calls } = fake();
    add('alpha');
    const pass = add('beta');
    add('gamma');
    const rows = [
      { alias: 'service', sm_project_id: projectId, credential_class: 'http_basic',
        sm_secret_key: 'alpha', sm_secret_key_password: 'beta' },
      { alias: 'single', sm_project_id: projectId, credential_class: 'http_bearer', sm_secret_key: 'gamma' },
    ];
    const gate = buildSecretsManagerResolverGate(buildSecretsManagerLiveScope(), allowConfig);
    const run = () => resolveSmBindings(gate, rows, { accessToken, allow: allowConfig }, opts);
    assert.ok((await run()).get('service').password === pass.value);
    assert.deepEqual(calls, ['list', 'get']);
    pass.value = randomUUID();
    assert.ok((await run()).get('service').password === pass.value);
    assert.deepEqual(calls, ['list', 'get', 'list', 'get']);
    rows[1].sm_project_id = other;
    await assert.rejects(run, { code: 'project_not_allowed' });
    assert.equal(calls.length, 4);
  });

  it('fails closed on missing, duplicate, malformed and cross-project records', async () => {
    const { opts, add, records, secrets, calls } = fake();
    await assert.rejects(get(opts), rejects('secret_not_found'));
    add('alpha');
    add('alpha');
    await assert.rejects(get(opts), rejects('secret_ambiguous'));
    assert.equal(calls.includes('get'), false);
    records.pop();
    records[0].projectId = other;
    await assert.rejects(get(opts), rejects('secret_binding_mismatch'));
    await assert.rejects(save(opts), rejects('secret_binding_mismatch'));
    secrets.getByIds = async () => ({ data: [] });
    await assert.rejects(get(opts), rejects('secret_binding_mismatch'));
    secrets.list = async () => ({ data: [null] });
    await assert.rejects(save(opts), rejects('invalid_sdk_response'));
    await assert.rejects(batch({ ...opts, secretKeys: ['alpha', ''] }), rejects('invalid_secret_key'));
  });

  it('checks projects, exposes only bound metadata, never returns note text', async () => {
    const { opts, projects, add } = fake();
    const row = add('alpha', randomUUID(), secretValue);
    assert.equal(await hasNote(opts), true);
    assert.ok((await get({ ...opts, requireSingleProject: true })) === row.value);
    row.note = '';
    assert.equal(await hasNote(opts), false);
    assert.deepEqual(await list(opts), [{ id: row.id, key: row.key }]);
    assert.deepEqual(await verify({ ...opts, allowedProjectIds: [projectId] }),
      { ok: true, projects_listed: 1, allowed_projects_visible: 1 });
    projects.list = async () => ({ data: [{ id: projectId }, { id: other }] });
    await assert.rejects(list(opts), rejects('project_scoped_token_required'));
    await assert.rejects(get({ ...opts, requireSingleProject: true }), rejects('project_scoped_token_required'));
    assert.deepEqual(await list({ ...opts, onlyKeys: ['alpha'] }), [{ id: row.id, key: 'alpha' }]);
    await assert.rejects(get({ ...opts, projectId: other }), rejects('project_not_allowed'));
    projects.get = async () => ({ id: other, organizationId: org });
    await assert.rejects(get(opts), rejects('project_mismatch'));
  });

  it('does not fetch an oversized inventory for a metadata-only listing', async () => {
    const { opts, calls, add } = fake();
    for (let i = 0; i < 101; i++) add('demo' + i);
    await assert.rejects(list(opts), rejects('scoped_search_required'));
    assert.deepEqual(calls, ['list']);
    assert.equal((await list({ ...opts, onlyKeys: ['demo1'] })).length, 1);
  });

  it('creates only absent values and requires a fresh revision before editing or deleting', async () => {
    const { opts, calls, records } = fake();
    const statuses = await inspect({ ...opts, secretKeys: ['alpha', 'beta'] });
    assert.deepEqual(statuses.get('alpha'), { exists: false, revision: null });
    assert.deepEqual(await save({ ...opts, createOnly: true }), { ok: true, action: 'created' });
    assert.ok((await get(opts)) === secretValue);
    await assert.rejects(save(opts), rejects('revision_required'));
    await assert.rejects(save({ ...opts, createOnly: true }), rejects('secret_exists'));
    const expectedRevision = (await preview(opts)).revision;
    assert.match(expectedRevision, /^[0-9a-f]{64}$/);
    const note = randomUUID();
    records[0].note = note;
    assert.deepEqual(await save({ ...opts, expectedRevision, secretValue: randomUUID() }),
      { ok: true, action: 'updated' });
    assert.ok(records[0].note === note);
    await assert.rejects(save({ ...opts, expectedRevision }), rejects('revision_conflict'));
    assert.equal(calls.filter(s => s === 'update').length, 1);
    const secretId = records[0].id;
    await assert.rejects(remove({ ...opts, secretId, expectedRevision }), rejects('revision_conflict'));
    const current = (await preview(opts)).revision;
    await assert.rejects(remove({ ...opts, secretId: other, expectedRevision: current }), rejects('revision_conflict'));
    assert.deepEqual(await remove({ ...opts, secretId, expectedRevision: current }), { ok: true, action: 'deleted' });
    records.length = 0;
    await assert.rejects(save({ ...opts, expectedRevision: current }), rejects('revision_conflict'));
    const receipt = await save({ ...opts, createOnly: true, includeReceipt: true });
    assert.equal(receipt.id, records[0].id);
    assert.equal(receipt.revision, (await preview(opts)).revision);
    records[0].revisionDate = undefined;
    await assert.rejects(preview(opts), rejects('revision_unavailable'));
  });

  it('cooperating writers sharing one configuration serialize their version checks', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'bridge-write-'));
    try {
      const { opts, add } = fake();
      add('alpha');
      const expectedRevision = (await preview(opts)).revision;
      const write = () => save({ ...opts, expectedRevision, allowConfig: { ...allowConfig, path: path.join(dir, 'config') } });
      const outcomes = await Promise.allSettled([write(), write()]);
      assert.equal(outcomes.filter(o => o.status === 'fulfilled').length, 1);
      assert.equal(outcomes.find(o => o.status === 'rejected').reason.code, 'revision_conflict');
      assert.deepEqual(await readdir(dir), []);
    } finally { await rm(dir, { recursive: true, force: true }); }
  });

  it('retries only known transient reads and bounds backoff by the shared deadline', async () => {
    const { opts, add, secrets } = fake();
    const value = add('alpha').value;
    const original = secrets.list;
    let attempts = 0;
    const timings = [];
    secrets.list = async () => {
      if (++attempts < 3) throw Object.assign(new Error(secretValue), { code: 'ECONNRESET' });
      await sleep(20);
      return original();
    };
    assert.ok((await get({ ...opts, timings })) === value);
    assert.equal(attempts, 3);
    assert.equal(timings.filter(t => t.phase === 'retry').length, 2);
    assert.ok(timings.some(t => t.phase === 'list' && t.ms >= 15));
    assert.ok(timings.every(t => Object.keys(t).join() === 'phase,ms,outcome'));
    assert.ok(!JSON.stringify(timings).includes(secretValue));
    attempts = 0;
    secrets.list = async () => { attempts++; throw Object.assign(new Error(secretValue), { code: 'EACCES' }); };
    await assert.rejects(get(opts), rejects('sdk_read_failed'));
    assert.equal(attempts, 1);
    secrets.list = async () => new Promise(() => {});
    await assert.rejects(get({ ...opts, deadlineMs: Date.now() + 40 }), rejects('operation_timeout'));
  });

  it('never retries a write and treats lost responses as unknown', async () => {
    const { opts, secrets } = fake();
    let attempts = 0;
    secrets.create = async () => {
      attempts++;
      throw Object.assign(new Error(secretValue + accessToken), { code: 'ECONNRESET' });
    };
    await assert.rejects(save(opts), error => {
      const surface = JSON.stringify(error) + error.message + error.stack;
      return rejects('write_unconfirmed', 'unknown')(error) &&
        !surface.includes(accessToken) && !surface.includes(secretValue);
    });
    assert.equal(attempts, 1);
    secrets.create = async () => new Promise(() => {});
    await assert.rejects(save({ ...opts, deadlineMs: Date.now() + 100 }), rejects('write_unconfirmed', 'unknown'));
  });

  it('rejects legacy executable injection and malformed overrides before authentication', async () => {
    const { opts } = fake();
    await assert.rejects(get({ ...opts, runCommand() {} }), rejects('legacy_transport_forbidden'));
    for (const server_url of ['http://example.test', 'https://a@example.test', 'https://example.test/?x', 'https://example.test/#x']) {
      await assert.rejects(get({ ...opts, allowConfig: { ...allowConfig, server_url } }), rejects('invalid_endpoint'));
    }
  });
});
