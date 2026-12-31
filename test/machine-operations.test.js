import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { PassThrough } from 'node:stream';
import { projectProfiles, updateProjectProfile, resolveSmProject } from '../src/sm-project-profiles.mjs';
import { promptMachineToken } from '../src/operator-prompt.mjs';
import { SM_DEFAULT_ALLOWED_PROJECT_IDS as ids } from '../src/secrets-manager-defaults.mjs';
import { deviceSnapshot, compareDevice, rotateMachineToken, inspectMachine } from '../src/machine-operations.mjs';

test('third project is local, allowlisted and non-ambiguous; deletion never broadens access', t => {
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'bridge-profile-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir,'sm-machine.allow.json');
  const p = { alias: 'unittest', prefix: 'ut', mode: 'read', projectId: randomUUID() };
  const doc = { schema_version: 1, machine_id: 'test', allowed_project_ids: [...ids,p.projectId] };
  fs.writeFileSync(file, JSON.stringify(doc), { mode: 0o600 });
  assert.throws(() => updateProjectProfile({ add: p }, file), /approval/);
  assert.throws(() => updateProjectProfile({ add: { ...p, projectId: randomUUID() }, approved: true }, file), /not_allowed/);
  updateProjectProfile({ add: p, approved: true }, file);
  assert.deepEqual(resolveSmProject('unittest', file), p);
  assert.equal(resolveSmProject('private_hq', file).alias, 'private-hq');
  for (const patch of [{ alias: 'privatehq' }, { alias: 'constructor' }, { prefix: 'phq' },
    { projectId: ids[1] }, { mode: 'admin' }, { url: 'https://example.invalid' }]) {
    assert.throws(() => projectProfiles([{ ...p, ...patch }]));
  }
  assert.throws(() => updateProjectProfile({ add: p, approved: true }, file), /conflict/);
  assert.throws(() => updateProjectProfile({ remove: 'mivia', approved: true }, file));
  updateProjectProfile({ remove: p.alias, approved: true }, file);
  assert.throws(() => resolveSmProject('unittest', file), /unknown_project/);
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), doc);
  fs.writeFileSync(path.join(dir, 'sm-projects.json'), '{');
  assert.throws(() => resolveSmProject('missing', file), /unreadable/);
});

test('second machine reports exact missing public bindings and exports no private references', () => {
  const hidden = randomUUID();
  const bindings = [...ids, hidden].map((id, i) => ({ alias: ['demo_a','demo_b','private'][i], sm_project_id: id }));
  const snap = deviceSnapshot(bindings, { allowed_project_ids: [...ids,hidden] });
  assert.deepEqual(snap.actions, ['demo_a','demo_b']);
  assert.ok([...ids,hidden].every(x => !JSON.stringify(snap).includes(x)));
  const local = { allowed_project_ids: [ids[0]] };
  assert.deepEqual(compareDevice(bindings, local, snap).missing, ['demo_b']);
  for (const patch of [{ actions: ['private'] }, { actions: ['unknown'] }, { actions: ['demo_a','demo_a'] }, { version: 2 }, { token: hidden }]) {
    assert.throws(() => compareDevice(bindings, local, { ...snap, ...patch }));
  }
});

test('diagnostic isolates failing probe and never returns its raw exception', async () => {
  const secret = randomUUID();
  const probes = Object.fromEntries(['runtime','supported','sdk','legacyCli','dialog','config','store','broker']
    .map(name => [name, async () => true]));
  for (const key of Object.keys(probes)) {
    const report = await inspectMachine({ ...probes, [key]: () => { throw new Error(secret); } });
    assert.equal(report.checks.filter(row => row.remedy).length, 1);
    assert.equal(report.ok, ['legacyCli','dialog'].includes(key));
    assert.equal(report.sm_access, 'untested');
    assert.equal(report.authorization_ready, false);
    assert(!JSON.stringify(report).includes(secret));
  }
});

test('rotation checks candidate before activation and verifies fresh readback', async () => {
  const token = randomUUID();
  let writes = 0, checks = 0;
  const deps = {
    allow: { allowed_project_ids: ids, machine_id: 'unit' }, aliases: ['unit'],
    preview: () => true, activate: () => true, prompt: () => token,
    verify: () => { checks++; return { allowed_projects_visible: ids.length }; },
    refreshAllow: () => ({ allowed_project_ids: [...ids], machine_id: 'unit' }),
    store: async () => { writes++; }, readBack: () => token,
  };
  for (const option of [{ verify: () => { throw new Error(token); } }, { activate: () => false },
    { preview: () => false }, { verify: () => ({ allowed_projects_visible: 1 }) }]) {
    const result = await rotateMachineToken({ ...deps, ...option });
    assert.equal(result.activated,false);
    assert(!JSON.stringify(result).includes(token));
    assert.equal(writes,0);
  }
  for (const change of [{ machine_id: 'other' }, { allowed_project_ids: [ids[0]] },
    { server_url: 'https://other.invalid' }]) {
    const result = await rotateMachineToken({ ...deps, refreshAllow: () => ({ ...deps.allow, ...change }) });
    assert.equal(result.code, 'configuration_changed');
    assert.equal(writes, 0);
  }
  checks = 0;
  const ok = await rotateMachineToken(deps);
  assert(ok.verified && ok.activated && ok.remote_revocation === 'manual_pending');
  assert.equal(checks,2);
  assert.equal(writes,1);
  assert(!JSON.stringify(ok).includes(token));
  assert.equal((await rotateMachineToken({ ...deps, readBack: () => randomUUID() })).code, 'readback_unconfirmed');
  assert.equal((await rotateMachineToken({ ...deps, store: () => { throw new Error(token); } })).activated, null);
});

test('hidden terminal handles a paste in one chunk and restores raw mode', async () => {
  const input = new PassThrough(), output = new PassThrough();
  input.isTTY = output.isTTY = true;
  input.setRawMode = mode => { input.isRaw = mode; };
  const sentinel = randomUUID();
  const result = promptMachineToken('test',input,output);
  input.write(sentinel + '\r\n');
  assert.equal(await result, sentinel);
  assert.equal(input.isRaw, false);
  assert(!output.read().toString().includes(sentinel));
  input.isTTY = false;
  await assert.rejects(promptMachineToken('test', input, output), /interactive_setup_required/);
});
