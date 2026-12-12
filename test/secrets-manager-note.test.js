import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runNoteCli } from '../scripts/run-sm-secret-note.mjs';
import { readSmNote } from '../src/secrets-manager-note.mjs';
import { SM_DEFAULT_PROJECTS, SM_RESOLVE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';

const projectId = SM_DEFAULT_PROJECTS.private_hq;
const secretId = '1682750c-909a-43ab-910f-c0ccda27c5de';
const key = 'fixture-password';
const accessToken = 'synthetic-not-an-access-token';
const value = 'synthetic-password-never-output';
const note = 'Fixture: main account';
const opts = { projectId, secretId, key, accessToken, allow: { allowed_project_ids: [projectId] } };
const args = ['read', '--project', 'private-hq', '--id', secretId, '--key', key, SM_RESOLVE_APPROVAL_FLAG];
const reply = (patch = {}) => JSON.stringify({ id: secretId, projectId, key, value, note, ...patch });
const impossible = () => { throw new Error('must not run'); };
const expects = code => err => err.code === code;

test('checks exactly one secret ID by get; does not list or put token/value on argv', async () => {
  const calls = [];
  const result = await readSmNote(opts, async (_bin, argv, token) => {
    calls.push(argv);
    assert.deepEqual(argv, ['secret', 'get', secretId, '--output', 'json']);
    assert.equal(token, accessToken);
    return reply();
  });
  assert.equal(calls.length, 1);
  assert.deepEqual(result, { ok: true, notePresent: true });
});

test('only explicit display exposes untrusted note, never value, token or response metadata', async () => {
  const result = await readSmNote({ ...opts, show: true }, async () => reply({ extra: accessToken }));
  assert.deepEqual(result, { ok: true, notePresent: true, untrustedNote: note });
  assert.deepEqual(await readSmNote(opts, async () => reply({ note: '' })), { ok: true, notePresent: false });
});

test('no output on pasted password, token, or control characters', async () => {
  for (const unsafe of [value, 'text ' + accessToken, 'text\x1b[0m', '\u202e disguised', 'a\x00b']) {
    await assert.rejects(readSmNote({ ...opts, show: true }, async () => reply({ note: unsafe })), expects('note_output_blocked'));
  }
});

test('mismatched ID/key/project, missing note and invalid shape are refused', async () => {
  for (const patch of [{ projectId: SM_DEFAULT_PROJECTS.mivia }, { projectId: null },
    { key: 'other' }, { id: SM_DEFAULT_PROJECTS.mivia }, { note: null }, { note: 'x'.repeat(10001) },
    { value: null }]) {
    await assert.rejects(readSmNote(opts, async () => reply(patch)), expects('target_or_response_mismatch'));
  }
});

test('provider failures and JSON errors are sanitized', async () => {
  const bad = new Error(value);
  bad.stderr = accessToken;
  await assert.rejects(readSmNote(opts, async () => { throw bad; }),
    err => err.code === 'secret_get_failed' && !JSON.stringify(err).includes(value));
  await assert.rejects(readSmNote(opts, async () => value), expects('invalid_response'));
});

test('allowlist enforced before spawn, explicit endpoint preserved', async () => {
  await assert.rejects(readSmNote({ ...opts, allow: { allowed_project_ids: [SM_DEFAULT_PROJECTS.mivia] } }, impossible),
    expects('project_not_allowed'));
  const server_url = 'https://vault.example.invalid';
  await readSmNote({ ...opts, allow: { ...opts.allow, server_url } }, async (_bin, argv) => {
    assert.deepEqual(argv.slice(-2), ['--server-url', server_url]);
    return reply();
  });
});

test('CLI validates command and approval before collecting credential or accepting extra flags', async () => {
  const never = { collect: impossible, read: impossible };
  assert.deepEqual(await runNoteCli(args.slice(0, -1), never), { ok: false, code: 'approval_flag_required' });
  assert.deepEqual(await runNoteCli([...args, '--project', 'mivia'], never), { ok: false, code: 'usage' });
  assert.deepEqual(await runNoteCli([...args, '--prefix', 'fixture'], never), { ok: false, code: 'usage' });
  assert.deepEqual(await runNoteCli(args.map(s => s === 'private-hq' ? 'unknown' : s), never), { ok: false, code: 'invalid_target' });
});

test('CLI end-to-end parsing + synthetic bridge transport separates project and note output', async () => {
  const collect = async () => ({ allow: opts.allow, accessToken });
  const read = request => readSmNote(request, async () => reply());
  assert.deepEqual(await runNoteCli([...args, '--show-untrusted-note'], { collect, read }),
    { ok: true, notePresent: true, untrustedNote: note });
  assert.deepEqual(await runNoteCli(args.map(s => s === 'private-hq' ? 'mivia' : s), { collect, read }),
    { ok: false, code: 'project_not_allowed' });
});

test('actual executable refuses write and unapproved read with only JSON result', () => {
  const script = fileURLToPath(new URL('../scripts/run-sm-secret-note.mjs', import.meta.url));
  for (const [command, code] of [[['write', ...args.slice(1)], 'note_write_requires_atomic_backend'],
    [args.slice(0, -1), 'approval_flag_required']]) {
    const run = spawnSync(process.execPath, [script, ...command], { encoding: 'utf8' });
    assert.equal(run.status, 1);
    assert.equal(run.stderr, '');
    assert.deepEqual(JSON.parse(run.stdout), { ok: false, code });
  }
});
