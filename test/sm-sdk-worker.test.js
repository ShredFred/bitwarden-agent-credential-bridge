import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, randomUUID } from 'node:crypto';
import { fork } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { worker, sdkWorkerArgs, workerEnvironment, hasSecretsManagerSdk } from '../src/sm-sdk-policy.mjs';
import { copyFile, mkdir, mkdtemp, readdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import os from 'node:os';
import path from 'node:path';

const target = {
  'win32-x64': 'win32-x64-msvc', 'linux-x64': 'linux-x64-gnu',
  'darwin-arm64': 'darwin-arm64', 'darwin-x64': 'darwin-x64',
}[process.platform + '-' + process.arch];

// Exercise the real child process, substituting only the native library with
// a deterministic fixture. No live SDK calls, environment edits or credentials.
test('SDK worker keeps generated credentials out of argv, env, stdout/stderr and failures', {
  skip: !target && 'Unsupported SDK platform',
}, async () => {
  const dir = await realpath(await mkdtemp(path.join(os.tmpdir(), 'bridge-sdk-')));
  try {
    const src = path.join(dir,'src');
    await mkdir(src);
    for (const name of ['sm-operation', 'sm-sdk', 'sm-sdk-worker', 'secrets-manager-bws-adapter']) {
      await copyFile(new URL('../src/' + name + '.mjs', import.meta.url), path.join(src, name + '.mjs'));
    }
    const sdk = path.join(dir, 'node_modules', '@bitwarden', 'sdk-napi');
    const native = sdk + '-' + target;
    const addon = path.join(native,'sdk-napi.' + target + '.node');
    await mkdir(path.join(sdk, 'dist/bitwarden_client'), { recursive: true });
    await mkdir(native, { recursive: true });
    await writeFile(path.join(sdk,'package.json'), JSON.stringify({ version: '1.0.0', main: './dist/index.js' }));
    await writeFile(path.join(native,'package.json'), JSON.stringify({ version: '1.0.0', main: path.basename(addon) }));
    const entry = path.join(sdk, 'dist/index.js');
    for (const rel of ['binding.js', 'dist/bitwarden_client/index.js', 'dist/bitwarden_client/schemas.js']) {
      await writeFile(path.join(sdk, rel), '');
    }
    await writeFile(addon, '');
    await writeFile(entry, `
      const p = process.permission;
      if (!p || p.has('child') || p.has('worker') || p.has('fs.write') ||
          p.has('fs.read', __dirname + '/unrelated-file') ||
          Object.keys(process.env).some(k => !/^(?:SystemRoot|windir)$/i.test(k))) throw Error('profile');
      const org = '00000000-0000-4000-8000-000000000001';
      const id = '00000000-0000-4000-8000-000000000002';
      const row = { organizationId: org, id, key: 'demo', note: '', revisionDate: new Date(0) };
      function check(value) {
        if (JSON.stringify([process.argv, process.execArgv, process.env]).includes(value)) throw Error('exposed');
      }
      exports.BitwardenClient = class {
        auth() {
          return { loginAccessToken: async token => {
            check(token);
            row.value = token.slice(-36);
            if (token.startsWith('deny')) throw Error(token);
            if (token.startsWith('wait')) await new Promise(() => {});
            this.create = token.startsWith('new');
          }};
        }
        projects() { return { get: async project => {
          row.projectId = project;
          return { id: project, organizationId: org };
        }}; }
        secrets() {
          const echo = (key, value) => {
            check(value);
            process.stdout.write(value);
            process.stderr.write(value);
            return { ...row, key, value };
          };
          return {
            list: async () => ({ data: this.create ? [] : [row] }),
            getByIds: async () => ({ data: [row] }),
            create: async (o, k, v) => echo(k, v),
            update: async (o, id, k, v) => echo(k, v),
          };
        }
      };
    `);
    // Replace static release digests only in this isolated mock application.
    // The production SDK policy has no injectable digest or executable path.
    const release = await readFile(new URL('../src/sm-sdk-policy.mjs', import.meta.url), 'utf8');
    const pins = [];
    for (const file of [path.join(sdk, 'package.json'), entry, path.join(sdk,'binding.js'),
      path.join(sdk, 'dist/bitwarden_client/index.js'), path.join(sdk, 'dist/bitwarden_client/schemas.js'),
      path.join(native,'package.json'), addon]) {
      pins.push([file, createHash('sha256').update(await readFile(file)).digest('hex')]);
    }
    const policy = release.replace(/const files = \[[\s\S]*?\n\];/, 'const files = ' + JSON.stringify(pins) + ';');
    // Exercise the optional Darwin package probe on every CI platform without
    // changing the current native target or extending its read permissions.
    const fixture = policy.replaceAll("process.platform === 'darwin'", "true");
    await writeFile(path.join(src, 'sm-sdk-policy.mjs'), fixture);
    const api = await import(pathToFileURL(path.join(src, 'secrets-manager-bws-adapter.mjs')).href);
    const projectId = randomUUID(), accessToken = randomUUID(), secretValue = '--' + randomUUID();
    const opts = {
      accessToken, projectId, secretKey: 'demo', secretValue,
      allowConfig: { allowed_project_ids: [projectId], path: path.join(dir, 'allow.json') },
    };
    assert.equal(api.hasSecretsManagerSdk(), true);
    assert.ok((await api.fetchSecretsManagerSecretValue(opts)) === accessToken);
    const { revision } = await api.inspectSecretsManagerSecret(opts);
    const updated = await api.upsertSecretsManagerSecret({ ...opts, expectedRevision: revision });
    assert.deepEqual(updated, { ok: true, action: 'updated' });
    const created = await api.upsertSecretsManagerSecret({ ...opts, accessToken: 'new' + accessToken, createOnly: true });
    assert.deepEqual(created, { ok: true, action: 'created' });
    await assert.rejects(api.fetchSecretsManagerSecretValue({ ...opts, accessToken: 'deny' + accessToken }),
      e => e.code === 'sdk_read_failed' && !JSON.stringify(e).includes(accessToken));
    await assert.rejects(api.fetchSecretsManagerSecretValue({
      ...opts, accessToken: 'wait' + accessToken, deadlineMs: Date.now() + 350,
    }), { code: 'operation_timeout' });
    const abort = new AbortController();
    const pending = api.fetchSecretsManagerSecretValue({ ...opts, accessToken: 'wait' + accessToken, signal: abort.signal });
    setTimeout(() => abort.abort(), 20);
    await assert.rejects(pending, { code: 'operation_aborted' });
    assert.equal((await readdir(dir)).some(s => s.endsWith('.lock')), false);
    await writeFile(path.join(sdk, path.basename(addon)), '');
    assert.equal(api.hasSecretsManagerSdk(), false);
    await rm(path.join(sdk, path.basename(addon)));
    await writeFile(addon, randomUUID());
    assert.equal(api.hasSecretsManagerSdk(), false);
    await assert.rejects(api.upsertSecretsManagerSecret({ ...opts, expectedRevision: revision }),
      { code: 'sdk_unavailable', outcome: 'not_written' });
    await writeFile(addon, '');
    assert.equal(api.hasSecretsManagerSdk(), true);
    const original = await readFile(entry);
    await writeFile(entry, '// changed');
    assert.equal(api.hasSecretsManagerSdk(), false);
    await writeFile(entry, original);
    assert.equal(api.hasSecretsManagerSdk(), true);
    const universal = sdk + '-darwin-universal';
    await mkdir(universal);
    await writeFile(path.join(universal, 'index.js'), '');
    assert.equal(api.hasSecretsManagerSdk(), false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('SDK worker refuses unrestricted execution before accepting an operation', { timeout: 10000 }, async t => {
  const child = fork(worker, [], {
    execArgv: [], env: workerEnvironment(), stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
  });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  let ready = false;
  child.on('message', () => { ready = true; });
  const [code] = await once(child, 'close');
  assert.notEqual(code, 0);
  assert.equal(ready, false);
});

test('worker rejects expanded child permissions before sending readiness', {
  timeout: 10000, skip: !target && 'Unsupported SDK platform',
}, async t => {
  const child = fork(worker, [], {
    execArgv: [...sdkWorkerArgs(), '--allow-child-process'],
    env: workerEnvironment(), stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
  });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  let ready = false;
  child.on('message', () => { ready = true; });
  const [code] = await once(child, 'close');
  assert.notEqual(code, 0);
  assert.equal(ready, false);
});

test('pinned real SDK loads under exact grants, then exits on disconnect without logging in', {
  timeout: 10000,
  skip: !target || !existsSync(new URL('../node_modules/@bitwarden/sdk-napi/package.json', import.meta.url))
    ? 'No installed native SDK for this target' : false,
}, async t => {
  assert.equal(hasSecretsManagerSdk(), true);
  const child = fork(worker, [], {
    execArgv: sdkWorkerArgs(), env: workerEnvironment(), stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
  });
  t.after(() => { if (child.exitCode === null) child.kill(); });
  const messages = [];
  child.on('message', data => { messages.push(data); child.disconnect(); });
  await once(child, 'exit');
  assert.deepEqual(messages, ['bridge-sdk-ready-v1']);
});
