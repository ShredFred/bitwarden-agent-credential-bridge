import assert from 'node:assert/strict';
import { test } from 'node:test';
import { randomUUID } from 'node:crypto';
import { copyFile, mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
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
  const dir = await mkdtemp(path.join(os.tmpdir(), 'bridge-sdk-'));
  try {
    for (const name of ['sm-operation', 'sm-sdk', 'sm-sdk-worker', 'secrets-manager-bws-adapter']) {
      await copyFile(new URL('../src/' + name + '.mjs', import.meta.url), path.join(dir, name + '.mjs'));
    }
    const sdk = path.join(dir, 'node_modules', '@bitwarden', 'sdk-napi');
    for (const pkg of [sdk, sdk + '-' + target]) {
      await mkdir(pkg, { recursive: true });
      await writeFile(path.join(pkg, 'package.json'), JSON.stringify({ version: '1.0.0' }));
      await writeFile(path.join(pkg, 'index.js'), '');
    }
    await writeFile(path.join(sdk, 'index.js'), `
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
    const api = await import(pathToFileURL(path.join(dir, 'secrets-manager-bws-adapter.mjs')).href);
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
    assert.equal((await readdir(dir)).some(s => s.endsWith('.lock')), false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
