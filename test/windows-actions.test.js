import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { nativeEnv, powershell, powerArgs } from '../src/sm-operator-native.mjs';
import { serveWindowsActions } from '../scripts/windows-actions.mjs';

const windows = { skip: process.platform !== 'win32' || process.arch !== 'x64', timeout: 45000 };
const root = fileURLToPath(new URL('../', import.meta.url));
const options = { cwd: root, encoding: 'utf8', env: { ...nativeEnv(), PATHEXT: '.EXE;.CMD;.BAT;.COM' }, windowsHide: true, timeout: 20000 };

test('Windows MCP rejects shared identities, arbitrary command lines and malformed SIDs', async () => {
  for (const sid of ['', 'S-1-5-18', 'S-1-5-19', 'S-1-5-32-544', 'S-1-5-80-0',
    'S-1-5-21-1-2-3-1234\n', 'S-1-5-21-1-2-3-1234 --run', 'S-1-5-21-1-2-3']) {
    await assert.rejects(serveWindowsActions(sid), /invalid_principal/);
  }
});

test('Windows MCP compiles, denies the owner, and refuses a mismatched client even with pipe access',
  windows, async t => {
    const build = spawnSync(powershell, [...powerArgs, '-File', 'scripts/build-windows-actions.ps1'], options);
    assert.equal(build.status, 0, build.stderr + build.stdout);
    const sid = spawnSync(powershell, [...powerArgs, '-Command',
      '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value'], options).stdout.trim();
    const run = spawnSync(process.execPath, ['scripts/windows-actions.mjs', sid], options);
    assert.equal(run.status, 1);
    assert.equal(run.stdout, '');
    assert.equal(run.stderr.trim(), 'windows_action_boundary_unavailable');

    // The owner has access to the pipe object. A local connection alone must
    // never admit the owner as the different user or dispatch an MCP action.
    const host = spawn(process.execPath, ['scripts/windows-actions.mjs', 'S-1-5-21-1-2-3-1234'],
      { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
    const closed = once(host, 'close');
    const reader = createInterface({ input: host.stderr });
    t.after(() => { reader.close(); if (host.exitCode === null) host.kill(); });
    let stdout = '';
    host.stdout.on('data', chunk => { stdout += chunk; });
    const [line] = await once(reader, 'line', { signal: AbortSignal.timeout(10000) });
    const info = JSON.parse(line);
    assert.equal(info.authorization_ready, false);
    assert.ok(Number.isInteger(info.pipe_pid) && info.pipe_pid > 0);
    const control = spawnSync(powershell, [...powerArgs, '-Command',
      "$ErrorActionPreference='Stop'; $p=[IO.Pipes.NamedPipeClientStream]::new('.', 'Bridge.Actions.v1." +
      info.pipe_pid + "', 'InOut', 'None', 'Identification'); $p.Connect(4000); " +
      "$rules=$p.GetAccessControl().GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier]); " +
      "$peer=@($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-5-21-1-2-3-1234' }); " +
      "if ($peer.Count -ne 1 -or [int]$peer[0].PipeAccessRights -ne 0x120083) { exit 4 }; " +
      "$p.WriteByte(1); try { if ($p.ReadByte() -ne -1) { exit 3 } } catch [IO.IOException] {} finally { $p.Dispose() }"],
    options);
    assert.equal(control.status, 0, control.stderr);
    assert.equal((await closed)[0], 1);
    assert.equal(stdout, '');
  });

test('the hosted service proof stops before staging on a local machine', windows, () => {
  const run = spawnSync(powershell, [...powerArgs, '-File', '.github/windows-proof/run.ps1'], options);
  assert.equal(run.status, 1);
  assert.match(run.stderr, /hosted_windows_runner_required/);
});
