#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { demoRuntime } from '../src/action-runtime.mjs';
import { serveActionMcp } from '../src/action-mcp.mjs';

export async function serveWindowsActions(sid) {
  if (process.platform !== 'win32' || process.arch !== 'x64' ||
      !/^S-1-5-(?:21-(?:\d{1,10}-){3}|80-(?:\d{1,10}-){4})\d{1,10}$/.test(sid)) throw new Error('invalid_principal');
  const exe = fileURLToPath(new URL('../dist/windows-actions/WindowsActionPipe.exe', import.meta.url));
  const child = spawn(exe, ['serve', sid], {
    windowsHide: true, env: { SystemRoot: process.env.SystemRoot },
    stdio: ['pipe', 'pipe', 'pipe'], timeout: 695000,
  });
  const closed = once(child, 'close');
  child.stdin.on('error', () => child.stdout.destroy());
  let ready = '';
  child.stderr.setEncoding('ascii');
  child.stderr.on('data', chunk => {
    ready += chunk;
    if (ready === 'ready\r\n') {
      process.stderr.write(JSON.stringify({ pipe_pid: child.pid, target_mode: 'simulation',
        authorization_ready: false }) + '\n');
    } else if (!'ready\r\n'.startsWith(ready)) child.kill();
  });
  try {
    const [status, [code]] = await Promise.all([
      serveActionMcp(demoRuntime(child.stdout), child.stdout, child.stdin).then(result => {
        child.stdin.end();
        return result;
      }), closed,
    ]);
    if (ready !== 'ready\r\n' || status !== 0 || code !== 0) throw new Error('session_failed');
  } finally {
    if (child.pid && child.exitCode === null && !child.signalCode) child.kill();
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    if (process.argv.length !== 3) throw new Error();
    await serveWindowsActions(process.argv[2]);
  } catch {
    console.error('windows_action_boundary_unavailable');
    process.exitCode = 1;
  }
}
