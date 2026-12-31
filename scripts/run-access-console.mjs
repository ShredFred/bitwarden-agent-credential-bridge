#!/usr/bin/env node
// Synthetic walkthrough only. Exposes no agent command executor or vault.
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { setTimeout as pause } from 'node:timers/promises';
import { createActionAccess } from '../src/action-access.mjs';
import { attachAccessConsole } from '../src/access-console.mjs';
import { attachAccessDesktop, desktopSelfTest } from '../src/access-desktop.mjs';

const profiles = ['sample_work', 'sample_home'].map(project => ({
  project, profile: 'worker', account: project + '_reader', mode: 'read',
  actions: [{ name: 'check_status', alias: 'service', effect: 'read' }],
}));
profiles.push({
  project: 'sample_work', profile: 'operator', account: 'sample_writer', mode: 'write',
  actions: [{ name: 'demo_edit', alias: 'service', effect: 'write' }],
});

// The trusted owner spawns two workers and a simulated administration client.
// Each sees only the catalog for its private pipe. There is no listening port.
async function supervise(host, { project, profile, actions }) {
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), '--demo-client'], {
    stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, env: {},
  });
  let session;
  const lines = createInterface({ input: child.stdout });
  const disconnect = () => { session?.close(); };
  child.on('error', disconnect);
  child.stdin.on('error', disconnect);
  child.stdout.on('error', disconnect);
  try {
    const caller = child.stdout;
    session = host.bindChild({ project, profile, child, actions: [actions[0].name], ttlMs: 100_000 });
    const queue = lines[Symbol.asyncIterator]();
    const { value: command } = await queue.next();
    if (command !== 'list') throw new Error('demo_request_invalid');
    child.stdin.write(JSON.stringify(session.list(caller)) + '\n');
    const { value: request } = await queue.next();
    if (!request || request.length > 128) throw new Error('demo_request_invalid');
    await session.run(caller, JSON.parse(request), async ({ signal, markDispatched }) => {
      markDispatched();
      await pause(profile === 'worker' ? 90_000 : 1000, undefined, { signal });
    });
  } finally {
    lines.close();
    session?.close();
    child.stdin.end();
    if (child.exitCode === null && child.pid) child.kill();
  }
}

if (process.argv.length === 3 && process.argv[2] === '--demo-client') {
  const input = createInterface({ input: process.stdin });
  process.stdout.write('list\n');
  for await (const line of input) {
    if (line === '["demo_edit"]' || line === '["check_status"]') {
      process.stdout.write(JSON.stringify({ name: JSON.parse(line)[0], input: {} }) + '\n');
    } else break;
  }
} else if (process.argv.length === 3 && process.argv[2] === '--desktop-self-test') {
  try {
    process.stdout.write(JSON.stringify(await desktopSelfTest()) + '\n');
  } catch {
    process.stderr.write('Desktop self-test unavailable or failed.\n');
    process.exitCode = 1;
  }
} else if (process.argv[2] !== '--demo' ||
    (process.argv.length !== 3 && !(process.argv.length === 4 && process.argv[3] === '--desktop'))) {
  process.stderr.write('Usage: node scripts/run-access-console.mjs --demo [--desktop] | --desktop-self-test\n');
  process.exitCode = 1;
} else {
  const host = createActionAccess({ profiles, approvalTimeoutMs: 60_000 });
  const desktop = process.argv[3] === '--desktop';
  try {
    const ui = desktop ? await attachAccessDesktop(host) : attachAccessConsole(host);
    process.stderr.write('Synthetic only. Two 90-second reads and one simulated edit.\n');
    await Promise.allSettled(profiles.map(profile => supervise(host, profile)));
    ui.close();
  } catch {
    host.close();
    process.stderr.write(desktop ? 'Desktop unavailable.\n' : 'Operator terminal required.\n');
    process.exitCode = 1;
  }
}
