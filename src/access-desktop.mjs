import { execFile, spawn } from 'node:child_process';
import { windowsNativeProbeEnv, WINDOWS_PROBE_TIMEOUT_MS } from './windows-native-probe.mjs';
import { tmpdir } from 'node:os';
import { win32 } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { attachOperatorDecisions, operatorCommand } from './access-console.mjs';

const script = fileURLToPath(new URL('../scripts/windows-access-console.ps1', import.meta.url));
// Windows PowerShell can spend over 20s on a clean machine loading WinForms.
// This applies only to initial UI setup. Approval lifetimes are independent.
const startupTimeoutMs = WINDOWS_PROBE_TIMEOUT_MS;
const maxFrame = 128 * 1024;
const command = /^(?:(?:approve|deny|stop) [0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|lock [a-z][a-z0-9_-]{0,47})$/;
const failure = () => new Error('desktop_unavailable');

function launchOptions() {
  const root = process.env.SystemRoot;
  if (process.platform !== 'win32' || !root || !/^[a-z]:\\Windows$/i.test(root)) throw failure();
  return {
    file: win32.join(root, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
    args: ['-NoLogo', '-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass',
      '-File', script],
    options: {
      windowsHide: true, cwd: root,
      env: windowsNativeProbeEnv(root, tmpdir()),
    },
  };
}

export async function desktopSelfTest() {
  const { file, args, options } = launchOptions();
  try {
    const { stdout, stderr } = await promisify(execFile)(file, [...args, '-SelfTest'], {
      ...options, encoding: 'utf8', timeout: startupTimeoutMs, maxBuffer: 1024,
    });
    if (stderr || stdout.trim() !== 'desktop_self_test_ok') throw failure();
    return { ok: true, displayed: false };
  } catch { throw failure(); }
}

// This is the entire host -> operator wire schema. Never serialize a grant,
// action input, account slot, raw controller event, result or error.
function projectFrame(controller, previews) {
  const { projects, jobs, unresolved } = controller.overview();
  const frame = {
    projects: projects.map(({ project, locked }) => ({ project, locked })),
    jobs: jobs.map(({ id, project, profile, action, target, state, expiresAt }) => {
      const preview = previews.get(id);
      return {
        id, project, profile, action, state,
        expires: new Date(expiresAt).toISOString().slice(11, 19),
        target, effect: preview?.effect ?? '', fields: preview?.fields ?? 0,
      };
    }),
    uncertain: unresolved.length,
    recent: unresolved.slice(-8).map(({ id, project, action }) => ({ id, project, action })),
  };
  const wire = JSON.stringify(frame) + '\n';
  if (Buffer.byteLength(wire) > maxFrame) throw failure();
  return wire;
}

// Trusted host adapter, also used with an in-memory duplex in tests. No app
// command accepts user-selected executables, input streams, ports or paths.
export function superviseDesktop(controller, child, { onQuit } = {}) {
  return new Promise((resolve, reject) => {
    let closed = false, ready = false, buffer = '', refresh, stall;
    let decisions, unsubscribe;
    let displayed = new Set();
    const startup = setTimeout(close, startupTimeoutMs);
    function close() {
      if (closed) return;
      closed = true;
      clearTimeout(startup);
      clearTimeout(refresh);
      clearTimeout(stall);
      process.off('SIGINT', close);
      process.off('SIGTERM', close);
      unsubscribe?.();
      decisions?.close();
      controller.close();
      child.stdin.end();
      const terminate = setTimeout(() => {
        if (child.exitCode === null && child.pid) child.kill();
      }, 2000);
      terminate.unref();
      child.once('exit', () => clearTimeout(terminate));
      if (!ready) reject(failure());
      else onQuit?.();
    }
    function send() {
      refresh = undefined;
      if (!ready || closed || stall) return;
      try {
        const frame = projectFrame(controller, decisions.previews);
        displayed = new Set(decisions.previews.keys());
        if (child.stdin.write(frame)) return;
        stall = setTimeout(close, 5000);
        child.stdin.once('drain', () => {
          clearTimeout(stall);
          stall = undefined;
          schedule();
        });
      } catch { close(); }
    }
    function schedule() {
      if (ready && !closed && !refresh && !stall) refresh = setTimeout(send, 40);
    }
    function consume(line) {
      if (!ready) {
        if (line !== 'ready') return close();
        clearTimeout(startup);
        ready = true;
        send();
        if (closed) return reject(failure());
        resolve(Object.freeze({ close }));
        return;
      }
      if (line === 'quit') return close();
      if (!command.test(line)) return close();
      const [verb, id] = line.split(' ');
      if ((verb === 'approve' || verb === 'deny') && !displayed.delete(id)) return;
      // A stale click can never act on a different row or grant.
      operatorCommand(controller, line, decisions.pending);
      schedule();
    }

    process.once('SIGINT', close);
    process.once('SIGTERM', close);
    child.once('exit', close);
    child.once('error', close);
    child.stdin.once('error', close);
    child.stdout.once('error', close);
    child.stdout.once('end', close);
    child.stderr.once('error', close);
    child.stderr.once('data', close);
    try {
      decisions = attachOperatorDecisions(controller, schedule);
      unsubscribe = controller.subscribe(schedule);
    } catch { close(); return; }
    child.stdout.on('data', chunk => {
      if (closed) return;
      if (!Buffer.isBuffer(chunk) || chunk.length > 4096) return close();
      for (const byte of chunk) {
        if (closed) return;
        if (byte === 10) {
          consume(buffer.endsWith('\r') ? buffer.slice(0, -1) : buffer);
          buffer = '';
        } else {
          if (buffer.length >= 72 || (byte !== 13 && (byte < 32 || byte > 126))) return close();
          buffer += String.fromCharCode(byte);
        }
      }
    });
  });
}

export async function attachAccessDesktop(controller, options) {
  try {
    const { file, args, options: spawnOptions } = launchOptions();
    const child = spawn(file, args, { ...spawnOptions, stdio: ['pipe', 'pipe', 'pipe'] });
    return await superviseDesktop(controller, child, options);
  } catch {
    controller.close();
    throw failure();
  }
}
