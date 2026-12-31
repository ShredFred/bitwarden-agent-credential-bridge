import { spawn } from 'node:child_process';
import path from 'node:path';
import { resolveLinuxGuiTool, dialogEnv } from './linux-sm-dialog.mjs';

export const powershell = path.join(process.env.SystemRoot || 'C:\\Windows',
  'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
export const powerArgs = ['-NoLogo', '-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass'];

export function nativeEnv() {
  const keys = new Set(['path','systemroot','windir','temp','tmp','tmpdir','home','userprofile',
    'appdata','localappdata','programfiles','programdata','lang','lc_all','xdg_config_home','psmodulepath']);
  return Object.fromEntries(Object.entries(process.env).filter(([k]) => keys.has(k.toLowerCase())));
}

// Bound the two private dialog pipes. Errors are fixed codes. Neither raw
// stderr nor malformed JSON is propagated.
export function nativeJson(command, args, { timeoutMs, input = '' }) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      windowsHide: true, stdio: ['pipe', 'pipe', 'ignore'], env: nativeEnv(),
    });
    let text = '';
    function abort(code) {
      clearTimeout(timer);
      child.kill('SIGKILL');
      reject(new Error(code));
    }
    const timer = setTimeout(() => abort('dialog_timeout'), timeoutMs);
    child.stdin.on('error', () => abort('dialog_failed'));
    child.stdin.end(input);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', chunk => {
      if (text.length + chunk.length > 256 * 1024) abort('dialog_overflow');
      else text += chunk;
    });
    child.on('error', () => abort('dialog_failed'));
    child.on('close', code => {
      clearTimeout(timer);
      if (code !== 0 || !text.trim()) reject(new Error('dialog_failed'));
      else resolve(text.trim());
    });
  });
}

function messageBox(kind) {
  // Search results are always sent over a private input pipe. Never interpolate
  // a result name into an executable command or a CLI argument.
  const progress = kind === 'progress';
  if (process.platform === 'win32') {
    return [powershell, [...powerArgs, '-Command',
      '[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); Add-Type -AssemblyName System.Windows.Forms; [void][Windows.Forms.MessageBox]::Show([Console]::In.ReadToEnd(),"Bridge - local search")'],
    nativeEnv()];
  }
  if (process.platform === 'darwin') {
    const jxa = "ObjC.import('Cocoa'); const a=$.NSAlert.alloc.init; a.messageText='Agent Credential Bridge'; " +
      'a.informativeText=ObjC.unwrap($.NSString.alloc.initWithDataEncoding($.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile,$.NSUTF8StringEncoding)); ' +
      "a.addButtonWithTitle('" + (progress ? 'Stop after this field' : 'OK') + "'); $.NSApplication.sharedApplication.activateIgnoringOtherApps(true); a.runModal();";
    return ['/usr/bin/osascript', ['-l', 'JavaScript', '-e', jxa], nativeEnv()];
  }
  const gui = resolveLinuxGuiTool();
  if (!gui) return null;
  if (gui.kind === 'zenity') {
    return [gui.bin, ['--text-info', '--title', 'Agent Credential Bridge',
      '--ok-label', progress ? 'Stop after this field' : 'OK'], dialogEnv()];
  }
  return [gui.bin, ['--textbox', '/dev/stdin', '--title', 'Agent Credential Bridge'], dialogEnv()];
}

function show(kind, message, onClose) {
  const spec = messageBox(kind);
  if (!spec) throw new Error('dialog_display_unavailable');
  const [bin, args, env] = spec;
  const child = spawn(bin, args, { env, windowsHide: true, stdio: ['pipe', 'ignore', 'ignore'] });
  let closed = false;
  function finish(ok) {
    if (closed) return;
    closed = true;
    clearTimeout(timer);
    onClose(ok);
  }
  const stop = () => { finish(false); child.kill('SIGKILL'); };
  const timer = setTimeout(stop, 300_000);
  child.on('error', stop);
  child.on('close', code => finish(code === 0));
  child.stdin.on('error', stop);
  child.stdin.end(message);
  return () => { closed = true; clearTimeout(timer); child.kill('SIGKILL'); };
}

export function displayNames({ matching_keys, matching_count, truncated }) {
  const lines = ['Matching names (' + matching_count + ')', ...matching_keys];
  if (truncated) lines.push('Showing the first 20. Narrow the query to see more.');
  return new Promise(resolve => show('names', lines.join('\n'), resolve));
}

// Native macOS/Linux progress is deliberately separate from the prompt.
// Closing it during a write cancels subsequent fields, never retries the active one.
export function progressDialog() {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  let hide;
  return {
    signal: controller.signal,
    beforeField({ index, total }) {
      hide?.();
      if (controller.signal.aborted) return false;
      hide = show('progress', 'Saving field ' + (index + 1) + ' of ' + total +
        '\nClose this window to stop after the current field.', cancel);
      return true;
    },
    close() { hide?.(); },
  };
}
