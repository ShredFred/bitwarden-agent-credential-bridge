import path from 'node:path';
import { spawn } from 'node:child_process';
import { SecretsManagerLifecycleError } from './secrets-manager-local-lifecycle.mjs';

export async function promptTokenWindows(machineId) {
  // Comfortable Windows credential dialog: password field = access token.
  const systemRoot = process.env.SystemRoot;
  if (typeof systemRoot !== 'string' || systemRoot.length < 1) {
    throw new SecretsManagerLifecycleError('system_root_absent');
  }
  const powershell = path.join(
    systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe',
  );
  const ps = `
$ErrorActionPreference = 'Stop'
$cred = Get-Credential -UserName '${machineId.replace(/'/g, "''")}' -Message 'Paste Bitwarden Secrets Manager access token as the password'
if ($null -eq $cred) { [Console]::Error.Write('cancelled'); exit 2 }
$net = $cred.GetNetworkCredential()
if ($null -eq $net -or [string]::IsNullOrWhiteSpace($net.Password)) {
  [Console]::Error.Write('token_absent'); exit 3
}
[Console]::Out.Write($net.Password)
`;
  return await new Promise((resolve, reject) => {
    const child = spawn(powershell, [
      '-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', ps,
    ], {
      windowsHide: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: process.env,
    });
    let stdout = '';
    let stderr = '';
    child.once('error', () => reject(new SecretsManagerLifecycleError('token_prompt_failed')));
    child.stdout.on('data', c => {
      if (stdout.length + c.length > 8192) {
        child.kill();
        reject(new SecretsManagerLifecycleError('invalid_token'));
      } else stdout += c;
    });
    child.stderr.on('data', c => { if (stderr.length < 512) stderr += c; });
    child.on('close', (code) => {
      if (code !== 0 || !stdout) {
        reject(new SecretsManagerLifecycleError(
          stderr.includes('cancelled') ? 'cancelled' : 'token_prompt_failed',
        ));
        return;
      }
      resolve(stdout.trim());
    });
  });
}


// Avoid attaching readline to the terminal while a token is being typed.
export async function promptMachineToken(machineId, input = process.stdin, output = process.stderr) {
  if (process.platform === 'win32' && input === process.stdin) return promptTokenWindows(machineId);
  if (!input.isTTY || !output.isTTY || typeof input.setRawMode !== 'function') {
    throw new SecretsManagerLifecycleError('interactive_setup_required');
  }
  output.write('Paste the new machine token (hidden), then press Enter. ');
  const wasRaw = input.isRaw;
  return new Promise((resolve, reject) => {
    let line = '';
    function finish(code) {
      input.off('data', data);
      input.off('end', cancel);
      input.off('error', cancel);
      input.setRawMode(Boolean(wasRaw));
      input.pause();
      output.write('\n');
      if (code) reject(new SecretsManagerLifecycleError(code));
      else resolve(line);
      line = '';
    }
    function cancel() { finish('cancelled'); }
    function data(chunk) {
      for (const c of String(chunk)) {
        if (c === '\r' || c === '\n') return finish(line.length >= 16 ? null : 'invalid_token');
        if (c === '\x03' || c === '\x04') return cancel();
        if (c === '\x7f' || c === '\b') line = line.slice(0, -1);
        else if (!/^[!-~]$/.test(c) || line.length >= 8192) return finish('invalid_token');
        else line += c;
      }
    }
    input.setRawMode(true);
    input.on('data', data).once('end', cancel).once('error', cancel);
    input.resume();
  });
}
