#!/usr/bin/env node
/**
 * Apply wizard inputs: machine id (+ optional server_url) from env, token on stdin.
 * Never prints the token. Used by the Windows WinForms and macOS AppKit wizards.
 */
import process from 'node:process';
import { SM_SETUP_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { applySecretsManagerWizardSetup } from '../src/macos-sm-wizard.mjs';
import { hasSecretsManagerSdk } from '../src/secrets-manager-bws-adapter.mjs';

function emit(payload, code = 0) {
  process.stdout.write(`${JSON.stringify(payload)}\n`);
  process.exitCode = code;
}

function readStdinLine() {
  return new Promise((resolve, reject) => {
    let data = '';
    const timer = setTimeout(() => {
      process.stdin.destroy();
      reject(new Error('stdin_timeout'));
    }, 30000);
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (chunk) => {
      if (data.length + chunk.length > 8194) {
        clearTimeout(timer);
        process.stdin.destroy();
        reject(new Error('invalid_token'));
      } else data += chunk;
    });
    process.stdin.on('end', () => {
      clearTimeout(timer);
      resolve(data.replace(/\r?\n$/, '').trim());
    });
    process.stdin.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

if (!process.argv.includes(SM_SETUP_APPROVAL_FLAG)) {
  emit({ ok: false, code: 'approval_flag_required' }, 1);
} else {
  try {
    const machineId = process.env.SM_WIZARD_MACHINE_ID;
    const serverUrl = process.env.SM_WIZARD_SERVER_URL;
    delete process.env.SM_WIZARD_MACHINE_ID;
    delete process.env.SM_WIZARD_SERVER_URL;
    if (!hasSecretsManagerSdk()) throw new Error('sdk_unavailable');
    const token = await readStdinLine();
    if (!/^[!-~]{16,8192}$/.test(token)) throw new Error('invalid_token');
    const result = await applySecretsManagerWizardSetup({ machineId, token, serverUrl });
    emit(result);
  } catch {
    emit({ ok: false, code: 'setup_failed', authorization_ready: false }, 1);
  }
}
