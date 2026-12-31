#!/usr/bin/env node
/**
 * Guided same-user Secrets Manager setup.
 *
 * Windows: opens a credential window — paste the machine access token as the
 * password. Writes allowlist (MiViA + private-hq) + DPAPI store.
 * macOS: prompts once in the terminal for the token (not echoed), then stores
 * it in the same-user Keychain. Prefer `npm run setup:sm:wizard` for the GUI.
 * Linux: same hidden TTY prompt, then owner-only XDG token file. Prefer
 * `npm run setup:sm:wizard` (zenity/kdialog) when a display is present.
 *
 * Never prints the token. LocalService not required.
 */
import process from 'node:process';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { promptMachineToken } from '../src/operator-prompt.mjs';
import {
  SM_DEFAULT_ALLOWED_PROJECT_IDS,
  SM_SETUP_APPROVAL_FLAG,
} from '../src/secrets-manager-defaults.mjs';
import {
  defaultSecretsManagerMachineId,
  SecretsManagerLifecycleError,
} from '../src/secrets-manager-local-lifecycle.mjs';
import { applySecretsManagerWizardSetup } from '../src/macos-sm-wizard.mjs';
import { withBwsDiagnostic, hasSecretsManagerSdk } from '../src/secrets-manager-bws-adapter.mjs';

function emit(payload, code = 0) {
  process.stdout.write(`${JSON.stringify(withBwsDiagnostic(payload))}\n`);
  process.exitCode = code;
}

function defaultMachineId() {
  return defaultSecretsManagerMachineId();
}

async function promptMachineId() {
  const rl = readline.createInterface({ input, output });
  try {
    const suggested = defaultMachineId();
    const answer = (await rl.question(
      `Machine id [${suggested}] (letters/digits/_/-): `,
    )).trim();
    return answer.length > 0 ? answer.toLowerCase() : suggested;
  } finally {
    rl.close();
  }
}

if (!process.argv.includes(SM_SETUP_APPROVAL_FLAG)) {
  emit({
    ok: false,
    code: 'approval_flag_required',
    required_flag: SM_SETUP_APPROVAL_FLAG,
    hint: `npm run setup:sm -- ${SM_SETUP_APPROVAL_FLAG}`,
    authorization_ready: false,
  }, 1);
} else if (process.platform !== 'win32' && process.platform !== 'darwin' && process.platform !== 'linux') {
  emit({ ok: false, code: 'unsupported_platform', authorization_ready: false }, 1);
} else {
  try {
    output.write('\n=== Bitwarden Secrets Manager setup (same-user) ===\n');
    output.write('1) Machine account token from Bitwarden SM\n');
    output.write('2) Select the project allowlist for this machine\n');
    output.write('3) No LocalService / LaunchDaemon / extra OS user needed\n\n');

    if (!hasSecretsManagerSdk()) {
      emit({
        ok: false,
        code: 'sdk_unavailable',
        authorization_ready: false,
      }, 1);
    } else {
      const machineId = await promptMachineId();
      if (!input.isTTY || !output.isTTY || !/^[a-z][a-z0-9_-]{0,63}$/.test(machineId)) {
        throw new SecretsManagerLifecycleError('interactive_setup_required');
      }
      const rl = readline.createInterface({ input, output });
      let selected;
      try {
        selected = (await rl.question('Allowed project UUIDs, comma-separated (Enter for both built-ins): ')).trim();
      } finally { rl.close(); }
      const ids = selected ? selected.split(',').map(s => s.trim().toLowerCase()) : [...SM_DEFAULT_ALLOWED_PROJECT_IDS];
      const token = await promptMachineToken(machineId);
      const allow = await applySecretsManagerWizardSetup({ machineId, token, allowedProjectIds: ids });
      emit({
        ok: true,
        setup_complete: true,
        machine_id: allow.machine_id,
        project_count: allow.project_count,
        sdk_available: true,
        token_stored: true,
        allow_config_written: true,
        authorization_ready: false,
        helper_vault_free: true,
        next: 'npm run seed:sm',
      });
    }
  } catch (error) {
    const code = error instanceof SecretsManagerLifecycleError
      ? error.code
      : 'setup_failed';
    emit({ ok: false, code, authorization_ready: false, helper_vault_free: true }, 1);
  }
}
