import { createInterface } from 'node:readline/promises';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { loadSecretsManagerAllowConfig } from './secrets-manager-allow-config.mjs';
import { isSecretsManagerSameUserPlatform } from './secrets-manager-platforms.mjs';
import { storeSecretsManagerAccessToken, inspectSecretsManagerLocalState, checkBwsAvailable } from './secrets-manager-local-lifecycle.mjs';
import { readProjectProfiles, updateProjectProfile, ProjectProfileError } from './sm-project-profiles.mjs';
import { promptMachineToken } from './operator-prompt.mjs';
import { loadOperationalBindingsFile } from './operational-bridge.mjs';
import { operationalSelfTest } from './operational-self-test.mjs';
import { SM_OPERATIONAL_BINDINGS_PATH } from './secrets-manager-defaults.mjs';
import { compareDevice, deviceSnapshot, inspectMachine, rotateMachineToken } from './machine-operations.mjs';
import { buildSecretsManagerLiveScope } from './secrets-manager-live-gate.mjs';
import { collectSecretsManagerMachineBundle } from './secrets-manager-token-collector.mjs';
import { hasSecretsManagerSdk, verifySecretsManagerMachineToken } from './secrets-manager-bws-adapter.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const interactive = () => process.stdin.isTTY === true && process.stderr.isTTY === true;
async function question(text) {
  if (!interactive()) throw new Error('interactive_required');
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try { return (await rl.question(text + ' ')).trim(); }
  finally { rl.close(); }
}

async function doctor() {
  return inspectMachine({
    runtime: () => Number(process.versions.node.split('.')[0]) >= 20,
    supported: () => isSecretsManagerSameUserPlatform() &&
      (process.arch === 'x64' || (process.platform === 'darwin' && process.arch === 'arm64')),
    sdk: hasSecretsManagerSdk,
    legacyCli: async () => (await checkBwsAvailable()).bws_available,
    dialog: () => interactive() || (process.platform === 'win32' && Boolean(process.env.SESSIONNAME)) ||
      (process.platform === 'darwin' && existsSync('/usr/bin/osascript')) ||
      (Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY) &&
        ['/usr/bin/zenity','/usr/bin/kdialog'].some(p => existsSync(p))),
    config: async () => {
      const allow = await loadSecretsManagerAllowConfig();
      return readProjectProfiles().slice(2).every(p => allow.allowed_project_ids.includes(p.projectId));
    },
    store: async () => (await inspectSecretsManagerLocalState()).token_store_present,
    broker: async () => (await operationalSelfTest(['demo_bearer'])).ok,
  });
}

async function manageProfile(add) {
  const alias = await question('Local project alias?');
  if (!/^[a-z][a-z0-9_-]{1,31}$/.test(alias)) return { ok: false, code: 'invalid_profile' };
  const change = add ? { add: { alias,
    projectId: (await question('Already allowed project UUID?')).toLowerCase(),
    prefix: await question('Key prefix without final underscore?'),
    mode: (await question('Maximum access [read] or write?')) || 'read' } } : { remove: alias };
  const phrase = (add ? 'ADD ' : 'REMOVE ') + alias;
  if (await question('Type ' + phrase + ' to change this local mapping.') !== phrase) {
    return { ok: false, code: 'cancelled' };
  }
  return updateProjectProfile({ ...change, approved: true });
}

export async function runMachineCommand(argv) {
  const command = argv.join(' ');
  try {
    if (argv.some(a => /\s/.test(a))) return { ok: false, code: 'usage' };
    if (command === 'doctor') return await doctor();
    if (command === 'profile add' || command === 'profile remove') {
      return await manageProfile(argv[1] === 'add');
    }
    if (!['device export', 'device compare', 'rotate --approve-rotation', 'doctor --approve-read'].includes(command)) {
      return { ok: false, code: 'usage' };
    }
    const allow = await loadSecretsManagerAllowConfig();
    const { bindings } = await loadOperationalBindingsFile(root, SM_OPERATIONAL_BINDINGS_PATH);
    const collect = () => collectSecretsManagerMachineBundle(buildSecretsManagerLiveScope());
    if (command === 'doctor --approve-read') {
      const report = await doctor();
      if (!report.ok) return report;
      const bundle = await collect();
      const check = await verifySecretsManagerMachineToken({ accessToken: bundle.accessToken,
        allowedProjectIds: bundle.allow.allowed_project_ids, allowConfig: bundle.allow });
      const ok = check?.allowed_projects_visible === bundle.allow.allowed_project_ids.length;
      return { ...report, ok, sm_access: ok ? 'verified' : 'unverified' };
    }
    if (command === 'device export') return { ok: true, snapshot: deviceSnapshot(bindings, allow) };
    if (command === 'device compare') {
      let text = '';
      for await (const chunk of process.stdin) {
        if (text.length + chunk.length > 4096) return { ok: false, code: 'snapshot_too_large' };
        text += chunk;
      }
      return compareDevice(bindings, allow, JSON.parse(text.replace(/^\uFEFF/, '')).snapshot);
    }
    if (!interactive()) return { ok: false, code: 'interactive_required' };
    return await rotateMachineToken({
      allow, aliases: deviceSnapshot(bindings, allow).actions,
      preview: async (aliases, count) => await question(
        'This replaces the machine token for all consumers (' + count + ' allowed projects). Known slots: ' +
        (aliases.join(', ') || 'custom only') + '. Custom consumers may also be affected. Type CHECK to verify a new token.'
      ) === 'CHECK',
      prompt: promptMachineToken,
      verify: verifySecretsManagerMachineToken,
      activate: async () => await question('Type ACTIVATE to replace the local token. Revoke the old token separately in Bitwarden only after verification.') === 'ACTIVATE',
      refreshAllow: () => loadSecretsManagerAllowConfig(),
      store: storeSecretsManagerAccessToken,
      readBack: async () => (await collect()).accessToken,
    });
  } catch (e) {
    return { ok: false, code: e instanceof ProjectProfileError ? e.code : 'machine_operation_failed' };
  }
}
