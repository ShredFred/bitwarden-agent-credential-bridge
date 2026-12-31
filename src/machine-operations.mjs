import { isDeepStrictEqual } from 'node:util';
import { SM_DEFAULT_ALLOWED_PROJECT_IDS } from './secrets-manager-defaults.mjs';

// This format contains only public slots in the reference catalog. No account
// labels, local IDs, endpoints or project identifiers are portable.
export function deviceSnapshot(bindings, allow) {
  const slots = bindings.filter(b => SM_DEFAULT_ALLOWED_PROJECT_IDS.includes(b.sm_project_id)
    && allow.allowed_project_ids.includes(b.sm_project_id))
    .map(b => b.alias).sort();
  return { version: 1, catalog: 'sample-services-v1', actions: slots };
}

export function compareDevice(bindings, allow, input) {
  const valid = new Set(bindings.filter(b => SM_DEFAULT_ALLOWED_PROJECT_IDS.includes(b.sm_project_id)).map(b => b.alias));
  if (!input || Object.keys(input).sort().join() !== 'actions,catalog,version' ||
      input.version !== 1 || input.catalog !== 'sample-services-v1' ||
      !Array.isArray(input.actions) || input.actions.length > valid.size ||
      new Set(input.actions).size !== input.actions.length ||
      input.actions.some(x => !valid.has(x))) throw new Error('incompatible_snapshot');
  const current = new Set(deviceSnapshot(bindings, allow).actions);
  const missing = input.actions.filter(action => !current.has(action));
  return { ok: !missing.length, missing, scope: 'public_bindings_only', access_verified: false };
}

export async function inspectMachine({ runtime, supported, sdk, legacyCli, dialog, config, store, broker }) {
  const checks = [];
  const check = async (id, probe, remedy, required = true) => {
    let ok = false;
    try { ok = await probe() === true; } catch { /* suppress OS details */ }
    checks.push({ id, ok, required, ...(ok ? {} : { remedy }) });
  };
  await check('node', runtime, 'Install a supported Node.js version (20+).');
  await check('platform', supported, 'Use Windows x64, macOS x64/arm64 or Linux x64 glibc.');
  await check('sdk', sdk, 'Install the pinned SDK for this OS with npm ci --omit=dev --ignore-scripts.');
  await check('bws_optional', legacyCli, 'Legacy CLI absent. SDK operations do not require it.', false);
  await check('operator_dialog', dialog, 'Use an interactive desktop or supported terminal.', false);
  await check('machine_configuration', config, 'Run the local setup wizard and validate project profiles.');
  await check('token_store_metadata', store, 'Complete local setup for this machine.');
  await check('loopback_broker', broker, 'Check local loopback policy and the sample files.');
  return { ok: checks.every(x => !x.required || x.ok), checks, sm_access: 'untested',
    target_mode: 'loopback_simulation', authorization_ready: false };
}

export async function rotateMachineToken({ allow, aliases, preview, prompt, verify, activate, refreshAllow, store, readBack }) {
  const status = { activated: false, verified: false, remote_revocation: 'manual_pending' };
  const failed = code => ({ ...status, ok: false, code });
  let phase = 'preview_failed';
  try {
    if (await preview(aliases, allow.allowed_project_ids.length) !== true) return failed('cancelled');
    phase = 'candidate_rejected';
    const candidate = await prompt(allow.machine_id);
    if (typeof candidate !== 'string' || !/^[!-~]{16,8192}$/.test(candidate)) return failed(phase);
    const check = async token => {
      const probe = await verify({ accessToken: token, allowedProjectIds: allow.allowed_project_ids, allowConfig: allow });
      return probe?.allowed_projects_visible === allow.allowed_project_ids.length;
    };
    if (!await check(candidate)) return failed(phase);
    if (await activate() !== true) return failed('cancelled');
    phase = 'configuration_changed';
    if (!isDeepStrictEqual(allow, await refreshAllow())) return failed(phase);
    phase = 'activation_unconfirmed';
    status.activated = null;
    await store({ accessToken: candidate, machine_id: allow.machine_id });
    status.activated = true;
    phase = 'readback_unconfirmed';
    const current = await readBack();
    if (current !== candidate || !await check(current)) return failed(phase);
    return { ...status, ok: true, verified: true };
  } catch { return failed(phase); }
}
