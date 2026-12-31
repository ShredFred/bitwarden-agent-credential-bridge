#!/usr/bin/env node
/**
 * Foreground operational SM same-user bridge (Phase 14).
 *
 * Requires --i-approve-secrets-manager-machine-resolve. Resolves secrets from
 * Bitwarden Secrets Manager via SDK into broker memory only. Never prints
 * tokens/secrets. authorization_ready stays evidence-driven (default false).
 * LocalService is not required.
 */
import process from 'node:process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  loadOperationalBindingsFile,
  startOperationalBridge,
  selectOperationalBindings,
  OperationalBridgeError,
} from '../src/operational-bridge.mjs';
import { absentOperationalAuthorizationForPlatform } from '../src/platform-operational-authorization.mjs';
import { buildSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';
import {
  collectSecretsManagerMachineBundle,
  SecretsManagerTokenCollectorError,
} from '../src/secrets-manager-token-collector.mjs';
import {
  buildSecretsManagerResolverGate,
  resolveSmBindings,
} from '../src/secrets-manager-resolver.mjs';
import {
  SecretsManagerBwsAdapterError,
  withBwsDiagnostic,
} from '../src/secrets-manager-bws-adapter.mjs';

const APPROVAL_FLAG = '--i-approve-secrets-manager-machine-resolve';
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const bindingsPath = process.argv.find((a) => a.startsWith('samples/')) ??
  'samples/operational/bindings-sm.json';

function emit(payload) {
  process.stdout.write(`${JSON.stringify(withBwsDiagnostic(payload))}\n`);
}

let bridge;
let stopping = false;

async function shutdown(code = 0) {
  if (stopping) return;
  stopping = true;
  if (bridge) {
    await bridge.close().catch(() => {});
  }
  process.exitCode = code;
  process.exit(code);
}

process.once('SIGINT', () => {
  void shutdown(0);
});
process.once('SIGTERM', () => {
  void shutdown(0);
});

if (!process.argv.includes(APPROVAL_FLAG)) {
  emit({
    ok: false,
    code: 'approval_flag_required',
    required_flag: APPROVAL_FLAG,
    authorization_ready: false,
    helper_vault_free: true,
    secrets_manager_mode: true,
  });
  await shutdown(1);
} else if (process.platform !== 'win32' && process.platform !== 'darwin' && process.platform !== 'linux') {
  emit({
    ok: false,
    code: 'unsupported_platform',
    authorization_ready: false,
    helper_vault_free: true,
  });
  await shutdown(1);
} else {
  try {
    const table = await loadOperationalBindingsFile(root, bindingsPath);
    const aliases = process.argv.slice(2).filter(a => a.startsWith('--alias=')).map(a => a.slice(8));
    const bindings = selectOperationalBindings(table, aliases);
    if (bindings.profile !== 'operational_sm_same_user') throw new OperationalBridgeError('invalid_bindings');
    const scope = buildSecretsManagerLiveScope();
    const timings = [];
    const bundle = await collectSecretsManagerMachineBundle(scope, { timings });
    const resolverGate = buildSecretsManagerResolverGate(scope, bundle.allow);
    const resolved = await resolveSmBindings(resolverGate, bindings.bindings, bundle, { timings });
    try {
      bridge = await startOperationalBridge({
        repoRoot: root, bindings, resolveSecret: binding => resolved.get(binding.alias),
      });
    } finally { resolved.clear(); }

    const smoke = await bridge.smoke();
    const allOk = Object.values(smoke).every(Boolean);
    emit({
      ok: allOk,
      profile: bridge.profile,
      services: bridge.services.map((s) => ({
        alias: s.alias,
        credential_class: s.credential_class,
        runtime: s.runtime,
        credential_source: s.credential_source,
        target_mode: s.target_mode,
        last_external_contact: s.last_external_contact,
        isolation: s.isolation,
        baseUrl: s.baseUrl,
        ...(s.replayUrl ? { replayUrl: s.replayUrl } : {}),
      })),
      discoveryUrl: bridge.discoveryUrl,
      smoke,
      timings,
      harness_ready: bridge.harness_ready === true && allOk,
      secrets_manager_mode: true,
      machine_id: bundle.machine_id,
      disposable_dev_ready: false,
      authorization_ready: bridge.authorization_ready,
      production_authorization_terminal_code: bridge.production_authorization_terminal_code,
      operational_authorization_wired: bridge.operational_authorization_wired === true,
      helper_vault_free: true,
      env_inject_forbidden: true,
      localservice_vault_forbidden: true,
      note: 'Same-user SM operational profile; press Ctrl+C to stop. LocalService not required.',
    });
    if (!allOk) {
      await shutdown(1);
    }
  } catch (error) {
    const code = error instanceof SecretsManagerTokenCollectorError ||
      error instanceof OperationalBridgeError ||
      error instanceof SecretsManagerBwsAdapterError
      ? error.code
      : 'startup_failed';
    emit({
      ok: false,
      code,
      harness_ready: false,
      secrets_manager_mode: true,
      authorization_ready:
        absentOperationalAuthorizationForPlatform(process.platform).authorization_ready,
      helper_vault_free: true,
    });
    await shutdown(1);
  }
}
