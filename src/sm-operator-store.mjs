// Command-scoped store. A profile identifies a project but never authorizes it.
import { buildSecretsManagerLiveScope } from './secrets-manager-live-gate.mjs';
import { collectSecretsManagerMachineBundle } from './secrets-manager-token-collector.mjs';
import { isProjectAllowed } from './secrets-manager-allow-config.mjs';
import * as sm from './secrets-manager-bws-adapter.mjs';
import { resolveSmProject } from './sm-project-profiles.mjs';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parseOperatorCommand } from './sm-operator-cli.mjs';
import { SM_RESOLVE_APPROVAL_FLAG, SM_WRITE_APPROVAL_FLAG } from './secrets-manager-defaults.mjs';

// The injected functions in the pure workflow tests never reach this factory.
// An import from another program cannot grant itself access via an options object.
function processScope() {
  const origin = realpathSync(process.argv[1]);
  const is = file => origin === fileURLToPath(new URL('../' + file, import.meta.url));
  if (is('bin/bw-sm.mjs')) {
    const request = parseOperatorCommand(process.argv.slice(2));
    if (request.cmd !== 'presets') return request.write === true ? 'write' : 'read';
  }
  if (is('scripts/run-sm-secret-entry.mjs') && process.argv.includes(SM_WRITE_APPROVAL_FLAG)) return 'write';
  if (is('scripts/run-sm-secret-exists.mjs') && process.argv.includes(SM_RESOLVE_APPROVAL_FLAG)) return 'read';
  throw new Error('approval_required');
}

export function operatorStore(profile, { deadlineMs, timings }) {
  const permission = processScope();
  const { projectId } = profile;
  function verifyProject() {
    const current = resolveSmProject(profile.alias);
    if (current.projectId !== projectId || current.prefix !== profile.prefix || current.mode !== profile.mode) {
      throw new Error('profile_changed');
    }
  }
  async function load() {
    verifyProject();
    const { allow, accessToken } = await collectSecretsManagerMachineBundle(
      buildSecretsManagerLiveScope(), { deadlineMs, timings },
    );
    if (!isProjectAllowed(allow, projectId)) throw new Error('project_not_allowed');
    return { accessToken, projectId, allowConfig: allow, deadlineMs, timings };
  }
  let store;
  async function options() {
    verifyProject();
    store ??= load();
    return store;
  }
  return {
    async list(onlyKeys) {
      return sm.listSecretsManagerSecretKeys({ ...await options(), onlyKeys });
    },
    async note(secretKey) {
      return sm.readSecretsManagerNoteStatus({ ...await options(), secretKey });
    },
    async inspect(secretKeys) {
      return sm.inspectSecretsManagerSecrets({ ...await options(), secretKeys });
    },
    async write({ secretKey, secretValue, expectedRevision, createOnly }) {
      let opts;
      try {
        if (permission !== 'write' || profile.mode !== 'write') throw new Error('profile_read_only');
        opts = await options();
      } catch (error) {
        throw Object.assign(new Error('write_unavailable'), { code: error.code ?? error.message, outcome: 'not_written' });
      }
      return sm.upsertSecretsManagerSecret({ ...opts, secretKey, secretValue, expectedRevision, createOnly });
    },
  };
}
