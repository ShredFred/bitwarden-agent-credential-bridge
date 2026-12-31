#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { SM_RESOLVE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { querySmMetadata } from '../src/sm-operator-query.mjs';
import { operatorStore } from '../src/sm-operator-store.mjs';
import { displayNames } from '../src/sm-operator-native.mjs';
import { entryCode } from '../src/sm-secret-entry-workflow.mjs';

export async function executeQuery(request) {
  const profile = resolveSmProject(request.project);
  const store = operatorStore(profile, { deadlineMs: Date.now() + 180_000, timings: [] });
  const result = await querySmMetadata(request, store, displayNames);
  return { ...result, project: profile.alias, agent_secret_visible: false,
    authorization_ready: false, helper_vault_free: true, env_inject_forbidden: true };
}

async function main() {
  const { values, tokens } = parseArgs({
    options: {
      [SM_RESOLVE_APPROVAL_FLAG.slice(2)]: { type: 'boolean' },
      project: { type: 'string' }, key: { type: 'string' }, prefix: { type: 'string' },
    },
    tokens: true,
  });
  if (!values[SM_RESOLVE_APPROVAL_FLAG.slice(2)]) return { ok: false, code: 'approval_flag_required' };
  if (!values.project || (values.key === undefined) === (values.prefix === undefined) || tokens.length !== 3) {
    return { ok: false, code: 'usage' };
  }
  return executeQuery({ cmd: 'exists', project: values.project, target: values.key ?? 'prefix:' + values.prefix });
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await main().catch(error => ({ ok: false, code: entryCode(error?.code ?? error?.message, 'exists_check_failed') }));
  process.stdout.write(JSON.stringify({ ...result, agent_secret_visible: false, authorization_ready: false }) + '\n');
  process.exitCode = result.ok ? 0 : 1;
}
