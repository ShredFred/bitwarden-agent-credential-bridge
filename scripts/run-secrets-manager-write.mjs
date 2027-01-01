#!/usr/bin/env node
// Trusted local entry dialog only. The secret arrives through bounded stdin.
// Missing precondition means create-only. No retries after write dispatch.
import { parseArgs } from 'node:util';
import { SM_WRITE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { ProjectProfileError, resolveSmProject } from '../src/sm-project-profiles.mjs';
import { buildSecretsManagerLiveScope } from '../src/secrets-manager-live-gate.mjs';
import {
  collectSecretsManagerMachineBundle, SecretsManagerTokenCollectorError,
} from '../src/secrets-manager-token-collector.mjs';
import {
  upsertSecretsManagerSecret, SecretsManagerBwsAdapterError, withBwsDiagnostic,
} from '../src/secrets-manager-bws-adapter.mjs';
import { smDeadline, smPhase } from '../src/sm-operation.mjs';

const timings = [];
function emit(result, status) {
  const payload = {
    ...result, timings, authorization_ready: false, helper_vault_free: true,
    env_inject_forbidden: true, agent_secret_visible: false,
  };
  process.stdout.write(JSON.stringify(withBwsDiagnostic(payload)) + '\n');
  process.exitCode = status;
}
async function readValue(deadlineMs) {
  try {
    return await smPhase({ deadlineMs: Math.min(deadlineMs, Date.now() + 30000), timings }, 'input', async () => {
      let raw = '';
      process.stdin.setEncoding('utf8');
      for await (const chunk of process.stdin) {
        raw += chunk;
        if (raw.length > 4101) throw new SecretsManagerBwsAdapterError('invalid_secret_value');
      }
      // PowerShell 5.1 can prepend a UTF-8 BOM, including its legacy text form.
      const value = raw.replace(/^(?:\uFEFF|\u00ef\u00bb\u00bf)/, '').replace(/\r?\n$/, '');
      if (!value || value.length > 4096) throw new SecretsManagerBwsAdapterError('invalid_secret_value');
      return value;
    });
  } finally { process.stdin.destroy(); }
}
if (!process.argv.includes(SM_WRITE_APPROVAL_FLAG)) {
  emit({ ok: false, outcome: 'not_written', code: 'approval_flag_required', required_flag: SM_WRITE_APPROVAL_FLAG }, 1);
} else {
  try {
    const approval = SM_WRITE_APPROVAL_FLAG.slice(2);
    const { values, tokens } = parseArgs({ tokens: true, options: {
      [approval]: { type: 'boolean' }, project: { type: 'string' }, key: { type: 'string' },
      'create-only': { type: 'boolean' }, 'expected-revision': { type: 'string' },
      'expected-project': { type: 'string' }, 'deadline-ms': { type: 'string' },
    } });
    if (!values[approval] || !values.project || !/^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/.test(values.key ?? '') ||
        new Set(tokens.map(t => t.name)).size !== tokens.length ||
        (values['create-only'] && values['expected-revision'] !== undefined) ||
        (values['expected-revision'] !== undefined && !/^[0-9a-f]{64}$/.test(values['expected-revision']))) {
      throw new SecretsManagerBwsAdapterError('usage');
    }
    const deadlineMs = smDeadline(values['deadline-ms'] === undefined ? undefined : Number(values['deadline-ms']));
    const { projectId, mode } = resolveSmProject(values.project);
    if (mode !== 'write') throw new SecretsManagerBwsAdapterError('read_only_profile');
    if (values['expected-project'] !== undefined && values['expected-project'] !== projectId) {
      throw new SecretsManagerBwsAdapterError('project_mismatch');
    }
    const secretValue = await readValue(deadlineMs);
    const scope = buildSecretsManagerLiveScope();
    const bundle = await collectSecretsManagerMachineBundle(scope, { deadlineMs, timings });
    const result = await upsertSecretsManagerSecret({
      accessToken: bundle.accessToken, projectId, secretKey: values.key, secretValue,
      allowConfig: bundle.allow, createOnly: values['expected-revision'] === undefined,
      expectedRevision: values['expected-revision'], deadlineMs, timings,
    });
    emit({ ok: true, action: result.action, live_secret_written: true, outcome: 'written' }, 0);
  } catch (error) {
    const code = error instanceof SecretsManagerTokenCollectorError ||
      error instanceof SecretsManagerBwsAdapterError || error instanceof ProjectProfileError
      ? error.code : 'write_failed';
    emit({ ok: false, code, outcome: error instanceof SecretsManagerBwsAdapterError
      ? error.outcome : 'not_written' }, 1);
  }
}
