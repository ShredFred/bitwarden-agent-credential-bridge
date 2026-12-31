#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { operationalSelfTest } from '../src/operational-self-test.mjs';
import { disposableSeed, DisposableSeedError } from '../src/disposable-seed.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { SM_RESOLVE_APPROVAL_FLAG, SM_WRITE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';

async function run(args) {
  if (!args.length || (args.length === 1 && args[0] === '--smoke')) return operationalSelfTest();
  const required = ['--disposable', SM_RESOLVE_APPROVAL_FLAG, SM_WRITE_APPROVAL_FLAG];
  if (args.length !== required.length || !required.every(arg => args.includes(arg)) ||
      !process.stdin.isTTY || !process.stderr.isTTY) {
    throw new DisposableSeedError('disposable_approval_required');
  }
  const profile = resolveSmProject('bridge-demo');
  const { buildSecretsManagerLiveScope } = await import('../src/secrets-manager-live-gate.mjs');
  const { collectSecretsManagerMachineBundle } = await import('../src/secrets-manager-token-collector.mjs');
  const adapter = await import('../src/secrets-manager-bws-adapter.mjs');
  const { allow, accessToken } = await collectSecretsManagerMachineBundle(buildSecretsManagerLiveScope());
  const scope = { allowConfig: allow, accessToken, projectId: profile.projectId };
  const tty = createInterface({ input: process.stdin, output: process.stderr });
  try {
    return await disposableSeed({
      profile, allow,
      list: () => adapter.listSecretsManagerSecretKeys(scope),
      inspect: secretKeys => adapter.inspectSecretsManagerSecrets({ ...scope, secretKeys }),
      create: (secretKey, secretValue) => adapter.upsertSecretsManagerSecret({
        ...scope, secretKey, secretValue, createOnly: true, includeReceipt: true,
      }),
      remove: row => adapter.deleteSecretsManagerSecret({
        ...scope, secretId: row.id, secretKey: row.key, expectedRevision: row.revision,
      }),
      confirm: async (operation, keys) => {
        const phrase = operation.toUpperCase() + ' bridge-demo';
        const prompt = 'Disposable project bridge-demo only. ' + operation + ' ' + keys.join(', ') +
          '? Type "' + phrase + '" to proceed, Enter to skip. ';
        return (await tty.question(prompt)) === phrase;
      },
    });
  } finally { tty.close(); }
}

const result = await run(process.argv.slice(2)).catch(error => ({
  ok: false, code: error instanceof DisposableSeedError ? error.code : 'seed_failed',
  confirmed_remaining: error instanceof DisposableSeedError ? error.completed : null,
}));
console.log(JSON.stringify(result));
process.exitCode = result.ok ? 0 : 1;
