#!/usr/bin/env node
// Human operator only. This command is never registered in MCP or bw-sm.
import { randomUUID } from 'node:crypto';
import { request } from 'node:https';
import { createInterface } from 'node:readline/promises';
import { isatty } from 'node:tty';
import { runGithubQuotaPilot } from '../src/github-quota-pilot.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { loadSecretsManagerAllowConfig } from '../src/secrets-manager-allow-config.mjs';
import { collectSecretsManagerMachineBundle } from '../src/secrets-manager-token-collector.mjs';
import { fetchSecretsManagerSecretValue } from '../src/secrets-manager-bws-adapter.mjs';

async function confirm(_preview, signal) {
  const terminal = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const challenge = randomUUID().slice(0, 8);
    const answer = await terminal.question([
      'One GET https://api.github.com/rate_limit with github-pilot / github_pilot_quota_readonly.',
      'Confirm you verified the dedicated machine account is read-only in Secrets Manager',
      'and the fine-grained GitHub token has no additional permissions.',
      'Type READ ' + challenge + ' to authorize this request or press Enter to cancel: ',
    ].join('\n'), { signal });
    return answer === 'READ ' + challenge;
  } finally {
    terminal.close();
  }
}

const result = await runGithubQuotaPilot(process.argv.slice(2), {
  caller: process.stdin, interactive: isatty(0) && isatty(2), confirm,
  resolveProject: resolveSmProject, loadAllowlist: loadSecretsManagerAllowConfig,
  collect: collectSecretsManagerMachineBundle,
  fetchValue: fetchSecretsManagerSecretValue, request,
});
process.stdout.write(JSON.stringify(result) + '\n');
process.exitCode = result.ok ? 0 : 1;
