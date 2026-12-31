#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseOperatorCommand, buildEntryForm } from '../src/sm-operator-cli.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { entryCode } from '../src/sm-secret-entry-workflow.mjs';
import { executeEntry } from '../scripts/run-sm-secret-entry.mjs';
import { executeQuery } from '../scripts/run-sm-secret-exists.mjs';

const usage = [
  'bw-sm presets',
  'bw-sm exists <project> <key|prefix:foo_> --approve-read',
  'bw-sm note <project> <key> --approve-read',
  'bw-sm search <project> <name> [--mode contains|prefix|regex] --approve-read',
  'bw-sm ask <preset> --approve-write [--public-user]',
  'bw-sm ask-pair --project <project> --service <slug> --approve-write [--public-user]',
  'bw-sm ensure <preset> --approve-read [--approve-write]',
  'bw-sm ensure --project <project> --service <slug> --approve-read [--approve-write]',
];

async function run(argv) {
  let request;
  try {
    request = parseOperatorCommand(argv);
  } catch (error) {
    return { ok: false, code: error.message === 'approval_required' ? 'approval_required' : 'usage', commands: usage };
  }
  if (['exists', 'search', 'note'].includes(request.cmd)) return executeQuery(request);
  const presets = JSON.parse(readFileSync(new URL('../samples/operational/sm-secret-entry-presets.json', import.meta.url), 'utf8'));
  if (request.cmd === 'presets') return { ok: true, presets: Object.keys(presets).sort() };
  if (request.preset !== undefined && !Object.hasOwn(presets, request.preset)) {
    return { ok: false, code: 'unknown_preset' };
  }
  const preset = request.preset === undefined ? undefined : presets[request.preset];
  const profile = resolveSmProject(preset?.project ?? request.project);
  const form = buildEntryForm(request, profile, preset);
  return executeEntry(form, { ensure: request.cmd === 'ensure', approvedWrite: request.write });
}

const result = await run(process.argv.slice(2)).catch(error => ({
  ok: false, code: entryCode(error?.code ?? error?.message, 'operator_failed'),
}));
process.stdout.write(JSON.stringify({ ...result, agent_secret_visible: false, authorization_ready: false }) + '\n');
process.exitCode = result.ok ? 0 : 1;
