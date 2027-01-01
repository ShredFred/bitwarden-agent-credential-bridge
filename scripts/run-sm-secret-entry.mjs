#!/usr/bin/env node
// Native forms contain labels, target keys, visibility and revision guards only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { SM_WRITE_APPROVAL_FLAG } from '../src/secrets-manager-defaults.mjs';
import { resolveSmProject } from '../src/sm-project-profiles.mjs';
import { parseOsascriptJson } from '../src/macos-osascript-json.mjs';
import { collectLinuxSecretEntryValues } from '../src/linux-sm-secret-entry.mjs';
import { nativeJson, powershell, powerArgs, progressDialog } from '../src/sm-operator-native.mjs';
import { entryCode, runEntry, saveEntry } from '../src/sm-secret-entry-workflow.mjs';
import { operatorStore } from '../src/sm-operator-store.mjs';

const scriptPath = name => fileURLToPath(new URL(name, import.meta.url));

async function collectMac(form, timeoutMs) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bw-sm-entry-'));
  const file = path.join(dir, 'form.json');
  try {
    fs.writeFileSync(file, JSON.stringify(form), { flag: 'wx', mode: 0o600 });
    return parseOsascriptJson(await nativeJson('/usr/bin/osascript', [
      '-l', 'JavaScript', scriptPath('macos-sm-secret-entry-dialog.jxa'), '--', '--form-path', file,
    ], { timeoutMs }));
  } finally {
    try { fs.unlinkSync(file); fs.rmdirSync(dir); } catch { /* No collected values in form file. */ }
  }
}

async function nativeEntry(form, { profile, deadlineMs, timings, write }) {
  const timeoutMs = deadlineMs - Date.now();
  if (timeoutMs <= 0) return { code: 'deadline_exceeded' };
  const started = Date.now();
  if (process.platform === 'win32') {
    // WinForms retains custody of entered values and invokes the guarded
    // write subprocess on stdin. The node controller sees only its receipt.
    const result = JSON.parse(await nativeJson(powershell, [
      ...powerArgs, '-File', scriptPath('windows-sm-secret-entry-dialog.ps1'),
      '-NodePath', process.execPath,
      '-WriteApprovalFlag', SM_WRITE_APPROVAL_FLAG, '-DeadlineMs', String(deadlineMs),
    ], { timeoutMs: timeoutMs + 2000, input: JSON.stringify({ ...form, projectId: profile.projectId }) }));
    if (Array.isArray(result.timings)) timings.push(...result.timings.slice(0, 128));
    return result;
  }

  let collected;
  try {
    collected = process.platform === 'darwin'
      ? await collectMac(form, timeoutMs)
      : await collectLinuxSecretEntryValues({ form, deadlineMs, timeoutMs });
  } catch {
    return { code: 'dialog_failed' };
  }
  timings.push({ phase: 'dialog', ms: Date.now() - started, outcome: collected?.ok ? 'ok' : 'error' });
  if (!collected?.ok) return { cancelled: collected?.cancelled === true, code: collected?.code };
  const progress = progressDialog();
  try {
    return await saveEntry(form, collected.values, { write, deadlineMs, ...progress });
  } finally {
    progress.close();
    for (const key of Object.keys(collected.values ?? {})) delete collected.values[key];
  }
}

const phases = new Set(['dialog','token','queue','sdk','auth','project','list','get','retry','write','confirmation']);
export function safeTimings(timings) {
  return timings.filter(t => phases.has(t?.phase) && Number.isSafeInteger(t.ms) && t.ms >= 0 &&
    ['ok','error'].includes(t.outcome)).slice(0, 128).map(({ phase, ms, outcome }) => ({ phase, ms, outcome }));
}

export async function executeEntry(raw, options) {
  if (!['win32','darwin','linux'].includes(process.platform)) return { ok: false, code: 'unsupported_platform' };
  const profile = resolveSmProject(raw?.project);
  const timings = [];
  const deadlineMs = Date.now() + 600_000;
  const store = operatorStore(profile, { deadlineMs, timings });
  let confirmed = false;
  const result = await runEntry(raw, profile, {
    ...options,
    async inspect(keys) {
      const t = Date.now();
      let outcome = 'error';
      try {
        const observed = await store.inspect(keys);
        outcome = 'ok';
        return observed;
      } finally {
        if (confirmed) timings.push({ phase: 'confirmation', ms: Date.now() - t, outcome });
        confirmed = true;
      }
    },
    dialog: form => nativeEntry(form, { profile, deadlineMs, timings, write: store.write }),
  });
  return { ...result, timings: safeTimings(timings) };
}

async function main() {
  const approve = SM_WRITE_APPROVAL_FLAG.slice(2);
  const { values, tokens } = parseArgs({ options: {
    [approve]: { type: 'boolean' }, 'form-json': { type: 'string' }, 'form-file': { type: 'string' },
  }, tokens: true });
  if (!values[approve]) return { ok: false, code: 'approval_flag_required' };
  if (tokens.length !== 2 || (!values['form-json'] && !values['form-file'])) return { ok: false, code: 'usage' };
  const text = values['form-json'] ?? fs.readFileSync(values['form-file'], 'utf8');
  if (text.length > 32_768) return { ok: false, code: 'invalid_form' };
  return executeEntry(JSON.parse(text), { approvedWrite: true });
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = await main().catch(error => ({ ok: false, code: entryCode(error?.code ?? error?.message, 'entry_failed') }));
  process.stdout.write(JSON.stringify({ ...result, agent_secret_visible: false, authorization_ready: false }) + '\n');
  process.exitCode = result.ok ? 0 : 1;
}
