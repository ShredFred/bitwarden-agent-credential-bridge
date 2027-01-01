import {
  parseSmSecretEntryForm, validateSmSecretEntryValues,
  extractSmSecretEntryPublicValues, sanitizeSmSecretEntryPublicValues,
} from './sm-secret-entry-form.mjs';

const codes = new Set([
  'cancelled', 'write_failed', 'write_timeout', 'write_unknown', 'secret_exists',
  'secret_ambiguous', 'revision_conflict', 'revision_required', 'revision_mismatch',
  'secret_changed', 'secret_conflict', 'deadline_exceeded', 'project_not_allowed',
  'profile_read_only', 'profile_changed', 'dialog_timeout', 'dialog_display_unavailable',
  'dialog_failed', 'dialog_overflow', 'invalid_values', 'write_unavailable',
  'verification_failed', 'metadata_invalid', 'nothing_to_save', 'write_approval_required',
  'sdk_unavailable', 'bws_missing', 'bws_failed', 'allow_config_absent', 'token_probe_failed',
  'unknown_project', 'operation_timeout', 'write_unconfirmed', 'sdk_interrupted', 'sdk_failure', 'queue_full',
  'revision_unavailable', 'project_scope_unavailable', 'project_ambiguous', 'secret_not_found',
  'project_scoped_token_required', 'secret_binding_mismatch', 'sdk_read_failed', 'unsupported_key',
  'scoped_search_required', 'approval_required', 'invalid_project', 'invalid_sm_key', 'invalid_form',
]);
export function entryCode(code, fallback = 'write_failed') {
  return codes.has(code) ? code : fallback;
}

export function previewEntry(form, metadata, ensure) {
  const fields = [];
  for (const field of form.fields) {
    if (ensure && !field.required) continue;
    const current = metadata.get(field.sm_key);
    if (!current || typeof current.exists !== 'boolean') throw new Error('metadata_invalid');
    if (ensure && current.exists) continue;
    if (current.exists && !/^[0-9a-f]{64}$/.test(current.revision ?? '')) {
      throw new Error('revision_required');
    }
    const action = current.exists ? 'update' : 'create';
    const visibility = field.secret ? 'Hidden from agent' : 'Visible to agent';
    fields.push({
      ...field, action, revision: current.exists ? current.revision : null,
      preview: action.toUpperCase() + ' | ' + visibility,
    });
  }
  return { ...form, fields };
}

// Only names from this form and fixed result codes can cross the dialog boundary.
// Unknown outcomes remain distinct from keys known to be safe to try again.
export function entryReport(form, result = {}) {
  const keys = form.fields.map(f => f.sm_key);
  const actions = {};
  const unresolved = new Set(Array.isArray(result.unknown) ? result.unknown : []);
  for (const { sm_key, action } of form.fields) {
    if (!Object.hasOwn(result.actions ?? {}, sm_key)) continue;
    const receipt = result.actions[sm_key];
    if (receipt === (action === 'update' ? 'updated' : 'created') && !unresolved.has(sm_key)) {
      actions[sm_key] = receipt;
    } else unresolved.add(sm_key);
  }
  const written = Object.keys(actions);
  const unknown = keys.filter(k => unresolved.has(k));
  const pending = keys.filter(k => !written.includes(k) && !unknown.includes(k));
  const ok = result.ok === true && result.cancelled !== true && !unknown.length &&
    form.fields.every(f => !f.required || written.includes(f.sm_key));
  const cancelled = !ok && result.cancelled === true;
  const public_values = ok ? sanitizeSmSecretEntryPublicValues(form, result.public_values) : {};
  for (const key of Object.keys(public_values)) if (!written.includes(key)) delete public_values[key];
  return {
    ok, cancelled,
    ...(!ok ? { code: cancelled ? 'cancelled' : entryCode(result.code) } : {}),
    project: form.project, title: form.title,
    actions, written, unknown, pending, public_values,
    secret_keys: form.fields.filter(f => f.secret && written.includes(f.sm_key)).map(f => f.sm_key),
    field_count: keys.length,
    field_meta: form.fields.map(({ sm_key, label, secret, kind }) => ({ sm_key, label, secret, kind })),
    live_secret_written: written.length ? true : unknown.length ? null : false,
    authorization_ready: false, helper_vault_free: true, env_inject_forbidden: true, agent_secret_visible: false,
  };
}

export async function saveEntry(form, values, {
  write, beforeField = async () => true, signal, deadlineMs = Infinity, now = Date.now,
}) {
  const actions = Object.create(null);
  const finish = extra => entryReport(form, { actions, ...extra });
  if (!validateSmSecretEntryValues(form, values).ok) return finish({ code: 'invalid_values' });
  const selected = form.fields.filter(f => Object.hasOwn(values, f.sm_key) && values[f.sm_key].length);
  if (!selected.length) return finish({ code: 'nothing_to_save' });
  for (const [index, field] of selected.entries()) {
    const key = field.sm_key;
    const creating = field.action === 'create' && field.revision === null;
    if (!creating && !(field.action === 'update' && /^[a-f0-9]{64}$/.test(field.revision))) {
      return finish({ code: 'metadata_invalid' });
    }
    if (now() >= deadlineMs) return finish({ code: 'deadline_exceeded' });
    try {
      if (signal?.aborted || !await beforeField({ index, total: selected.length, key, actions: { ...actions } }) ||
          signal?.aborted) return finish({ cancelled: true });
    } catch { return finish({ code: 'dialog_failed' }); }
    if (now() >= deadlineMs) return finish({ code: 'deadline_exceeded' });
    try {
      const result = await write({
        secretKey: key, secretValue: values[key], createOnly: creating,
        expectedRevision: field.revision, deadlineMs,
      });
      if (result?.ok !== true || result.action !== (creating ? 'created' : 'updated')) {
        return finish({ code: 'write_unknown', unknown: [key] });
      }
      actions[key] = result.action;
    } catch (error) {
      return finish({ code: entryCode(error?.code, 'write_unknown'),
        unknown: error?.outcome === 'not_written' ? [] : [key] });
    }
  }
  return finish({ ok: true, public_values: extractSmSecretEntryPublicValues(form, values) });
}

export async function runEntry(raw, profile, {
  ensure = false, approvedWrite = false, inspect, dialog,
}) {
  const form = parseSmSecretEntryForm(raw, profile);
  if (!ensure && !approvedWrite) return entryReport(form, { code: 'write_approval_required' });
  if (!ensure && profile.mode !== 'write') return entryReport(form, { code: 'profile_read_only' });
  const required = form.fields.filter(f => f.required).map(f => f.sm_key);
  const keys = ensure ? required : form.fields.map(f => f.sm_key);
  const plan = previewEntry(form, keys.length ? await inspect(keys) : new Map(), ensure);
  if (!plan.fields.length) return { ...entryReport(plan, { ok: true }), complete: true };
  if (!approvedWrite) return { ...entryReport(plan, { code: 'write_approval_required' }), complete: false };
  if (profile.mode !== 'write') return entryReport(plan, { code: 'profile_read_only' });
  let result;
  try {
    result = entryReport(plan, await dialog(plan));
  } catch {
    // Loss of an entire native dialog report cannot prove no writes took place.
    return entryReport(plan, { code: 'dialog_failed', unknown: plan.fields.map(f => f.sm_key) });
  }
  if (!ensure || !result.ok) return result;
  try {
    const observed = await inspect(required);
    if (required.every(k => observed.get(k)?.exists === true)) return { ...result, complete: true };
  } catch { /* Preserve confirmed writes when final verification is unavailable. */ }
  return { ...result, ok: false, code: 'verification_failed', complete: null, public_values: {} };
}
