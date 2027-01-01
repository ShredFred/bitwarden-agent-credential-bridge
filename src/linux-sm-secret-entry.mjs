/**
 * Linux agent-blind SM secret-entry: zenity/kdialog per field, or injected prompts.
 * Never logs secret values.
 */
import { resolveLinuxGuiTool, spawnLinuxDialog } from './linux-sm-dialog.mjs';

/**
 * @param {{
 *   form: { title: string, info?: string, fields: Array<{ sm_key: string, label: string, secret: boolean }> },
 *   timeoutMs?: number,
 *   deadlineMs?: number,
 *   promptField?: (field: { sm_key: string, label: string, secret: boolean }) => Promise<string | null>,
 * }} options
 */
export async function collectLinuxSecretEntryValues(options) {
  const form = options.form;
  if (typeof options.promptField === 'function') {
    /** @type {Record<string, string>} */
    const values = {};
    for (const field of form.fields) {
      const got = await options.promptField(field);
      if (got === null) {
        return Object.freeze({ ok: false, cancelled: true, code: 'cancelled', values: {} });
      }
      values[field.sm_key] = got;
    }
    return Object.freeze({ ok: true, cancelled: false, values });
  }
  const gui = resolveLinuxGuiTool();
  if (!gui) {
    return Object.freeze({ ok: false, cancelled: false, code: 'dialog_display_unavailable', values: {} });
  }
  const timeoutMs = Number.isInteger(options.timeoutMs) ? options.timeoutMs : 3600000;
  /** @type {Record<string, string>} */
  const values = {};
  for (const field of form.fields) {
    const remaining = Math.min(timeoutMs, (options.deadlineMs ?? Infinity) - Date.now());
    if (remaining <= 0) return { ok: false, code: 'dialog_timeout', values: {} };
    const text = [field.preview, `${form.project} / ${field.sm_key}`, form.title, field.label]
      .join('\n').replace(/[<>&]/g, ' ');
    const dialog = gui.kind === 'zenity'
      ? await spawnLinuxDialog(gui.bin, ['--entry', ...(field.secret ? ['--hide-text'] : []),
        '--title', 'Bitwarden Agent Bridge', '--text', text], remaining)
      : await spawnLinuxDialog(gui.bin, field.secret
        ? ['--password', text]
        : ['--inputbox', text, ''], remaining);
    if (dialog.code !== 0) {
      return Object.freeze({
        ok: false,
        cancelled: dialog.stderr !== 'timeout' && dialog.stderr !== 'output_overflow',
        code: dialog.stderr === 'timeout'
          ? 'dialog_timeout'
          : (dialog.stderr === 'output_overflow' ? 'dialog_overflow' : 'cancelled'),
        values: {},
      });
    }
    values[field.sm_key] = dialog.stdout.replace(/\n$/, '');
  }
  return Object.freeze({ ok: true, cancelled: false, values });
}
