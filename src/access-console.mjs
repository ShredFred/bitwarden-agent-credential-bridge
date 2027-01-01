import { createInterface } from 'node:readline';
import { isatty } from 'node:tty';

const help = 'jobs | audit | stop <job> | lock <project> | approve <job> | deny <job> | quit';
const stamp = time => new Date(time).toISOString();

export function formatAccessOverview(snapshot) {
  const lines = [
    'Bridge · Operator · local process only · isolated=false',
    ...snapshot.projects.map(p =>
      'project ' + p.project + (p.locked ? ' LOCKED' : ' open') + ' remote=' + p.remote_revocation),
    ...snapshot.sessions.map(s =>
      'session ' + s.project + '/' + s.profile + ' ' + s.binding +
      ' uses=' + s.remaining + ' expires=' + stamp(s.expiresAt)),
    ...snapshot.jobs.map(j =>
      'job ' + j.id + ' ' + j.project + '/' + j.profile + ' ' + j.action +
      ' ' + j.state + ' expires=' + stamp(j.expiresAt)),
    ...snapshot.unresolved.map(e =>
      'unresolved ' + e.id + ' ' + e.project + '/' + e.profile + ' ' + e.action),
  ];
  return lines.join('\n');
}

function formatEvent(e) {
  return [stamp(e.time), e.id, e.project ?? '-', e.profile ?? '-', e.action ?? '-', e.status].join(' ');
}

// Deliberately separate operator-side action routing from the agent's RPC.
// Nothing here is an HTTP endpoint. The only caller in the shipped CLI is the
// controlling terminal, after the OS has confirmed both TTY descriptors.
export function operatorCommand(controller, line, pending) {
  if (typeof line !== 'string' || line.length > 64) return help;
  if (line === 'jobs') return formatAccessOverview(controller.overview());
  if (line === 'audit') return controller.audit().map(formatEvent).join('\n') || 'No activity';
  const match = /^(approve|deny|stop|lock) ([a-z0-9_-]{1,48})$/.exec(line);
  if (!match) return help;
  const [, cmd, id] = match;
  if (cmd === 'lock') {
    if (!controller.overview().projects.some(p => p.project === id)) return 'Unknown project';
    controller.lock(id);
    return 'Locked locally. Remote revocation remains unverified.';
  }
  if (cmd === 'stop') return controller.stop(id) ? 'Stop requested' : 'Unknown job';
  const decide = pending.get(id);
  if (!decide) return 'No pending confirmation';
  decide(cmd === 'approve');
  return 'Decision recorded';
}

// TTY and desktop share exactly one outstanding decision per job.
export function attachOperatorDecisions(controller, onPreview) {
  const pending = new Map(), previews = new Map();
  const detachApproval = controller.attachApproval((preview, signal) =>
    new Promise(resolve => {
      if (signal.aborted) { resolve(false); return; }
      function cancel() { decide(false); }
      function decide(answer) {
        signal.removeEventListener('abort', cancel);
        pending.delete(preview.id);
        previews.delete(preview.id);
        resolve(answer);
      }
      signal.addEventListener('abort', cancel, { once: true });
      pending.set(preview.id, decide);
      previews.set(preview.id, preview);
      try { onPreview(preview); } catch { decide(false); }
    }));
  return {
    pending, previews,
    close() {
      detachApproval();
      for (const decide of pending.values()) decide(false);
    },
  };
}

/**
 * Owner-only local interface. No redirected stdin, injected confirmation
 * source, agent environment answer, approval flag or listening port.
 * Closing the console revokes all local grants on this controller.
 */
export function attachAccessConsole(controller, { onQuit } = {}) {
  if (!isatty(0) || !isatty(2) || process.stdin.isTTY !== true || process.stderr.isTTY !== true) {
    throw new Error('operator_tty_required');
  }
  const write = text => process.stderr.write(text + '\n');
  const decisions = attachOperatorDecisions(controller, preview => write([
    'Confirm one ' + preview.effect + ' operation · ' + preview.project + '/' + preview.profile,
    'Target ' + preview.target + ' · action ' + preview.action + ' · fields ' + preview.fields,
    'approve ' + preview.id + '  |  deny ' + preview.id,
  ].join('\n')));
  const cli = createInterface({ input: process.stdin, terminal: false, historySize: 0 });
  let closed = false;
  const unsubscribe = controller.subscribe(() => {
    const event = controller.audit().at(-1);
    if (event) write(formatEvent(event));
  });
  const close = () => {
    if (closed) return;
    closed = true;
    process.off('SIGINT', close);
    process.off('SIGTERM', close);
    decisions.close();
    unsubscribe();
    controller.close();
    cli.close();
    onQuit?.();
  };
  process.once('SIGINT', close);
  process.once('SIGTERM', close);
  cli.once('close', close);
  cli.on('line', line => {
    if (closed) return;
    if (line === 'quit') close();
    else write(operatorCommand(controller, line, decisions.pending));
  });
  write(formatAccessOverview(controller.overview()));
  write(help);
  return Object.freeze({ close });
}
