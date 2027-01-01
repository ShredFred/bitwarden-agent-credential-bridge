import { createActionAccess } from './action-access.mjs';
import { attachAccessConsole } from './access-console.mjs';
import { attachAccessDesktop } from './access-desktop.mjs';
import { OperationalBridgeError } from './operational-bridge.mjs';

export const machineApproval = '--i-approve-secrets-manager-machine-resolve';

export function operationalOptions(argv, sm = false) {
  const aliases = [], files = [], views = [];
  let approvals = 0;
  const reject = () => { throw new OperationalBridgeError('invalid_selection'); };
  for (const arg of argv) {
    if (arg === '--console' || arg === '--desktop') views.push(arg);
    else if (arg.startsWith('--alias=')) aliases.push(arg.slice(8));
    else if (sm && arg === machineApproval) approvals++;
    else if (arg.startsWith('samples/') && !arg.includes('..') && !arg.includes('\\')) files.push(arg);
    else reject();
  }
  if (files.length > 1 || views.length > 1 || (sm && approvals !== 1) ||
      (views.length && aliases.length !== 1) || (sm && !aliases.length)) reject();
  const file = files[0] ?? (sm ? 'samples/operational/bindings-sm.json' : 'samples/operational/bindings.json');
  return { aliases, file, view: views[0] };
}

// Lifetime control for one foreground loopback service. The UI never becomes
// a remote action endpoint or a proof of caller identity for HTTP clients.
export async function watchOperationalService({ view, aliases }, onStop, {
  caller = process.stdin, ttlMs = 600_000,
  attach = view === '--desktop' ? attachAccessDesktop : attachAccessConsole,
} = {}) {
  if (!view) return;
  if (!['--console', '--desktop'].includes(view) || aliases.length !== 1 || typeof onStop !== 'function') {
    throw new OperationalBridgeError('invalid_selection');
  }
  const [project] = aliases;
  const profile = 'foreground';
  const owner = createActionAccess({ profiles: [{
    project, profile, account: 'local_owner', mode: 'read',
    actions: [{ name: 'serve', alias: project, effect: 'read' }],
  }] });
  let ui;
  try {
    ui = await attach(owner);
    const grant = owner.bind({ project, profile, caller, ttlMs, actions: ['serve'] });
    let started;
    const ready = new Promise(resolve => { started = resolve; });
    const done = grant.run(caller, { name: 'serve', input: {} }, ({ signal }) => {
      started(true);
      return new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }));
    }).then(() => false, () => false).finally(() => {
      owner.close();
      ui.close();
    });
    if (!await Promise.race([ready, done])) throw new Error('watch_failed');
    void done.then(onStop);
    return { close: () => owner.close(), done };
  } catch {
    owner.close();
    ui?.close();
    throw new OperationalBridgeError('operator_view_unavailable');
  }
}
