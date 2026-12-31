import { fileURLToPath } from 'node:url';
import { loadOperationalBindingsFile, startOperationalBridge } from './operational-bridge.mjs';

export async function operationalSelfTest(aliases) {
  const repoRoot = fileURLToPath(new URL('../', import.meta.url));
  const bindings = await loadOperationalBindingsFile(repoRoot, 'samples/operational/bindings.json');
  if (bindings.profile !== 'operational_disposable_dev') throw new Error('synthetic_required');
  const bridge = await startOperationalBridge({
    repoRoot, bindings, aliases, discoveryBind: 'http://127.0.0.1:0',
  });
  try {
    const smoke = await bridge.smoke();
    const ok = Object.values(smoke).every(Boolean) && Object.keys(smoke).length === bridge.services.length;
    return { ok, credential_source: bridge.credential_source, target_mode: bridge.target_mode,
      smoke, authorization_ready: false, live_secret_written: false };
  } finally { await bridge.close(); }
}
