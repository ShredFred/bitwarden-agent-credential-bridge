#!/usr/bin/env node
// Foreground only. No account, project, origin or credential arguments.
import { fileURLToPath } from 'node:url';
import { generateFakeSentinel } from '../src/constants.js';
import { startFakeLoginSite } from '../src/fake-login-site.mjs';
import { startBridgeOwnedBrowser } from '../src/bridge-owned-browser.mjs';
import { loadPolicy, withLoginOrigin } from '../src/policy.js';

let site;
let session;
let expiry;
async function close() {
  clearTimeout(expiry);
  await session?.close().catch(() => { process.exitCode = 1; });
  await site?.close().catch(() => { process.exitCode = 1; });
}

try {
  if (process.argv.length !== 2) throw new Error();
  const sample = fileURLToPath(new URL('../policies/sample-fake-browser-login.json', import.meta.url));
  const template = await loadPolicy(sample);
  const credentials = { username: 'test@example.invalid', password: generateFakeSentinel() };
  site = await startFakeLoginSite({ stagedLogin: true, credentials });
  const policy = withLoginOrigin({
    ...template, hidden_fields: [], bind: 'http://127.0.0.1:0',
  }, site.baseUrl);
  session = await startBridgeOwnedBrowser({ stagedLogin: true, policy, credentials, driver: 'playwright' });
  process.once('SIGINT', close);
  process.once('SIGTERM', close);
  expiry = setTimeout(close, policy.session_ttl_ms);
  console.log(JSON.stringify({
    ok: true, credential_source: 'synthetic', target_mode: 'simulation',
    baseUrl: session.baseUrl, authorization_ready: false,
    session_ttl_ms: policy.session_ttl_ms, idle_ttl_ms: policy.idle_ttl_ms,
  }));
} catch (error) {
  const code = ['playwright_absent', 'playwright_launch_failed'].includes(error?.code)
    ? error.code : 'demo_unavailable';
  console.log(JSON.stringify({ ok: false, code, authorization_ready: false }));
  process.exitCode = 1;
  await close();
}
