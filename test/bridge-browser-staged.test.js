import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { getBrowser } from './helpers/required-browser.mjs';
import { startBridgeOwnedBrowser } from '../src/bridge-owned-browser.mjs';
import { generateFakeSentinel } from '../src/constants.js';
import { startFakeLoginSite } from '../src/fake-login-site.mjs';
import { loadPolicy, withLoginOrigin } from '../src/policy.js';
import { HOME_VIEW } from '../src/bridge-browser-view.mjs';

const sample = fileURLToPath(new URL('../policies/sample-fake-browser-login.json', import.meta.url));
const creds = () => ({ username: 'test@example.invalid', password: generateFakeSentinel() });

async function post(session, op, data) {
  const res = await fetch(session.baseUrl + '/' + op, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data),
  });
  return res.json();
}

async function selectAndInject(session) {
  const snapshot = await (await fetch(session.baseUrl + '/snapshot')).json();
  const generation = snapshot.generation;
  const selection = snapshot.step ? { generation, field_index: 0, submit_index: 1 } :
    { generation, username_index: 0, password_index: 1, submit_index: 2 };
  assert.equal((await post(session, 'select_targets', selection)).selected, true);
  if (snapshot.step) {
    assert.equal((await post(session, 'inject_login', {})).error, 'stale_generation');
    assert.equal((await post(session, 'inject_login', { generation, value: 'blocked' })).error, 'extra_field_forbidden');
  }
  return post(session, 'inject_login', { generation });
}

test('reads only a typed state on the authorized landing page', async () => {
  const credentials = creds();
  const site = await startFakeLoginSite({ credentials, hiddenFields: { csrf: 'sample-token' } });
  let session;
  try {
    session = await startBridgeOwnedBrowser({
      policy: withLoginOrigin(await loadPolicy(sample), site.baseUrl), credentials,
    });
    const read = (body) => post(session, 'read', body);
    assert.equal((await read({ path: '/home' })).error, 'not_logged_in');
    assert.equal((await selectAndInject(session)).logged_in, true);
    assert.deepEqual(await read({ path: '/home' }), { ok: true, state: 'ready' });
    for (const path of ['/login', '/api/me', '/home?field=all']) {
      assert.equal((await read({ path })).error, 'path_denied');
    }
    assert.equal((await read({ path: '/home', selector: 'input' })).error, 'invalid_request');
  } finally {
    await session?.close();
    await site.close();
  }
});

test('real empty login, single form, scoped screenshot and structured result use the same fixture', async (t) => {
  const playwright = await getBrowser(t);
  if (!playwright) return;
  const credentials = creds();
  const site = await startFakeLoginSite({ credentials, hiddenFields: { csrf: 'sample-token' } });
  let session;
  try {
    session = await startBridgeOwnedBrowser({
      driver: 'playwright', browser: process.env.BRIDGE_REQUIRED_BROWSER || 'chromium', playwright,
      policy: withLoginOrigin(await loadPolicy(sample), site.baseUrl), credentials,
    });
    const first = await fetch(session.baseUrl + '/screenshot');
    assert.equal(first.headers.get('content-type'), 'image/png');
    assert.ok(Buffer.from(await first.arrayBuffer()).readUInt32BE(20) < 200);
    assert.equal((await selectAndInject(session)).logged_in, true);
    assert.deepEqual(await post(session, 'read', { path: '/home' }), { ok: true, state: 'ready' });
    assert.equal((await post(session, 'goto', { path: '/api/me' })).ok, true);
    assert.equal((await (await fetch(session.baseUrl + '/screenshot')).json()).error, 'view_denied');
  } finally {
    await session?.close();
    await site.close();
  }
});

test('two-step Playwright session binds separate selections, confirms login, masks and reads only the approved view', async (t) => {
  const playwright = await getBrowser(t);
  if (!playwright) return;
  const credentials = creds();
  const site = await startFakeLoginSite({ credentials, stagedLogin: true });
  let session;
  try {
    session = await startBridgeOwnedBrowser({
      driver: 'playwright', browser: process.env.BRIDGE_REQUIRED_BROWSER || 'chromium', playwright,
      policy: withLoginOrigin({ ...await loadPolicy(sample), hidden_fields: [] }, site.baseUrl),
      credentials, stagedLogin: true,
    });
    const get = async (op) => (await fetch(session.baseUrl + '/' + op)).json();
    assert.equal((await get('contract')).login_mode, 'staged');
    assert.equal((await get('snapshot')).step, 'email');
    assert.equal((await selectAndInject(session)).step, 'password');
    assert.equal((await post(session, 'inject_login', { generation: 1 })).error, 'inject_before_select');
    assert.equal((await get('screenshot')).error, 'view_denied');
    assert.equal((await selectAndInject(session)).logged_in, true);
    assert.deepEqual(await post(session, 'read', { path: '/home' }), { ok: true, state: 'ready' });
    const shot = await fetch(session.baseUrl + '/screenshot');
    assert.equal(shot.headers.get('content-type'), 'image/png');
    const bytes = Buffer.from(await shot.arrayBuffer());
    assert.ok(bytes.readUInt32BE(20) < 200, 'only a small, approved region is visible');
    for (const value of Object.values(credentials)) {
      assert.ok(!JSON.stringify([session, await get('status'), await get('snapshot')]).includes(value));
      assert.ok(!bytes.includes(value));
    }
  } finally {
    await session?.close();
    await site.close();
  }
});

test('an unexpected stage, a human challenge or a landing without session proof stops the session', async () => {
  const policy = { ...await loadPolicy(sample), hidden_fields: [] };
  const credentials = creds();
  for (const reason of ['swapped', 'human_challenge', 'missing_cookie', 'unknown_layout']) {
    let stage = 'email';
    const adapter = {
      async inspectLoginStage() { return { state: stage, generation: 1 }; },
      async advanceLoginStage() {
        stage = stage === 'email' ? 'password' : 'landed';
        return { state: reason === 'swapped' ? 'landed' : reason === 'human_challenge' ? reason : stage };
      },
      async snapshotPage() {
        return { facts: { challenge: 'none' }, url: new URL(policy.success_path, policy.login_origin).href,
          html: '<html><body>' + (reason === 'unknown_layout' ? '<input>' : HOME_VIEW) + '</body></html>' };
      },
      async cookieNames() { return reason === 'missing_cookie' ? [] : ['fake_session']; },
      async absorbCookiesInto() {},
      async close() {},
    };
    const session = await startBridgeOwnedBrowser({ policy, credentials, adapter, stagedLogin: true, driver: 'playwright' });
    try {
      const email = await selectAndInject(session);
      if (reason === 'swapped') assert.equal(email.error, 'target_kind_mismatch');
      else if (reason === 'human_challenge') assert.equal(email.error, 'challenge_blocked');
      else assert.equal((await selectAndInject(session)).error, reason === 'missing_cookie' ? 'login_failed' : 'view_denied');
      assert.equal(session.logged_in, false);
      assert.equal((await (await fetch(session.baseUrl + '/snapshot')).json()).error, 'session_closed');
    } finally { await session.close(); }
  }
});

test('a screenshot request during injection is rejected without waiting for the writer', { timeout: 5000 }, async () => {
  let release, notify;
  const waiting = new Promise((resolve) => { release = resolve; });
  const injecting = new Promise((resolve) => { notify = resolve; });
  const session = await startBridgeOwnedBrowser({
    policy: { ...await loadPolicy(sample), hidden_fields: [] }, credentials: creds(),
    driver: 'playwright', stagedLogin: true,
    adapter: {
      async inspectLoginStage() { return { state: 'email', generation: 1 }; },
      async advanceLoginStage() { notify(); await waiting; return { state: 'password' }; },
      async absorbCookiesInto() {},
      async close() {},
    },
  });
  const handle = selectAndInject(session);
  try {
    await injecting;
    const response = await fetch(session.baseUrl + '/screenshot', { signal: AbortSignal.timeout(2000) });
    assert.equal((await response.json()).error, 'password_entry_active');
  } finally {
    release();
    await handle;
    await session.close();
  }
});
