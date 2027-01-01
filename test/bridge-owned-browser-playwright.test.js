import assert from 'node:assert/strict';
import http from 'node:http';
import { describe, it } from 'node:test';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateFakeSentinel } from '../src/constants.js';
import { startBridgeOwnedBrowser, BridgeOwnedBrowserError } from '../src/bridge-owned-browser.mjs';
import { createPlaywrightPageAdapter } from '../src/bridge-browser-playwright-adapter.mjs';
import { BridgeBrowserTargetingError } from '../src/bridge-browser-targeting.mjs';
import { startFakeLoginSite } from '../src/fake-login-site.mjs';
import { loadPolicy, withBind, withLoginOrigin } from '../src/policy.js';
import { HOME_VIEW, LOGIN_VIEW } from '../src/bridge-browser-view.mjs';

const samplePath = path.join(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  'policies',
  'sample-fake-browser-login.json',
);

const LOGIN_HTML =
  '<html><body>' + LOGIN_VIEW +
  '<form method="POST" action="/login">' +
  '<input name="username">' +
  '<input name="password" type="password">' +
  '<input type="hidden" name="csrf" value="csrf_token_aa">' +
  '<button type="submit">login</button></form></body></html>';

const HOME_HTML = '<html><body>' + HOME_VIEW + '</body></html>';
const ME_JSON = '{"ok":true,"role":"member"}';

async function readPng(url) {
  const response = await fetch(url);
  const type = response.headers.get('content-type') ?? '';
  if (type.includes('application/json')) {
    return {
      status: response.status,
      json: await response.json(),
    };
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  return {
    status: response.status,
    contentType: type,
    loggedIn: response.headers.get('x-bridge-logged-in'),
    path: response.headers.get('x-bridge-path'),
    bytes,
  };
}

function makeStubPlaywright(origin) {
  let url = `${origin}/login`;
  let html = LOGIN_HTML;
  const cookieStore = [];
  const fills = [];
  let passwordValue = '';
  let dispatch;
  const frame = { url: () => url };
  const events = new Set();
  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwADhQGAWjR9awAAAABJRU5ErkJggg==',
    'base64',
  );

  function locator(selector) {
    const loc = {
      fill: async (value) => {
        fills.push({ selector, value });
        if (String(selector).includes('password')) passwordValue = value;
      },
      click: async () => {
        // WebKit can resolve the click before delivering the navigation.
        setImmediate(() => void dispatch({
          request: () => ({
            method: () => 'POST', url: () => origin + '/login',
            frame: () => frame, isNavigationRequest: () => true,
          }),
          fetch: async () => ({
            status: () => 303, headers: () => ({ location: '/home' }), dispose: async () => {},
          }),
          abort: async () => { stub.aborted = true; },
          fulfill: async () => {
            cookieStore.splice(0, cookieStore.length, {
              name: 'fake_session',
              value: 'sessiontoken_abcdefghijk',
            });
            passwordValue = '';
            setImmediate(() => { for (const listener of events) listener(frame); });
          },
        }));
      },
      evaluateAll: async (cb) => cb([{ value: passwordValue }]),
      count: async () => stub.missingMask && selector === 'span[data-bridge-mask]' ? 0 : 1,
      isVisible: async () => true,
      screenshot: async (options) => {
        assert.match(selector, /^section\[data-bridge-view=/);
        assert.equal(options.mask.length, 1);
        stub.captures++;
        return png;
      },
      inputValue: async () => passwordValue,
      first: () => loc,
      getByRole: () => loc,
      locator,
    };
    return loc;
  }

  const page = {
    mainFrame: () => frame,
    on: (event, listener) => { if (event === 'framenavigated') events.add(listener); },
    off: (event, listener) => { if (event === 'framenavigated') events.delete(listener); },
    url: () => url,
    content: async () => html,
    goto: async (next) => {
      url = next;
      if (String(next).endsWith('/api/me')) html = ME_JSON;
      else if (String(next).endsWith('/home')) html = HOME_HTML;
      else {
        html = LOGIN_HTML;
        passwordValue = '';
      }
    },
    screenshot: async () => assert.fail('must never capture whole page'),
    locator,
    waitForLoadState: async () => {},
  };

  const stub = {
    captures: 0,
    missingMask: false,
    setPage: (value) => { html = value; },
    fills,
    cookieStore,
    launchOptions: null,
    chromium: {
      launch: async (opts) => {
        stub.launchOptions = opts;
        return {
          newContext: async () => ({
            newPage: async () => page, route: async (_, callback) => { dispatch = callback; },
            routeWebSocket: async () => {}, on: () => {},
            cookies: async () => cookieStore.map((cookie) => ({ ...cookie })),
            close: async () => {},
          }),
          close: async () => {},
        };
      },
    },
  };
  return stub;
}

async function policyFor(origin) {
  return withBind(
    withLoginOrigin(await loadPolicy(samplePath), origin),
    'http://127.0.0.1:0',
  );
}

describe('bridge-owned playwright driver', () => {
  it('bounds hung adapter cleanup after bind failure and releases session admission', { timeout: 10000 }, async () => {
    const occupied = http.createServer();
    await new Promise((resolve) => occupied.listen(0, '127.0.0.1', resolve));
    const policy = await policyFor('http://127.0.0.1:9');
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    try {
      await assert.rejects(() => startBridgeOwnedBrowser({
        policy: withBind(policy, `http://127.0.0.1:${occupied.address().port}`),
        credentials,
        adapter: { close: () => new Promise(() => {}) },
      }), (error) => error instanceof BridgeOwnedBrowserError && error.code === 'bind_failed');
      const next = await startBridgeOwnedBrowser({ policy, credentials });
      await next.close();
    } finally {
      await new Promise((resolve) => occupied.close(resolve));
    }
  });

  it('reserves the single session while browser launch is still pending', async () => {
    const origin = 'http://127.0.0.1:9';
    const policy = await policyFor(origin);
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const stub = makeStubPlaywright(origin);
    const originalLaunch = stub.chromium.launch;
    let releaseLaunch;
    let notifyLaunch;
    const pending = new Promise((resolve) => { releaseLaunch = resolve; });
    const launched = new Promise((resolve) => { notifyLaunch = resolve; });
    stub.chromium.launch = async (options) => {
      notifyLaunch();
      await pending;
      return originalLaunch(options);
    };
    const first = startBridgeOwnedBrowser({ policy, credentials, driver: 'playwright', playwright: stub });
    await launched;
    let unexpected;
    try {
      await assert.rejects(async () => {
        unexpected = await startBridgeOwnedBrowser({
          policy, credentials, driver: 'playwright', playwright: makeStubPlaywright(origin),
        });
      }, (error) => error instanceof BridgeOwnedBrowserError &&
        error.code === 'concurrent_session_forbidden');
    } finally {
      releaseLaunch();
      await (await first).close();
      if (unexpected) await unexpected.close();
    }
  });

  it('releases the session reservation when browser launch fails', async () => {
    const origin = 'http://127.0.0.1:9';
    const policy = await policyFor(origin);
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const stub = makeStubPlaywright(origin);
    stub.chromium.launch = async () => { throw new Error('fake-launch-failure'); };
    await assert.rejects(() => startBridgeOwnedBrowser({
      policy, credentials, driver: 'playwright', playwright: stub,
    }), (error) => error.code === 'playwright_launch_failed');
    const next = await startBridgeOwnedBrowser({ policy, credentials });
    await next.close();
  });

  it('closes the listener and releases admission even when adapter cleanup fails', async () => {
    const origin = 'http://127.0.0.1:9';
    const policy = await policyFor(origin);
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    let closes = 0;
    const session = await startBridgeOwnedBrowser({
      policy, credentials,
      adapter: { close: async () => { closes += 1; throw new Error(credentials.password); } },
    });
    const results = await Promise.allSettled([session.close(), session.close()]);
    assert.equal(closes, 1);
    for (const result of results) {
      assert.equal(result.status, 'rejected');
      assert.equal(result.reason.code, 'adapter_failed');
      assert.equal(String(result.reason).includes(credentials.password), false);
    }
    await assert.rejects(() => fetch(`${session.baseUrl}/contract`));
    const next = await startBridgeOwnedBrowser({ policy, credentials });
    await next.close();
  });

  it('injects through a Bridge-owned stub browser without exposing cookies or the page', async () => {
    const origin = 'http://127.0.0.1:9';
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const stub = makeStubPlaywright(origin);
    const session = await startBridgeOwnedBrowser({
      policy: await policyFor(origin),
      credentials,
      driver: 'playwright',
      playwright: stub,
    });
    try {
      assert.equal(session.agent_cdp_absent, true);
      assert.equal(session.screenshot_password_entry_forbidden, true);
      assert.equal(session.headless, true);
      assert.equal(stub.launchOptions.headless, true);
      assert.equal(stub.launchOptions.devtools, false);
      assert.equal(stub.launchOptions.handleSIGINT, false);
      assert.equal(JSON.stringify(session).includes('newPage'), false);
      const before = await readPng(`${session.baseUrl}/screenshot`);
      assert.equal(before.status, 200);
      assert.equal(before.contentType, 'image/png');
      assert.equal(before.loggedIn, 'false');
      assert.equal(before.path, '/login');
      assert.ok(before.bytes.length > 24);
      assert.equal(before.bytes.subarray(0, 4).toString('hex'), '89504e47');
      assert.equal(before.bytes.includes(credentials.password), false);
      assert.equal(JSON.stringify(before).includes('png_base64'), false);
      const snap = await (await fetch(`${session.baseUrl}/snapshot`)).json();
      await fetch(`${session.baseUrl}/select_targets`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          generation: snap.generation,
          username_index: 0,
          password_index: 1,
          submit_index: 2,
        }),
      });
      const injected = await (await fetch(`${session.baseUrl}/inject_login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      })).json();
      assert.equal(injected.logged_in, true);
      assert.equal(JSON.stringify(injected).includes(credentials.password), false);
      assert.equal(JSON.stringify(injected).includes('sessiontoken_abcdefghijk'), false);
      assert.ok(stub.fills.some((f) => f.selector.includes('password') && f.value === credentials.password));
      const cookies = await (await fetch(`${session.baseUrl}/cookie_list`)).json();
      assert.equal(cookies.error, 'session_material_forbidden');
      const after = await readPng(`${session.baseUrl}/screenshot`);
      assert.equal(after.status, 200);
      assert.equal(after.contentType, 'image/png');
      assert.equal(after.loggedIn, 'true');
      assert.equal(after.path, '/home');
      assert.equal(after.bytes.includes(credentials.password), false);
      stub.missingMask = true;
      assert.equal((await readPng(session.baseUrl + '/screenshot')).json.error, 'view_denied');
      stub.missingMask = false;
      stub.setPage(HOME_HTML.replace('<h1>', '<h1 class="unknown">'));
      assert.equal((await readPng(session.baseUrl + '/screenshot')).json.error, 'view_denied');
      assert.equal(stub.captures, 2);
    } finally {
      await session.close();
    }
  });

  it('launches headed Playwright when requested and still forbids screenshots during password entry', async () => {
    const origin = 'http://127.0.0.1:9';
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const stub = makeStubPlaywright(origin);
    const session = await startBridgeOwnedBrowser({
      policy: await policyFor(origin),
      credentials,
      driver: 'playwright',
      playwright: stub,
      headless: false,
    });
    try {
      assert.equal(session.headless, false);
      assert.equal(stub.launchOptions.headless, false);
      assert.equal(stub.launchOptions.devtools, false);
      assert.equal(session.screenshot_password_entry_forbidden, true);
      const before = await readPng(`${session.baseUrl}/screenshot`);
      assert.equal(before.status, 200);
      assert.equal(before.contentType, 'image/png');
      assert.equal(before.loggedIn, 'false');
    } finally {
      await session.close();
    }
  });

  it('refuses screenshots while a password field is occupied', async () => {
    const origin = 'http://127.0.0.1:9';
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const adapter = {
      origin,
      snapshotPage: async () => {
        throw new BridgeBrowserTargetingError('adapter_failed');
      },
      currentUrl: () => `${origin}/login`,
      cookieNames: () => [],
      absorbCookiesInto: async () => {},
      passwordFieldsOccupied: async () => true,
      screenshotPage: async () => {
        throw new Error('must not capture while password is present');
      },
      close: async () => {},
    };
    const session = await startBridgeOwnedBrowser({
      policy: await policyFor(origin),
      credentials,
      adapter,
    });
    try {
      const shot = await (await fetch(`${session.baseUrl}/screenshot`)).json();
      assert.equal(shot.error, 'password_entry_active');
    } finally {
      await session.close();
    }
  });

  it('fails closed when Playwright is not installed', async () => {
    await assert.rejects(
      () => createPlaywrightPageAdapter({
        origin: 'http://127.0.0.1:9',
        loginPath: '/login',
        playwright: {},
      }),
      (error) => error instanceof BridgeBrowserTargetingError &&
        error.code === 'playwright_absent',
    );
    await assert.rejects(
      async () => startBridgeOwnedBrowser({
        policy: await policyFor('http://127.0.0.1:9'),
        credentials: { username: 'user_abcdefgh', password: generateFakeSentinel() },
        driver: 'playwright',
        playwright: {},
      }),
      (error) => error instanceof BridgeOwnedBrowserError &&
        error.code === 'playwright_absent',
    );
  });

  it('drives the fake login site with real Playwright when present', async (t) => {
    const requiredBrowser = process.env.BRIDGE_REQUIRED_BROWSER;
    let playwright;
    try {
      playwright = await import('playwright');
    } catch (error) {
      if (requiredBrowser) throw error;
      t.skip('playwright package is not installed');
      return;
    }
    const credentials = { username: 'user_abcdefgh', password: generateFakeSentinel() };
    const site = await startFakeLoginSite({
      credentials,
      hiddenFields: { csrf: 'csrf_token_aa' },
    });
    let session;
    try {
      session = await startBridgeOwnedBrowser({
        policy: await policyFor(site.baseUrl),
        credentials,
        driver: 'playwright',
        playwright,
        browser: requiredBrowser || (playwright.firefox ? 'firefox' : 'chromium'),
        headless: true,
      });
      const snap = await (await fetch(`${session.baseUrl}/snapshot`)).json();
      assert.equal(snap.candidates[1].kind, 'password');
      await fetch(`${session.baseUrl}/select_targets`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          generation: snap.generation,
          username_index: 0,
          password_index: 1,
          submit_index: 2,
        }),
      });
      const injected = await (await fetch(`${session.baseUrl}/inject_login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: '{}',
      })).json();
      assert.equal(injected.logged_in, true);
      assert.equal(JSON.stringify(injected).includes(credentials.password), false);
    } catch (error) {
      if (!requiredBrowser && error && error.code === 'playwright_launch_failed') {
        t.skip('playwright browsers are not installed');
        return;
      }
      throw error;
    } finally {
      if (session) await session.close();
      await site.close();
    }
  });
});
