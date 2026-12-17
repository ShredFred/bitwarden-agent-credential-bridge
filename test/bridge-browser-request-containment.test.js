import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createPlaywrightPageAdapter } from '../src/bridge-browser-playwright-adapter.mjs';

async function listen(handler) {
  const server = createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    origin: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

test('loopback browser refuses foreign resources and does not forward cross-origin login redirect', async (t) => {
  let playwright;
  try {
    playwright = await import('playwright');
    const browser = await playwright.chromium.launch({ headless: true });
    await browser.close();
  } catch {
    t.skip('Playwright Chromium installation unavailable');
    return;
  }
  const rejected = [];
  const first = [];
  const denied = await listen((req, res) => {
    rejected.push(req.method + ' ' + req.url);
    res.end();
  });
  const allowed = await listen((req, res) => {
    first.push(req.method + ' ' + req.url);
    if (req.method === 'POST' && req.url === '/login') {
      res.writeHead(302, { location: denied.origin + '/redirect' }).end();
    } else {
      res.setHeader('content-type', 'text/html');
      res.end('<form action="/login" method="post"><input name="user"><input name="pass" type="password"><button>Login</button></form>'
        + '<img src="' + denied.origin + '/image"><img src="/not-approved">');
    }
  });
  let adapter;
  try {
    adapter = await createPlaywrightPageAdapter({
      origin: allowed.origin, loginPath: '/login', formAction: '/login',
      successPath: '/home', allowedPaths: ['/home'], playwright,
    });
    await assert.rejects(adapter.submitLogin({
        formAction: allowed.origin + '/login', usernameField: 'user', passwordField: 'pass',
        username: 'invented-user', password: 'synthetic-only', submitLabel: 'Login',
        hiddenNames: [], maxRedirectHops: 0,
    }), (error) => error.code === 'adapter_failed');
    assert.deepEqual(first, ['GET /login', 'POST /login']);
    assert.deepEqual(rejected, []);
  } finally {
    await adapter?.close();
    await Promise.all([allowed.close(), denied.close()]);
  }
});

test('email-only, unrecognized password stage and human challenge cannot receive a combined injection', async (t) => {
  let playwright;
  try {
    playwright = await import('playwright');
    const browser = await playwright.chromium.launch({ headless: true });
    await browser.close();
  } catch {
    t.skip('Playwright Chromium installation unavailable');
    return;
  }
  const received = [];
  let pageBody = '';
  const site = await listen((req, res) => {
    received.push(req.method + ' ' + req.url);
    res.setHeader('content-type', 'text/html');
    res.end(pageBody);
  });
  const fixtures = [
    ['<form action="/login" method="post"><input name="user" type="email"><button>Next</button></form>', 'target_kind_mismatch'],
    ['<form action="/unrecognized" method="post"><input name="user"><input name="pass" type="password"><button>Login</button></form>', 'target_kind_mismatch'],
    ['<h1>Enter your verification code</h1><form action="/login" method="post"><input name="user"><input name="pass" type="password"><input name="otp" autocomplete="one-time-code"><button>Login</button></form>', 'challenge_blocked'],
  ];
  try {
    for (const [body, code] of fixtures) {
      pageBody = body;
      const adapter = await createPlaywrightPageAdapter({ origin: site.origin, loginPath: '/login', playwright });
      try {
        await assert.rejects(adapter.submitLogin({
          formAction: site.origin + '/login', usernameField: 'user', passwordField: 'pass',
          username: 'invented-user', password: 'synthetic-only', submitLabel: 'Login',
          hiddenNames: [], maxRedirectHops: 0,
        }), (error) => error.code === code);
        assert.equal(await adapter.passwordFieldsOccupied(), false);
      } finally {
        await adapter.close();
      }
    }
    assert.deepEqual(received, ['GET /login', 'GET /login', 'GET /login']);
  } finally {
    await site.close();
  }
});
