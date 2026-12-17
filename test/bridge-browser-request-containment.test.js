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
