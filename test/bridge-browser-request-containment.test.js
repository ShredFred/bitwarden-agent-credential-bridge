import { test } from 'node:test';
import assert from 'node:assert/strict';
import { getBrowser } from './helpers/required-browser.mjs';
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
  const playwright = await getBrowser(t);
  if (!playwright) return;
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
      browser: process.env.BRIDGE_REQUIRED_BROWSER || 'chromium', origin: allowed.origin, loginPath: '/login', formAction: '/login',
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
  const playwright = await getBrowser(t);
  if (!playwright) return;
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
      const adapter = await createPlaywrightPageAdapter({ browser: process.env.BRIDGE_REQUIRED_BROWSER || 'chromium', origin: site.origin, loginPath: '/login', playwright });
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

test('synthetic opt-in uses separately approved stages and stops before human challenge', async (t) => {
  const playwright = await getBrowser(t);
  if (!playwright) return;
  for (const challenged of [false, 'mfa', 'captcha', 'changed_form']) {
    const seen = [];
    const site = await listen(async (req, res) => {
      res.setHeader('content-type', 'text/html');
      const path = req.url;
      if (req.method === 'POST') {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
        seen.push([path, [...body.keys()]]);
        res.writeHead(303, { location: path === '/email' ? '/password' : '/home' }).end();
      } else if (path === '/email') {
        res.end('<form action="/email" method="post"><input name="user" type="email"><button>Next</button></form>');
      } else if (path === '/password' && challenged === 'mfa') {
        res.end('<h1>Enter your verification code</h1><input name="otp" autocomplete="one-time-code">');
      } else if (path === '/password' && challenged === 'captcha') {
        res.end('<p>CAPTCHA</p>');
      } else if (path === '/password' && challenged === 'changed_form') {
        res.end('<form action="/password" method="post"><input name="changed" type="password"><button>Login</button></form>');
      } else if (path === '/password') {
        res.end('<form action="/password" method="post"><input name="pass" type="password"><button>Login</button></form>');
      } else {
        res.end('<h1>Sample account overview</h1>');
      }
    });
    let adapter;
    let activePage;
    const wrapped = { [process.env.BRIDGE_REQUIRED_BROWSER || 'chromium']: { launch: async (options) => {
      const browser = await playwright[process.env.BRIDGE_REQUIRED_BROWSER || 'chromium'].launch(options);
      return {
        close: () => browser.close(),
        newContext: async (settings) => {
          const context = await browser.newContext(settings);
          return {
            close: () => context.close(),
            on: (...args) => context.on(...args),
            route: (...args) => context.route(...args),
            routeWebSocket: (...args) => context.routeWebSocket(...args),
            newPage: async () => {
              activePage = await context.newPage();
              return activePage;
            },
          };
        },
      };
    } } };
    try {
      adapter = await createPlaywrightPageAdapter({
        browser: process.env.BRIDGE_REQUIRED_BROWSER || 'chromium', origin: site.origin, loginPath: '/email', successPath: '/home',
        allowedPaths: ['/password', '/home'], playwright: wrapped,
        stagedLogin: {
          email: { page: '/email', action: '/email', field: 'user', label: 'Next' },
          password: { page: '/password', action: '/password', field: 'pass', label: 'Login' },
        },
      });
      const rejects = (code) => (error) => error.code === code;
      const staleEmail = { stage: 'email', generation: 1 };
      await assert.rejects(adapter.advanceLoginStage(staleEmail, 'synthetic@example.invalid'), rejects('invalid_request'));
      assert.deepEqual(await adapter.inspectLoginStage(), { state: 'email', generation: 1 });
      await activePage.reload({ waitUntil: 'domcontentloaded' });
      await assert.rejects(adapter.advanceLoginStage(staleEmail, 'synthetic@example.invalid'), rejects('invalid_request'));
      assert.deepEqual(await adapter.inspectLoginStage(), { state: 'email', generation: 2 });
      await assert.rejects(adapter.advanceLoginStage(staleEmail, 'synthetic@example.invalid'), rejects('invalid_request'));
      const email = { stage: 'email', generation: 2 };
      const password = { stage: 'password', generation: 3 };
      await assert.rejects(adapter.advanceLoginStage(password, 'synthetic-only'), rejects('invalid_request'));
      await assert.rejects(adapter.submitLogin({}), rejects('command_forbidden'));
      if (challenged === 'changed_form') {
        await assert.rejects(adapter.advanceLoginStage(email, 'synthetic@example.invalid'), rejects('target_kind_mismatch'));
        assert.deepEqual(seen, [['/email', ['user']]]);
        continue;
      }
      const afterEmail = await adapter.advanceLoginStage(email, 'synthetic@example.invalid');
      assert.deepEqual(seen, [['/email', ['user']]]);
      if (challenged) {
        await assert.rejects(adapter.passwordFieldsOccupied(), /closed/i);
        assert.deepEqual(afterEmail, { state: 'human_challenge', generation: 3 });
        await assert.rejects(adapter.advanceLoginStage(password, 'synthetic-only'), rejects('command_forbidden'));
        assert.deepEqual(seen, [['/email', ['user']]]);
      } else {
        assert.equal(await adapter.passwordFieldsOccupied(), false);
        assert.deepEqual(afterEmail, { state: 'password', generation: 3 });
        await assert.rejects(adapter.advanceLoginStage(password, 'synthetic-only'), rejects('invalid_request'));
        assert.deepEqual(await adapter.inspectLoginStage(), { state: 'password', generation: 3 });
        await assert.rejects(adapter.advanceLoginStage(email, 'synthetic@example.invalid'), rejects('invalid_request'));
        assert.deepEqual(await adapter.advanceLoginStage(password, 'synthetic-only'), { state: 'landed', generation: 4 });
        assert.deepEqual(seen, [['/email', ['user']], ['/password', ['pass']]]);
        await assert.rejects(adapter.advanceLoginStage(password, 'synthetic-only'), rejects('command_forbidden'));
      }
    } finally {
      await adapter?.close();
      await site.close();
    }
  }
});
