import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPlaywrightPageAdapter } from '../src/bridge-browser-playwright-adapter.mjs';

const origin = 'http://127.0.0.1:12345';
const other = 'http://127.0.0.1:12346';
const errorCode = (code) => (error) => error.code === code;

test('unapproved origin and cross-origin login route fail before browser launch', async () => {
  const playwright = { chromium: { launch: async () => assert.fail('browser launched') } };
  for (const options of [
    { origin: 'https://insurance.example.invalid', loginPath: '/login' },
    { origin, loginPath: other + '/login' },
    { origin, loginPath: 'http://fake@127.0.0.1:12345/login' },
  ]) {
    await assert.rejects(createPlaywrightPageAdapter({ ...options, playwright }), errorCode('origin_mismatch'));
  }
});

test('unexpected navigation stops before password fill and masks screenshot', async () => {
  let url = origin + '/login';
  const filled = [];
  const page = {
    url: () => url,
    goto: async (target) => { url = target; },
    locator: (selector) => ({
      fill: async () => {
        filled.push(selector);
        url = other + '/unexpected';
      },
    }),
    screenshot: async () => assert.fail('screenshot captured'),
  };
  const playwright = { chromium: { launch: async () => ({
    newContext: async () => ({ newPage: async () => page, close: async () => {} }),
    close: async () => {},
  }) } };
  const adapter = await createPlaywrightPageAdapter({ origin, loginPath: '/login', playwright });
  try {
    await assert.rejects(adapter.submitLogin({
      formAction: origin + '/login',
      usernameField: 'user',
      passwordField: 'pass',
      username: 'synthetic-user',
      password: 'synthetic-fixture-only',
      hiddenNames: [],
      maxRedirectHops: 0,
    }), errorCode('origin_mismatch'));
    assert.deepEqual(filled, ['input[name="user"]']);
    await assert.rejects(adapter.screenshotPage(), errorCode('origin_mismatch'));
  } finally {
    await adapter.close();
  }
});
