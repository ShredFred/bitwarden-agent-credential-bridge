import {
  BridgeBrowserTargetingError,
  parseLoginPageFacts,
} from './bridge-browser-targeting.mjs';

export const MAX_SCREENSHOT_BYTES = 512 * 1024;

const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47]);

/**
 * In-process Playwright driver owned by the Bridge.
 * The page, context, CDP, and cookie values never appear on the returned adapter.
 *
 * @param {{
 *   origin: string,
 *   loginPath: string,
 *   formAction?: string,
 *   successPath?: string,
 *   allowedPaths?: string[],
 *   playwright?: object,
 *   browser?: 'chromium' | 'firefox' | 'webkit',
 *   headless?: boolean,
 * }} options
 */
export async function createPlaywrightPageAdapter(options) {
  if (typeof options.origin !== 'string' || typeof options.loginPath !== 'string') {
    throw new BridgeBrowserTargetingError('invalid_request');
  }
  let parsedOrigin;
  let loginUrl;
  try {
    parsedOrigin = new URL(options.origin);
    loginUrl = new URL(options.loginPath, parsedOrigin.origin).href;
  } catch {
    throw new BridgeBrowserTargetingError('invalid_request');
  }
  const origin = parsedOrigin.origin;
  if (parsedOrigin.protocol !== 'http:'
    || !['127.0.0.1', 'localhost'].includes(parsedOrigin.hostname)
    || parsedOrigin.username || parsedOrigin.password
    || parsedOrigin.pathname !== '/' || parsedOrigin.search || parsedOrigin.hash) {
    throw new BridgeBrowserTargetingError('origin_mismatch');
  }
  assertSameOrigin(loginUrl, origin);
  const localPath = (path) => {
    const target = new URL(path, origin);
    assertSameOrigin(target.href, origin);
    if (path !== target.pathname || target.search || target.hash) {
      throw new BridgeBrowserTargetingError('invalid_request');
    }
    return target.href;
  };
  const submitUrl = localPath(options.formAction ?? options.loginPath);
  const successUrl = options.successPath ? localPath(options.successPath) : null;
  const readUrls = new Set([localPath(options.loginPath), ...(options.allowedPaths ?? []).map(localPath)]);
  const playwright = options.playwright ?? await importPlaywright();
  const requested = options.browser ?? 'chromium';
  const browserType = pickBrowser(playwright, requested);
  const launchOptions = {
    headless: options.headless !== false,
    devtools: false,
    handleSIGINT: false,
    handleSIGTERM: false,
    handleSIGHUP: false,
  };
  if (requested === 'chromium') launchOptions.chromiumSandbox = false;

  let browser;
  try {
    browser = await browserType.launch(launchOptions);
  } catch {
    throw new BridgeBrowserTargetingError('playwright_launch_failed');
  }

  let context;
  let page;
  let pendingRedirect = false;
  let permitLoginPost = false;
  const followVerifiedRedirect = async () => {
    if (!pendingRedirect) return;
    pendingRedirect = false;
    await page.goto(successUrl, { waitUntil: 'domcontentloaded' });
  };
  try {
    context = await browser.newContext({
      acceptDownloads: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      ignoreHTTPSErrors: false,
      serviceWorkers: 'block',
    });
    if (typeof context.route !== 'function' || typeof context.routeWebSocket !== 'function') {
      throw new BridgeBrowserTargetingError('adapter_failed');
    }
    await context.routeWebSocket('**/*', (socket) => socket.close());
    await context.route('**/*', async (route) => {
      let response;
      try {
        const request = route.request();
        const url = request.url();
        const method = request.method();
        assertSameOrigin(url, origin);
        // Unknown/extra frames and popups never reach the network. A
        // main-frame request before the page is known is also refused.
        if (!page || request.frame() !== page.mainFrame()
          || (method === 'GET' ? !readUrls.has(url) : method !== 'POST' || url !== submitUrl
            || !permitLoginPost || !request.isNavigationRequest())) {
          await route.abort();
          return;
        }
        if (method === 'POST') permitLoginPost = false;
        response = await route.fetch({ maxRedirects: 0, maxRetries: 0, timeout: 5000 });
        const status = response.status();
        if (status >= 300 && status < 400) {
          const location = response.headers().location;
          // Playwright never intercepts the follow-up of a forwarded 3xx.
          // Only the pinned login success path can turn into a separate GET.
          if ((status !== 302 && status !== 303) || method !== 'POST'
            || !successUrl || !readUrls.has(successUrl) || !location
            || new URL(location, url).href !== successUrl) {
            await route.abort();
            return;
          }
          pendingRedirect = true;
          await route.fulfill({ status: 200, contentType: 'text/html', body: '<html></html>' });
          return;
        }
        await route.fulfill({ response });
      } catch {
        pendingRedirect = false;
        await route.abort().catch(() => {});
      } finally {
        await response?.dispose().catch(() => {});
      }
    });
    page = await context.newPage();
    context.on('page', (extra) => {
      if (extra !== page) void extra.close().catch(() => {});
    });
    await page.goto(loginUrl, { waitUntil: 'domcontentloaded' });
    assertSameOrigin(page.url(), origin);
  } catch (error) {
    if (context) await context.close().catch(() => {});
    await browser.close().catch(() => {});
    if (error instanceof BridgeBrowserTargetingError) throw error;
    throw new BridgeBrowserTargetingError('playwright_launch_failed');
  }

  return {
    origin,
    async snapshotPage() {
      try {
        const url = page.url();
        assertSameOrigin(url, origin);
        const html = await page.content();
        return { html, url, facts: parseLoginPageFacts(html, url) };
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    /**
     * @param {{
     *   formAction: string,
     *   usernameField: string,
     *   passwordField: string,
     *   username: string,
     *   password: string,
     *   hiddenNames: string[],
     *   maxRedirectHops: number,
     *   submitLabel?: string,
     * }} submit
     */
    async submitLogin(submit) {
      try {
        void submit.hiddenNames;
        void submit.maxRedirectHops;
        assertSameOrigin(submit.formAction, origin);
        if (submit.formAction !== submitUrl) {
          throw new BridgeBrowserTargetingError('target_kind_mismatch');
        }
        await assertPinnedLoginForm(page, origin, submit);
        const usernameSel = nameSelector(submit.usernameField, false);
        const passwordSel = nameSelector(submit.passwordField, true);
        await page.locator(usernameSel).fill(submit.username);
        await assertPinnedLoginForm(page, origin, submit);
        await page.locator(passwordSel).fill(submit.password);
        await assertPinnedLoginForm(page, origin, submit);
        pendingRedirect = false;
        permitLoginPost = true;
        try {
          await clickAuthorizedSubmit(page, submit.submitLabel);
          await page.waitForLoadState('domcontentloaded');
        } finally {
          permitLoginPost = false;
        }
        await followVerifiedRedirect();
        const url = page.url();
        assertSameOrigin(url, origin);
        const html = await page.content();
        return { html, url, facts: parseLoginPageFacts(html, url) };
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    /**
     * @param {string} absoluteUrl
     */
    async goto(absoluteUrl) {
      try {
        const target = new URL(absoluteUrl);
        assertSameOrigin(target.href, origin);
        await page.goto(target.href, { waitUntil: 'domcontentloaded' });
        const url = page.url();
        assertSameOrigin(url, origin);
        const html = await page.content();
        return { html, url, facts: parseLoginPageFacts(html, url) };
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    currentUrl() {
      return page.url();
    },

    async cookieNames() {
      const cookies = await context.cookies();
      return cookies.map((cookie) => cookie.name);
    },

    async passwordFieldsOccupied() {
      return passwordFieldsOccupied(page);
    },

    async screenshotPage() {
      try {
        assertSameOrigin(page.url(), origin);
        if (await passwordFieldsOccupied(page)) {
          throw new BridgeBrowserTargetingError('password_entry_active');
        }
        const raw = await page.screenshot({
          type: 'png',
          fullPage: false,
          animations: 'disabled',
        });
        assertSameOrigin(page.url(), origin);
        const bytes = Buffer.from(raw);
        if (bytes.length > MAX_SCREENSHOT_BYTES) {
          throw new BridgeBrowserTargetingError('screenshot_too_large');
        }
        if (bytes.length < 24 || bytes.subarray(0, 4).compare(PNG_MAGIC) !== 0) {
          throw new BridgeBrowserTargetingError('adapter_failed');
        }
        return bytes;
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    async resetLoginPage() {
      try {
        await page.goto(loginUrl, { waitUntil: 'domcontentloaded' });
        assertSameOrigin(page.url(), origin);
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    /**
     * @param {Set<string>} sensitive
     */
    async absorbCookiesInto(sensitive) {
      const cookies = await context.cookies();
      for (const cookie of cookies) {
        if (cookie.value.length >= 8) sensitive.add(cookie.value);
      }
    },

    async close() {
      await context.close().catch(() => {});
      await browser.close().catch(() => {});
    },
  };
}

async function importPlaywright() {
  try {
    return await import('playwright');
  } catch {
    throw new BridgeBrowserTargetingError('playwright_absent');
  }
}

function pickBrowser(playwright, name) {
  const requested = name ?? 'chromium';
  const type = playwright[requested];
  if (!type || typeof type.launch !== 'function') {
    throw new BridgeBrowserTargetingError('playwright_absent');
  }
  return type;
}

async function passwordFieldsOccupied(page) {
  const loc = page.locator('input[type="password"]');
  if (typeof loc.evaluateAll === 'function') {
    const values = await loc.evaluateAll((els) => els.map((el) => String(el.value ?? '')));
    return values.some((value) => value.length > 0);
  }
  if (typeof loc.inputValue === 'function') {
    const value = await loc.inputValue();
    return typeof value === 'string' && value.length > 0;
  }
  return false;
}

function assertSameOrigin(url, origin) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    throw new BridgeBrowserTargetingError('origin_mismatch');
  }
  if (parsed.origin !== origin || parsed.username || parsed.password) {
    throw new BridgeBrowserTargetingError('origin_mismatch');
  }
}

async function assertPinnedLoginForm(page, origin, submit) {
  const pageUrl = page.url();
  assertSameOrigin(pageUrl, origin);
  const html = await page.content();
  if (page.url() !== pageUrl) {
    throw new BridgeBrowserTargetingError('origin_mismatch');
  }
  const facts = parseLoginPageFacts(html, pageUrl);
  if (facts.challenge !== 'none') {
    throw new BridgeBrowserTargetingError('challenge_blocked');
  }
  assertSameOrigin(facts.form_action, origin);
  if (facts.form_action !== new URL(submit.formAction).href) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  // HTML snapshot parsing does not model base URLs, button action overrides
  // or multiple potential form owners. The loopback fixture needs none.
  if ((html.match(/<form\b/gi) || []).length !== 1
    || /<base\b|\sformaction\s*=/i.test(html)) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  const username = facts.fields.filter((field) => field.name === submit.usernameField);
  const password = facts.fields.filter((field) => field.name === submit.passwordField);
  if (username.length !== 1 || username[0].hidden || username[0].type === 'password'
    || password.length !== 1 || password[0].type !== 'password') {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
}

function nameSelector(field, password) {
  if (!/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(field)) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  if (password) return `input[name="${field}"][type="password"]`;
  return `input[name="${field}"]`;
}

/**
 * @param {{ locator: Function }} page
 * @param {string | undefined} label
 */
async function clickAuthorizedSubmit(page, label) {
  if (typeof label !== 'string' || !/^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}$/.test(label)) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  const form = page.locator('form');
  if (typeof form.getByRole === 'function') {
    await form.getByRole('button', { name: label, exact: true }).click();
    return;
  }
  await form.locator('button[type="submit"], button:not([type]), input[type="submit"]').first().click();
}
