import {
  BridgeBrowserTargetingError,
  parseLoginPageFacts,
} from './bridge-browser-targeting.mjs';
import { checkLoginView, readHomeView } from './bridge-browser-view.mjs';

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
 *   stagedLogin?: { email: object, password: object },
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
    if (typeof path !== 'string' || !/^\/(?!\/)/.test(path)) {
      throw new BridgeBrowserTargetingError('invalid_request');
    }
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
  let stages = null;
  if (options.stagedLogin !== undefined) {
    const { email, password } = options.stagedLogin ?? {};
    stages = [
      parseStage(email, 'email', localPath),
      parseStage(password, 'password', localPath),
    ];
    if (stages[0].page !== loginUrl || stages[0].page === stages[1].page
      || stages[0].action === stages[1].action || !successUrl
      || stages.some((stage) => stage.page === successUrl || stage.action === successUrl)
      || !readUrls.has(successUrl)) {
      throw new BridgeBrowserTargetingError('invalid_request');
    }
    // The second form is a login-only route. It need not (and normally must
    // not) be exposed in the agent's post-login read allowlist.
    readUrls.add(stages[1].page);
  }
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
  let postPermit = null;
  let generation = 1;
  let stageIndex = 0;
  let stagedBusy = false;
  let stageStopped = false;
  let observedStage = null;
  let documentGeneration = 0;
  let stageInitializing = true;

  const stopStaged = async () => {
    stageStopped = true;
    observedStage = null;
    await context.close().catch(() => {});
    await browser.close().catch(() => {});
  };

  async function submitPinnedNavigation(action, redirect, label, document = null, fieldBody = null) {
    // A click can resolve before WebKit dispatches its POST. Waiting for the
    // old document's DOMContentLoaded alone would revoke the one-shot permit
    // early. Require both the matching route and its replacement document.
    let settleRoute, settleFrame, timeout;
    const dispatched = new Promise((resolve) => { settleRoute = resolve; });
    const navigated = new Promise((resolve) => { settleFrame = resolve; });
    const permit = { action, redirect, document, fieldBody, settleRoute };
    const onFrame = (frame) => {
      if (frame === page.mainFrame()) settleFrame(frame.url() === action);
    };
    page.on('framenavigated', onFrame);
    postPermit = permit;
    try {
      timeout = setTimeout(() => {
        if (postPermit === permit) postPermit = null;
        settleRoute(false);
        settleFrame(false);
      }, 7000);
      await clickAuthorizedSubmit(page, label);
      if (!await dispatched || !await navigated) throw new BridgeBrowserTargetingError('adapter_failed');
      await page.waitForLoadState('domcontentloaded', { timeout: 5000 });
      if (page.url() !== action) throw new BridgeBrowserTargetingError('target_kind_mismatch');
    } finally {
      clearTimeout(timeout);
      page.off('framenavigated', onFrame);
      if (postPermit === permit) postPermit = null;
    }
    await page.goto(redirect, { waitUntil: 'domcontentloaded' });
  }
  try {
    context = await browser.newContext({
      acceptDownloads: false,
      javaScriptEnabled: false,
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
      let claimed;
      try {
        const request = route.request();
        const url = request.url();
        const method = request.method();
        assertSameOrigin(url, origin);
        // Unknown/extra frames and popups never reach the network. A
        // main-frame request before the page is known is also refused.
        const permit = postPermit;
        if (!page || request.frame() !== page.mainFrame() || !request.isNavigationRequest()
          || (method === 'GET' ? !readUrls.has(url) : method !== 'POST' || !permit || url !== permit.action
            || (permit.document !== null && permit.document !== documentGeneration))) {
          await route.abort();
          return;
        }
        if (method === 'POST') {
          claimed = permit;
          postPermit = null;
          if (permit.fieldBody !== null
            && (request.headers()['content-type'] !== 'application/x-www-form-urlencoded'
              || request.postData() !== permit.fieldBody)) {
            await route.abort();
            return;
          }
        }
        response = await route.fetch({ maxRedirects: 0, maxRetries: 0, timeout: 5000 });
        const status = response.status();
        if (status >= 300 && status < 400) {
          const location = response.headers().location;
          // Playwright never intercepts the follow-up of a forwarded 3xx.
          // Only the pinned login success path can turn into a separate GET.
          const target = method === 'POST' ? permit?.redirect : null;
          if ((status !== 302 && status !== 303) || !target
            || !readUrls.has(target) || !location || new URL(location, url).href !== target) {
            await route.abort();
            return;
          }
          await route.fulfill({ status: 200, contentType: 'text/html', body: '<html></html>' });
          claimed.settleRoute(true);
          return;
        }
        if (status !== 200 || method !== 'GET' || response.headers().refresh ||
            Number(response.headers()['content-length']) > 256 * 1024 ||
            (await response.body()).length > 256 * 1024) {
          await route.abort();
          return;
        }
        await route.fulfill({ response });
      } catch {
        await route.abort().catch(() => {});
      } finally {
        // A fulfilled redirect already settled true. Every other outcome,
        // including a rejected body or route error, terminates the attempt.
        claimed?.settleRoute(false);
        await response?.dispose().catch(() => {});
      }
    });
    page = await context.newPage();
    if (stages) {
      page.on('framenavigated', (frame) => {
        if (frame === page.mainFrame()) {
          documentGeneration++;
          if (!stageInitializing && !stagedBusy) generation++;
          observedStage = null;
        }
      });
    }
    context.on('page', (extra) => {
      if (extra !== page) void extra.close().catch(() => {});
    });
    await page.goto(loginUrl, { waitUntil: 'domcontentloaded' });
    assertSameOrigin(page.url(), origin);
    stageInitializing = false;
  } catch (error) {
    if (context) await context.close().catch(() => {});
    await browser.close().catch(() => {});
    if (error instanceof BridgeBrowserTargetingError) throw error;
    throw new BridgeBrowserTargetingError('playwright_launch_failed');
  }

  return {
    origin,
    async snapshotPage() {
      if (stages && (stageStopped || stageIndex !== stages.length)) {
        throw new BridgeBrowserTargetingError('command_forbidden');
      }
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
        if (stages) throw new BridgeBrowserTargetingError('command_forbidden');
        assertSameOrigin(submit.formAction, origin);
        if (submit.formAction !== submitUrl || page.url() !== loginUrl) {
          throw new BridgeBrowserTargetingError('target_kind_mismatch');
        }
        await assertPinnedLoginForm(page, origin, submit);
        const usernameSel = nameSelector(submit.usernameField, false);
        const passwordSel = nameSelector(submit.passwordField, true);
        await page.locator(usernameSel).fill(submit.username);
        await assertPinnedLoginForm(page, origin, submit);
        await page.locator(passwordSel).fill(submit.password);
        await assertPinnedLoginForm(page, origin, submit);
        await submitPinnedNavigation(submitUrl, successUrl, submit.submitLabel);
        const url = page.url();
        assertSameOrigin(url, origin);
        const html = await page.content();
        return { html, url, facts: parseLoginPageFacts(html, url) };
      } catch (error) {
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      }
    },

    // Opt-in synthetic driver only. The session binds observed generation
    // and field selection to a single in-memory credential per submission.
    async inspectLoginStage() {
      if (!stages || stagedBusy) throw new BridgeBrowserTargetingError('command_forbidden');
      if (stageStopped) return { state: 'stopped', generation };
      if (stageIndex === stages.length) return { state: 'landed', generation };
      stagedBusy = true;
      const document = documentGeneration;
      try {
        await assertPinnedStage(page, origin, stages[stageIndex]);
        if (document !== documentGeneration) throw new BridgeBrowserTargetingError('target_kind_mismatch');
        observedStage = { generation, document };
        return { state: stages[stageIndex].kind, generation };
      } catch (error) {
        await stopStaged();
        generation++;
        if (error?.code === 'challenge_blocked') return { state: 'human_challenge', generation };
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      } finally {
        stagedBusy = false;
      }
    },

    async advanceLoginStage(approval, value) {
      if (!stages || stagedBusy || stageStopped || stageIndex >= stages.length) {
        throw new BridgeBrowserTargetingError('command_forbidden');
      }
      const stage = stages[stageIndex];
      if (observedStage?.generation !== generation || observedStage.document !== documentGeneration
        || approval?.generation !== generation || approval?.stage !== stage.kind
        || Object.keys(approval).length !== 2 || typeof value !== 'string'
        || value.length < 1 || value.length > 256 || /[\u0000-\u001f\u007f]/.test(value)) {
        throw new BridgeBrowserTargetingError('invalid_request');
      }
      stagedBusy = true;
      const document = documentGeneration;
      observedStage = null;
      generation++;
      try {
        await assertPinnedStage(page, origin, stage);
        if (document !== documentGeneration) throw new BridgeBrowserTargetingError('target_kind_mismatch');
        await page.locator(nameSelector(stage.field, stage.kind === 'password')).fill(value);
        await assertPinnedStage(page, origin, stage);
        if (document !== documentGeneration) throw new BridgeBrowserTargetingError('target_kind_mismatch');
        const next = stages[stageIndex + 1]?.page ?? successUrl;
        await submitPinnedNavigation(
          stage.action, next, stage.label, document,
          new URLSearchParams([[stage.field, value]]).toString(),
        );
        const observedUrl = page.url();
        assertSameOrigin(observedUrl, origin);
        if (parseLoginPageFacts(await page.content(), observedUrl).challenge !== 'none') {
          await stopStaged();
          return { state: 'human_challenge', generation };
        }
        if (observedUrl !== next || document === documentGeneration) throw new BridgeBrowserTargetingError('target_kind_mismatch');
        if (stages[stageIndex + 1]) await assertPinnedStage(page, origin, stages[stageIndex + 1]);
        stageIndex++;
        return { state: stages[stageIndex]?.kind ?? 'landed', generation };
      } catch (error) {
        await stopStaged();
        if (error?.code === 'challenge_blocked') return { state: 'human_challenge', generation };
        if (error instanceof BridgeBrowserTargetingError) throw error;
        throw new BridgeBrowserTargetingError('adapter_failed');
      } finally {
        stagedBusy = false;
      }
    },

    /**
     * @param {string} absoluteUrl
     */
    async goto(absoluteUrl) {
      if (stages && (stageStopped || stageIndex !== stages.length)) {
        throw new BridgeBrowserTargetingError('command_forbidden');
      }
      try {
        const target = new URL(absoluteUrl);
        assertSameOrigin(target.href, origin);
        if (!readUrls.has(target.href) || target.href === loginUrl || target.href === stages?.[1].page) {
          throw new BridgeBrowserTargetingError('path_denied');
        }
        await page.goto(target.href, { waitUntil: 'domcontentloaded' });
        const url = page.url();
        assertSameOrigin(url, origin);
        if (url !== target.href) throw new BridgeBrowserTargetingError('path_denied');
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
      if (stages && (stageStopped || stageIndex !== stages.length)) {
        throw new BridgeBrowserTargetingError('view_denied');
      }
      try {
        const url = page.url();
        assertSameOrigin(url, origin);
        if (await passwordFieldsOccupied(page)) {
          throw new BridgeBrowserTargetingError('password_entry_active');
        }
        const html = await page.content();
        const login = url === loginUrl;
        if (login) checkLoginView(html);
        else if (url === successUrl && readUrls.has(url)) readHomeView(html);
        else throw new BridgeBrowserTargetingError('view_denied');
        const region = page.locator(login ? 'section[data-bridge-view="login"]' : 'section[data-bridge-view="home"]');
        const mask = region.locator('span[data-bridge-mask]');
        if (await region.count() !== 1 || await mask.count() !== 1 || !await mask.isVisible() ||
            page.url() !== url || await passwordFieldsOccupied(page)) {
          throw new BridgeBrowserTargetingError('view_denied');
        }
        // Never render page pixels outside this small fixture region. Unknown
        // DOM, extra content and missing masks are fail-closed, even on /home.
        const raw = await region.screenshot({
          type: 'png',
          mask: [mask],
          // Hiding the caret mutates style attributes on inputs outside the
          // approved region. The region itself contains no editable controls.
          caret: 'initial',
          animations: 'disabled',
          timeout: 3000,
        });
        if (page.url() !== url || await page.content() !== html || await passwordFieldsOccupied(page)) {
          throw new BridgeBrowserTargetingError('view_denied');
        }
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
      if (stages) throw new BridgeBrowserTargetingError('command_forbidden');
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
  if (!['chromium', 'firefox', 'webkit'].includes(requested)) {
    throw new BridgeBrowserTargetingError('invalid_request');
  }
  const type = playwright[requested];
  if (!type || typeof type.launch !== 'function') {
    throw new BridgeBrowserTargetingError('playwright_absent');
  }
  return type;
}

async function passwordFieldsOccupied(page) {
  const loc = page.locator('input[type="password"]');
  if (typeof loc.evaluateAll === 'function') {
    return await loc.evaluateAll((els) => els.some((el) => el.value !== '')) !== false;
  }
  if (typeof loc.inputValue === 'function') {
    const value = await loc.inputValue();
    return typeof value === 'string' && value.length > 0;
  }
  throw new BridgeBrowserTargetingError('view_denied');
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

function parseStage(config, kind, localPath) {
  if (!config || Object.keys(config).length !== 4
    || typeof config.field !== 'string' || typeof config.label !== 'string'
    || !/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(config.field)
    || !/^[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}$/.test(config.label)
    || typeof config.page !== 'string' || typeof config.action !== 'string') {
    throw new BridgeBrowserTargetingError('invalid_request');
  }
  return Object.freeze({
    kind, field: config.field, label: config.label,
    page: localPath(config.page), action: localPath(config.action),
  });
}

async function assertPinnedStage(page, origin, stage) {
  const pageUrl = page.url();
  assertSameOrigin(pageUrl, origin);
  if (pageUrl !== stage.page) throw new BridgeBrowserTargetingError('target_kind_mismatch');
  const html = await page.content();
  if (page.url() !== pageUrl) throw new BridgeBrowserTargetingError('origin_mismatch');
  const facts = parseLoginPageFacts(html, pageUrl);
  if (facts.challenge !== 'none') throw new BridgeBrowserTargetingError('challenge_blocked');
  if (facts.form_action !== stage.action || (html.match(/<form\b/gi) || []).length !== 1
    || !/<form\b[^>]*\smethod="post"/i.test(html)
    || (html.match(/<input\b/gi) || []).length !== 1
    || (html.match(/<button\b/gi) || []).length !== 1
    || /<(?:base|select|textarea|iframe|script|object|embed|meta)\b|\s(?:form\w*|target|disabled|hidden|readonly)\b/i.test(html)) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  const fields = facts.fields.filter((field) => !field.hidden);
  const buttons = facts.buttons.filter((button) => button.type === 'submit');
  if (fields.length !== 1 || fields[0].name !== stage.field || fields[0].type !== stage.kind
    || buttons.length !== 1 || buttons[0].label !== stage.label) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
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
    || !/<form\b[^>]*\smethod="post"/i.test(html)
    || /<(?:base|select|textarea|iframe|script|object|embed|meta)\b|\s(?:form\w*|target|disabled|hidden|readonly)\b/i.test(html)
    || (html.match(/<input\b/gi) || []).length !== 2 + submit.hiddenNames.length
    || (html.match(/<button\b/gi) || []).length !== 1
    || !facts.buttons.some((button) => button.type === 'submit' && button.label === submit.submitLabel)
    || submit.hiddenNames.some((name) => !facts.fields.some((f) => f.name === name && f.hidden))) {
    throw new BridgeBrowserTargetingError('target_kind_mismatch');
  }
  const username = facts.fields.filter((field) => field.name === submit.usernameField);
  const password = facts.fields.filter((field) => field.name === submit.passwordField);
  if (username.length !== 1 || username[0].hidden || !['email', 'text'].includes(username[0].type)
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
