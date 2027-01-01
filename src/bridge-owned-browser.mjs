import { browserContracts } from './action-catalog.mjs';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import { validateBasicCredentials } from './basic-credentials.js';
import { PASSWORD_PLACEHOLDER, USERNAME_PLACEHOLDER } from './constants.js';
import { createFetchPageAdapter } from './bridge-browser-fake-adapter.mjs';
import {
  ALLOWED_AGENT_OPS,
  AGENT_ERROR_CODES,
  BridgeBrowserTargetingError,
  authorizeTargetSelection,
  assertInjectSafe,
  denyAgentOp,
  enumerateAgentCandidates,
  FORBIDDEN_AGENT_OPS,
  parseTargetSelection,
} from './bridge-browser-targeting.mjs';
import { validatePolicy } from './policy.js';
import { readHomeView } from './bridge-browser-view.mjs';

export class BridgeOwnedBrowserError extends Error {
  /** @param {string} code */
  constructor(code) {
    super(`Bridge-owned browser rejected: ${code}`);
    this.name = 'BridgeOwnedBrowserError';
    this.code = code;
  }
}

export const MAX_BRIDGE_OWNED_BROWSERS = 1;
const ADAPTER_CLOSE_TIMEOUT_MS = 5000;

async function closeAdapter(adapter) {
  let timer;
  const closing = Promise.resolve().then(() => adapter.close());
  closing.catch(() => {}); // Late close rejections after timeout stay value-free.
  try {
    await Promise.race([
      closing,
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new BridgeOwnedBrowserError('adapter_failed')), ADAPTER_CLOSE_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** @type {number} */
let activeSessions = 0;

/**
 * Start a Bridge-owned browser session for v5 browser_form_login.
 * The agent can snapshot candidates and select indices. Only this process
 * injects credentials. Cookies never leave the adapter jar.
 *
 * @param {{
 *   policy: unknown,
 *   credentials: import('./basic-credentials.js').BasicCredentials,
 *   adapter?: ReturnType<typeof createFetchPageAdapter>,
 *   driver?: 'fetch' | 'playwright',
 *   stagedLogin?: boolean,
 *   playwright?: object,
 *   browser?: 'chromium' | 'firefox' | 'webkit',
 *   headless?: boolean,
 *   log?: (entry: {level:string,message:string,meta?:object}) => void,
 * }} options
 */
export async function startBridgeOwnedBrowser(options) {
  if (activeSessions >= MAX_BRIDGE_OWNED_BROWSERS) {
    throw new BridgeOwnedBrowserError('concurrent_session_forbidden');
  }

  let policy;
  try {
    policy = validatePolicy(options.policy);
  } catch {
    throw new BridgeOwnedBrowserError('invalid_policy');
  }
  if (policy.credential_class !== 'browser_form_login' || policy.version !== 5) {
    throw new BridgeOwnedBrowserError('wrong_broker');
  }
  if (policy.username_value !== USERNAME_PLACEHOLDER ||
      policy.password_value !== PASSWORD_PLACEHOLDER) {
    throw new BridgeOwnedBrowserError('invalid_policy');
  }

  let credentials;
  try {
    credentials = validateBasicCredentials(options.credentials);
  } catch {
    throw new BridgeOwnedBrowserError('invalid_credentials');
  }

  const driver = options.driver ?? 'fetch';
  const staged = options.stagedLogin === true;
  if ((options.stagedLogin !== undefined && typeof options.stagedLogin !== 'boolean') ||
      policy.allowed_paths.includes(policy.login_path) ||
      policy.allowed_paths.includes(policy.form_action) ||
      (staged && (driver !== 'playwright' || policy.hidden_fields.length ||
        policy.allowed_paths.includes('/password') || policy.login_path === '/password' ||
        policy.form_action === '/password'))) {
    throw new BridgeOwnedBrowserError('invalid_policy');
  }
  if (driver !== 'fetch' && driver !== 'playwright') {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  if (driver === 'fetch' && options.headless === false) {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  const headless = driver === 'fetch' ? true : options.headless !== false;

  // Reserve before the first await: concurrent launches must not both pass
  // the admission check while Playwright is starting.
  activeSessions += 1;
  let adapter = options.adapter;
  try {
    if (!adapter) {
      if (driver === 'playwright') {
        const { createPlaywrightPageAdapter } = await import('./bridge-browser-playwright-adapter.mjs');
        adapter = await createPlaywrightPageAdapter({
          origin: policy.login_origin,
          loginPath: policy.login_path,
          formAction: policy.form_action,
          successPath: policy.success_path,
          allowedPaths: policy.allowed_paths,
          stagedLogin: staged ? {
            email: { page: policy.login_path, action: policy.form_action, field: policy.username_field, label: 'Next' },
            password: { page: '/password', action: '/password', field: policy.password_field, label: 'Login' },
          } : undefined,
          playwright: options.playwright,
          headless,
          browser: options.browser,
        });
      } else {
        adapter = createFetchPageAdapter({
          origin: policy.login_origin,
          loginPath: policy.login_path,
          successPath: policy.success_path,
          formAction: policy.form_action,
          allowedPaths: policy.allowed_paths,
        });
      }
    }
  } catch (error) {
    activeSessions = Math.max(0, activeSessions - 1);
    if (error instanceof BridgeBrowserTargetingError) {
      throw new BridgeOwnedBrowserError(error.code);
    }
    throw new BridgeOwnedBrowserError('playwright_launch_failed');
  }

  /** @type {Set<string>} */
  const sensitive = buildCredentialSensitiveVariants(credentials);
  const logs = [];
  const rawLog = options.log ?? ((entry) => { logs.push(entry); });
  const log = (entry) => {
    rawLog({
      level: entry.level,
      message: redact(entry.message, sensitive),
      ...(entry.meta ? { meta: redact(entry.meta, sensitive) } : {}),
    });
  };

  const sessionId = randomBytes(32).toString('hex');
  const createdAt = Date.now();
  let lastUsedAt = createdAt;
  let closed = false;
  let closing;
  let loggedIn = false;
  let passwordEntryActive = false;
  let generation = 0;
  let step = staged ? 'email' : 'single';
  /** @type {null | { generation: number, origin: string, candidates: readonly object[], form_action: string }} */
  let lastSnapshot = null;
  /** @type {null | ReturnType<typeof authorizeTargetSelection>} */
  let authorized = null;

  const bindUrl = new URL(policy.bind);
  let opTail = Promise.resolve();
  const server = http.createServer((req, res) => {
    // A request made during entry must fail even though queued work normally
    // runs only after the current operation finishes.
    if (req.url === '/screenshot' && passwordEntryActive) {
      writeFixed(res, 403, 'password_entry_active');
      return;
    }
    opTail = opTail.then(
      () => handleAgentRequest(req, res, ctx),
      () => handleAgentRequest(req, res, ctx),
    );
  });
  const ctx = {
      policy,
      credentials,
      adapter,
      sensitive,
      sessionId,
      createdAt,
      getLastUsed: () => lastUsedAt,
      touch: () => { lastUsedAt = Date.now(); },
      log,
      isClosed: () => closed,
      getLoggedIn: () => loggedIn,
      staged,
      getStep: () => step,
      setStep: (next) => { step = next; },
      driver,
      headless,
      isPasswordEntryActive: () => passwordEntryActive,
      setPasswordEntryActive: (value) => { passwordEntryActive = value === true; },
      setLoggedIn: (value) => { loggedIn = value; },
      getGeneration: () => generation,
      bumpGeneration: () => {
        generation += 1;
        lastSnapshot = null;
        authorized = null;
        return generation;
      },
      getLastSnapshot: () => lastSnapshot,
      setLastSnapshot: (snap) => { lastSnapshot = snap; },
      getAuthorized: () => authorized,
      setAuthorized: (value) => { authorized = value; },
  };

  try {
    await listenHttp(server, bindUrl);
  } catch {
    closed = true;
    activeSessions = Math.max(0, activeSessions - 1);
    try { await closeAdapter(adapter); } catch { /* Keep the bind error value-free. */ }
    throw new BridgeOwnedBrowserError('bind_failed');
  }

  const address = server.address();
  if (address === null || typeof address === 'string') {
    closed = true;
    activeSessions = Math.max(0, activeSessions - 1);
    try { await closeAdapter(adapter); } catch { /* Keep the bind error value-free. */ }
    await closeHttp(server);
    throw new BridgeOwnedBrowserError('bind_failed');
  }

  const baseUrl = `http://${bindUrl.hostname}:${address.port}`;
  log({ level: 'info', message: 'bridge-owned browser listening', meta: { bind: baseUrl } });

  return {
    session_id: sessionId,
    get logged_in() {
      return loggedIn;
    },
    origin_bound: true,
    agent_cdp_absent: true,
    cookie_export_forbidden: true,
    screenshot_password_entry_forbidden: true,
    driver,
    headless,
    authorization_ready: false,
    helper_vault_free: true,
    agent_secret_visible: false,
    baseUrl,
    logs,
    async close() {
      if (closing) return closing;
      closed = true;
      closing = (async () => {
        try {
          await closeAdapter(adapter);
        } catch {
          throw new BridgeOwnedBrowserError('adapter_failed');
        } finally {
          await closeHttp(server);
          sensitive.clear();
          activeSessions = Math.max(0, activeSessions - 1);
        }
      })();
      return closing;
    },
  };
}

async function handleAgentRequest(req, res, ctx) {
  const { policy, sensitive, sessionId, createdAt, getLastUsed, touch, log, isClosed } = ctx;
  if (isClosed()) {
    writeFixed(res, 503, 'session_closed');
    return;
  }
  const now = Date.now();
  if (now - createdAt > policy.session_ttl_ms || now - getLastUsed() > policy.idle_ttl_ms) {
    writeFixed(res, 401, 'session_expired');
    return;
  }
  touch();

  const op = opFromPath(req.method ?? '', req.url ?? '/');
  const deny = denyAgentOp(op);
  if (deny) {
    writeFixed(res, 403, deny);
    return;
  }

  try {
    if (op === 'status' && req.method === 'GET') {
      writeJson(res, sensitive, {
        ok: true,
        logged_in: ctx.getLoggedIn(),
        step: ctx.getStep(),
        remaining_ms: Math.max(0, policy.session_ttl_ms - (now - createdAt)),
        origin_bound: true,
        agent_cdp_absent: true,
        cookie_export_forbidden: true,
        screenshot_password_entry_forbidden: true,
        screenshot_unsupported: ctx.driver === 'fetch',
        driver: ctx.driver,
        headless: ctx.headless,
        authorization_ready: false,
        helper_vault_free: true,
        agent_secret_visible: false,
        session_id: sessionId,
        allowed_ops: ALLOWED_AGENT_OPS,
      });
      return;
    }

    if (op === 'contract' && req.method === 'GET') {
      writeJson(res, sensitive, {
        ok: true,
        allowed_ops: ALLOWED_AGENT_OPS,
        contracts: browserContracts(ALLOWED_AGENT_OPS, ctx.policy, ctx.staged, ctx.driver === 'playwright'),
        target_mode: 'loopback_simulation',
        forbidden_ops: FORBIDDEN_AGENT_OPS,
        allowed_paths: ctx.policy.allowed_paths,
        login_path: ctx.policy.login_path,
        success_path: ctx.policy.success_path,
        error_codes: AGENT_ERROR_CODES,
        login_mode: ctx.staged ? 'staged' : 'single',
        inject_login_body: ctx.staged ? ['generation'] : ['empty', 'generation'],
        select_fields: ctx.staged ? ['generation', 'field_index', 'submit_index'] :
          ['generation', 'username_index', 'password_index', 'submit_index'],
        read_paths: [policy.success_path],
        read_fields: ['state'],
        screenshot_scope: 'masked_fixture_region',
        cookie_export_forbidden: true,
        screenshot_password_entry_forbidden: true,
        screenshot_unsupported: ctx.driver === 'fetch',
        screenshot_media_type: 'image/png',
        screenshot_json_pixels_absent: true,
        driver: ctx.driver,
        headless: ctx.headless,
        agent_cdp_absent: true,
        authorization_ready: false,
        helper_vault_free: true,
      });
      return;
    }

    if (ctx.getStep() === 'stopped') throw new BridgeOwnedBrowserError('session_closed');

    if (op === 'snapshot' && req.method === 'GET') {
      await handleSnapshot(res, ctx);
      return;
    }

    if (op === 'select_targets' && req.method === 'POST') {
      await handleSelect(req, res, ctx);
      return;
    }

    if (op === 'inject_login' && req.method === 'POST') {
      await handleInject(req, res, ctx);
      return;
    }

    if (op === 'goto' && req.method === 'POST') {
      await handleGoto(req, res, ctx);
      return;
    }

    if (op === 'read' && req.method === 'POST') {
      await handleRead(req, res, ctx);
      return;
    }

    if (op === 'screenshot' && req.method === 'GET') {
      await handleScreenshot(res, ctx);
      return;
    }

    writeFixed(res, 404, 'not_found');
  } catch (error) {
    const code = error instanceof BridgeBrowserTargetingError ||
      error instanceof BridgeOwnedBrowserError
      ? error.code
      : 'adapter_failed';
    log({ level: 'error', message: 'bridge-owned browser op failed' });
    writeFixed(res, statusFor(code), code);
  }
}

async function handleSnapshot(res, ctx) {
  const { adapter, sensitive, bumpGeneration, setLastSnapshot, getLoggedIn, policy } = ctx;
  const generation = bumpGeneration();
  if (ctx.staged && !getLoggedIn()) {
    try {
      const observed = await adapter.inspectLoginStage();
      if (observed.state === 'human_challenge') throw new BridgeOwnedBrowserError('challenge_blocked');
      if (observed.state !== ctx.getStep()) throw new BridgeOwnedBrowserError('target_kind_mismatch');
      const email = observed.state === 'email';
      setLastSnapshot({ generation, observed });
      writeJson(res, sensitive, {
        ok: true, logged_in: false, generation, step: observed.state,
        candidates: [
          { index: 0, kind: email ? 'username' : 'password' },
          { index: 1, kind: 'submit' },
        ],
      });
      return;
    } catch (error) {
      ctx.setStep('stopped');
      throw error;
    }
  }
  const page = await adapter.snapshotPage();
  await adapter.absorbCookiesInto(sensitive);
  if (page.facts.challenge !== 'none') {
    const code = page.facts.challenge === 'mfa' ? 'mfa_required' : 'captcha_required';
    throw new BridgeOwnedBrowserError(code);
  }
  const candidates = getLoggedIn() ? [] : enumerateAgentCandidates(page.facts);
  setLastSnapshot({
    generation,
    origin: page.facts.origin,
    candidates,
    form_action: page.facts.form_action,
  });
  const payload = {
    ok: true,
    logged_in: getLoggedIn(),
    generation,
    origin: page.facts.origin,
    path: page.facts.path,
    challenge: page.facts.challenge,
    candidates,
    title: page.facts.path === policy.success_path ? 'home' : '',
  };
  if (getLoggedIn() && page.facts.path !== policy.success_path &&
      !policy.allowed_paths.includes(page.facts.path)) {
    throw new BridgeOwnedBrowserError('path_denied');
  }
  writeJson(res, sensitive, payload);
}

async function handleSelect(req, res, ctx) {
  const raw = await readJsonObject(req);
  const snapshot = ctx.getLastSnapshot();
  if (ctx.getLoggedIn()) throw new BridgeOwnedBrowserError('already_logged_in');
  if (ctx.staged) {
    ctx.setAuthorized(null);
    if (Object.keys(raw).sort().join(',') !== 'field_index,generation,submit_index') {
      throw new BridgeOwnedBrowserError('extra_field_forbidden');
    }
    if (!snapshot || raw.generation !== snapshot.generation) throw new BridgeOwnedBrowserError('stale_generation');
    if (raw.field_index !== 0 || raw.submit_index !== 1) throw new BridgeOwnedBrowserError('target_kind_mismatch');
    ctx.setAuthorized({ generation: snapshot.observed.generation, stage: snapshot.observed.state });
    writeJson(res, ctx.sensitive, { ok: true, selected: true, step: ctx.getStep(), generation: raw.generation });
    return;
  }
  const selection = parseTargetSelection(raw);
  if (snapshot === null) {
    throw new BridgeOwnedBrowserError('stale_generation');
  }
  const authorized = authorizeTargetSelection(snapshot, selection, ctx.policy);
  ctx.setAuthorized(authorized);
  writeJson(res, ctx.sensitive, {
    ok: true,
    selected: true,
    generation: selection.generation,
    username_kind: authorized.username.kind,
    password_kind: authorized.password.kind,
    submit_kind: authorized.submit.kind,
  });
}

async function handleInject(req, res, ctx) {
  const raw = await readJsonObject(req);
  const keys = Object.keys(raw);
  if (keys.length > 1 || (keys.length === 1 && keys[0] !== 'generation')) {
    throw new BridgeOwnedBrowserError('extra_field_forbidden');
  }
  if (ctx.getLoggedIn()) {
    throw new BridgeOwnedBrowserError('already_logged_in');
  }
  const authorized = ctx.getAuthorized();
  const snapshot = ctx.getLastSnapshot();
  if (authorized === null || snapshot === null) {
    throw new BridgeOwnedBrowserError('inject_before_select');
  }
  if ((keys.length === 1 || ctx.staged) && raw.generation !== snapshot.generation) {
    throw new BridgeOwnedBrowserError('stale_generation');
  }

  ctx.setPasswordEntryActive(true);
  ctx.bumpGeneration();
  try {
    if (ctx.staged) {
      const value = authorized.stage === 'email' ? ctx.credentials.username : ctx.credentials.password;
      const next = await ctx.adapter.advanceLoginStage(authorized, value);
      if (next.state === 'human_challenge') throw new BridgeOwnedBrowserError('challenge_blocked');
      await ctx.adapter.absorbCookiesInto(ctx.sensitive);
      if (authorized.stage === 'email' && next.state === 'password') {
        ctx.setStep('password');
        writeJson(res, ctx.sensitive, { ok: true, logged_in: false, step: 'password' });
        return;
      }
      if (authorized.stage !== 'password' || next.state !== 'landed') {
        throw new BridgeOwnedBrowserError('target_kind_mismatch');
      }
      await confirmLogin(ctx, await ctx.adapter.snapshotPage());
      writeJson(res, ctx.sensitive, { ok: true, logged_in: true, step: 'complete' });
      return;
    }
    const live = await ctx.adapter.snapshotPage();
    assertInjectSafe(live.facts, authorized, ctx.policy);
    if (live.facts.challenge !== 'none') {
      const code = live.facts.challenge === 'mfa' ? 'mfa_required' : 'captcha_required';
      throw new BridgeOwnedBrowserError(code);
    }

    const submitted = await ctx.adapter.submitLogin({
      formAction: live.facts.form_action,
      usernameField: authorized.username.name,
      passwordField: authorized.password.name,
      username: ctx.credentials.username,
      password: ctx.credentials.password,
      hiddenNames: [...ctx.policy.hidden_fields],
      maxRedirectHops: ctx.policy.max_redirect_hops,
      submitLabel: authorized.submit.name,
    });
    await ctx.adapter.absorbCookiesInto(ctx.sensitive);
    await confirmLogin(ctx, submitted);
    writeJson(res, ctx.sensitive, {
      ok: true,
      logged_in: true,
      origin_bound: true,
      cookie_export_forbidden: true,
      agent_secret_visible: false,
    });
  } catch (error) {
    if (ctx.staged) {
      ctx.setStep('stopped');
      await closeAdapter(ctx.adapter).catch(() => {});
    } else if (typeof ctx.adapter.resetLoginPage === 'function') {
      await ctx.adapter.resetLoginPage().catch(() => {});
    }
    throw error;
  } finally {
    ctx.setPasswordEntryActive(false);
  }
}

async function confirmLogin(ctx, page) {
  const expected = new URL(ctx.policy.success_path, ctx.policy.login_origin);
  if (new URL(page.url).origin !== expected.origin) throw new BridgeOwnedBrowserError('origin_mismatch');
  if (page.url !== expected.href) throw new BridgeOwnedBrowserError('success_path_mismatch');
  if (page.facts.challenge !== 'none') throw new BridgeOwnedBrowserError('challenge_blocked');
  readHomeView(page.html);
  if (!(await ctx.adapter.cookieNames()).includes('fake_session')) throw new BridgeOwnedBrowserError('login_failed');
  ctx.setLoggedIn(true);
  ctx.setStep('complete');
}

async function handleRead(req, res, ctx) {
  const raw = await readJsonObject(req);
  if (Object.keys(raw).length !== 1 || typeof raw.path !== 'string') {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  if (!ctx.getLoggedIn()) throw new BridgeOwnedBrowserError('not_logged_in');
  if (raw.path !== ctx.policy.success_path || !ctx.policy.allowed_paths.includes(raw.path)) {
    throw new BridgeOwnedBrowserError('path_denied');
  }
  const target = new URL(raw.path, ctx.policy.login_origin).href;
  const page = await ctx.adapter.goto(target);
  await ctx.adapter.absorbCookiesInto(ctx.sensitive);
  ctx.bumpGeneration();
  if (page.url !== target || page.facts.challenge !== 'none') throw new BridgeOwnedBrowserError('view_denied');
  writeJson(res, ctx.sensitive, { ok: true, ...readHomeView(page.html) });
}

async function handleGoto(req, res, ctx) {
  const raw = await readJsonObject(req);
  const keys = Object.keys(raw);
  if (keys.length !== 1 || keys[0] !== 'path' || typeof raw.path !== 'string') {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  if (!ctx.getLoggedIn()) {
    throw new BridgeOwnedBrowserError('not_logged_in');
  }
  if (!ctx.policy.allowed_paths.includes(raw.path)) {
    throw new BridgeOwnedBrowserError('path_denied');
  }
  const target = new URL(raw.path, `${ctx.policy.login_origin}/`).href;
  const page = await ctx.adapter.goto(target);
  await ctx.adapter.absorbCookiesInto(ctx.sensitive);
  ctx.bumpGeneration();
  if (page.url !== target || page.facts.challenge !== 'none') throw new BridgeOwnedBrowserError('view_denied');
  writeJson(res, ctx.sensitive, {
    ok: true,
    logged_in: true,
    path: page.facts.path,
    title: raw.path === ctx.policy.success_path ? 'home' : '',
  });
}

async function handleScreenshot(res, ctx) {
  if (ctx.isPasswordEntryActive()) {
    throw new BridgeOwnedBrowserError('password_entry_active');
  }
  if (typeof ctx.adapter.screenshotPage !== 'function') {
    throw new BridgeOwnedBrowserError('screenshot_unsupported');
  }
  if (typeof ctx.adapter.passwordFieldsOccupied === 'function' &&
      await ctx.adapter.passwordFieldsOccupied()) {
    throw new BridgeOwnedBrowserError('password_entry_active');
  }
  if (ctx.driver !== 'playwright') throw new BridgeOwnedBrowserError('screenshot_unsupported');
  const expected = new URL(ctx.getLoggedIn() ? ctx.policy.success_path : ctx.policy.login_path, ctx.policy.login_origin);
  if ((ctx.staged && !ctx.getLoggedIn()) || ctx.adapter.currentUrl() !== expected.href) {
    throw new BridgeOwnedBrowserError('view_denied');
  }
  const png = await ctx.adapter.screenshotPage();
  if (!Buffer.isBuffer(png)) {
    throw new BridgeOwnedBrowserError('adapter_failed');
  }
  if (ctx.adapter.currentUrl() !== expected.href) throw new BridgeOwnedBrowserError('view_denied');
  writePng(res, ctx.sensitive, png, {
    loggedIn: ctx.getLoggedIn(),
    path: expected.pathname,
  });
}

function opFromPath(method, pathname) {
  if (method === 'GET' && pathname === '/status') return 'status';
  if (method === 'GET' && pathname === '/contract') return 'contract';
  if (method === 'GET' && pathname === '/snapshot') return 'snapshot';
  if (method === 'GET' && pathname === '/screenshot') return 'screenshot';
  if (method === 'POST' && pathname === '/select_targets') return 'select_targets';
  if (method === 'POST' && pathname === '/inject_login') return 'inject_login';
  if (method === 'POST' && pathname === '/goto') return 'goto';
  if (method === 'POST' && pathname === '/read') return 'read';
  if (pathname.length > 1) return pathname.slice(1);
  return 'unknown';
}

function statusFor(code) {
  if (code === 'session_expired' || code === 'not_logged_in') return 401;
  if (
    code === 'command_forbidden' ||
    code === 'session_material_forbidden' ||
    code === 'path_denied' ||
    code === 'view_denied' ||
    code === 'session_closed' ||
    code === 'already_logged_in' ||
    code === 'password_entry_active'
  ) {
    return 403;
  }
  if (code === 'mfa_required' || code === 'captcha_required' || code === 'challenge_blocked') {
    return 403;
  }
  if (code === 'success_path_mismatch' || code === 'login_failed') return 401;
  return 400;
}

async function readJsonObject(req) {
  const raw = await readBody(req, 4096);
  if (raw === '') return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new BridgeOwnedBrowserError('invalid_request');
  }
  return parsed;
}

function writeJson(res, sensitive, payload) {
  const body = JSON.stringify(payload);
  if (containsSensitive(body, sensitive)) {
    writeFixed(res, 502, 'sensitive_response_blocked');
    return;
  }
  if (/"set-cookie"/i.test(body) || /cookie=/i.test(body)) {
    writeFixed(res, 502, 'sensitive_response_blocked');
    return;
  }
  res.writeHead(200, { 'content-type': 'application/json; charset=utf-8' });
  res.end(body);
}

const SAFE_SCREENSHOT_PATH = /^\/[A-Za-z0-9/_.-]{0,127}$/;

/**
 * @param {import('node:http').ServerResponse} res
 * @param {Set<string>} sensitive
 * @param {Buffer} png
 * @param {{ loggedIn: boolean, path: string }} meta
 */
function writePng(res, sensitive, png, meta) {
  const utf8 = png.toString('utf8');
  const latin1 = png.toString('latin1');
  const b64 = png.toString('base64');
  if (
    containsSensitive(utf8, sensitive) ||
    containsSensitive(latin1, sensitive) ||
    containsSensitive(b64, sensitive)
  ) {
    writeFixed(res, 502, 'sensitive_response_blocked');
    return;
  }
  if (!SAFE_SCREENSHOT_PATH.test(meta.path)) {
    writeFixed(res, 502, 'adapter_failed');
    return;
  }
  res.writeHead(200, {
    'content-type': 'image/png',
    'content-length': String(png.length),
    'cache-control': 'no-store',
    'x-bridge-logged-in': meta.loggedIn ? 'true' : 'false',
    'x-bridge-path': meta.path,
  });
  res.end(png);
}

function writeFixed(res, status, code) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({ error: code }));
}

function buildCredentialSensitiveVariants(credentials) {
  const set = new Set();
  for (const value of [
    credentials.username,
    credentials.password,
    `${credentials.username}:${credentials.password}`,
  ]) {
    for (const variant of [
      value,
      encodeURIComponent(value),
      encodeURIComponent(value).replace(/%20/g, '+'),
      Buffer.from(value, 'utf8').toString('base64'),
      Buffer.from(value, 'utf8').toString('base64url'),
    ]) {
      if (variant.length >= 8) set.add(variant);
    }
  }
  return set;
}

function containsSensitive(text, sensitive) {
  for (const variant of sensitive) {
    if (variant.length >= 8 && text.includes(variant)) return true;
  }
  return false;
}

function redact(value, sensitive) {
  if (typeof value === 'string') {
    let out = value;
    for (const variant of sensitive) {
      if (variant.length >= 8) out = out.split(variant).join('[REDACTED]');
    }
    return out;
  }
  if (Array.isArray(value)) return value.map((item) => redact(item, sensitive));
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = redact(v, sensitive);
    return out;
  }
  return value;
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new BridgeOwnedBrowserError('invalid_request'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function listenHttp(server, bindUrl) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(Number(bindUrl.port), bindUrl.hostname, () => {
      server.off('error', reject);
      resolve(undefined);
    });
  });
}

function closeHttp(server) {
  return new Promise((resolve) => {
    server.close(() => resolve(undefined));
  });
}
