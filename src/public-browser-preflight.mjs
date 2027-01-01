import { validateLiveBrowserFormLoginPolicy } from './policy.js';
import { buildBrowserFormLoginLiveGate } from './browser-form-login-live-gate.mjs';

const canonicalPath = (value) => typeof value === 'string' && value.length <= 256
  && /^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\/?)?$/.test(value);

/** Pure preflight only. No browser, network, secret resolver, or live readiness. */
export function inspectPublicBrowserPreflight(policy, request) {
  const deny = (code) => ({ allowed: false, code, authorization_ready: false });
  if (policy?.enabled !== true) return deny('disabled');

  const keys = (value, names) => value && typeof value === 'object'
    && !Array.isArray(value) && Object.keys(value).length === names.length
    && names.every((name) => Object.hasOwn(value, name));
  let origin;
  try {
    origin = new URL(policy.origin);
  } catch {
    return deny('invalid_policy');
  }
  if (!keys(policy, ['enabled', 'origin', 'readPaths'])
    || typeof policy.origin !== 'string' || policy.origin !== origin.origin
    || origin.protocol !== 'https:' || origin.port || origin.username || origin.password
    || !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(origin.hostname)
    || !/[a-z]/.test(origin.hostname.split('.').at(-1))
    || !Array.isArray(policy.readPaths) || policy.readPaths.length < 1
    || policy.readPaths.length > 32
    || !Array.from(policy.readPaths).every((path) => canonicalPath(path))
    || new Set(policy.readPaths).size !== policy.readPaths.length) return deny('invalid_policy');
  if (!keys(request, ['url', 'method', 'redirected'])
    || request.method !== 'GET' || request.redirected !== false
    || typeof request.url !== 'string' || request.url.length > 512) return deny('unsupported_request');

  let url;
  try {
    url = new URL(request.url);
  } catch {
    return deny('unsupported_request');
  }
  if (url.origin !== origin.origin) return deny('origin_mismatch');
  if (!canonicalPath(url.pathname) || request.url !== origin.origin + url.pathname
    || !policy.readPaths.includes(url.pathname)) return deny('path_not_allowed');
  return { matched: true, allowed: false, code: 'preflight_match_only', authorization_ready: false };
}

const REQUIRED_CHECKS = Object.freeze([
  'dns_and_network_boundary', 'redirect_and_subresource_containment',
  'form_binding', 'challenge_stop', 'read_scope', 'exposure_tests',
]);

// Input is local JSON. These are declarations for an operator's checklist.
// Neither the input nor a complete report may be used as live evidence.
export function assessPublicBrowserProfile(profile) {
  const report = {
    code: 'invalid_profile', offline_complete: false, allowed: false,
    authorization_ready: false, live_test_executed: false,
    missing: [...REQUIRED_CHECKS],
  };
  if (!profile || Object.keys(profile).sort().join(',') !== 'checks,enabled,policy,request') return report;
  const { policy, request, checks, enabled } = profile;
  if (!checks || typeof checks !== 'object' || Array.isArray(checks) ||
      Object.entries(checks).some(([key, checked]) => !REQUIRED_CHECKS.includes(key) || typeof checked !== 'boolean')) {
    return report;
  }
  const match = inspectPublicBrowserPreflight({
    enabled, origin: policy?.login_origin, readPaths: policy?.allowed_paths,
  }, request);
  if (!match.matched) return { ...report, code: match.code };
  try {
    // Reuse the versioned schema and hostname validation. No branded object
    // leaves this stack frame or reaches a browser or resolver.
    const gate = buildBrowserFormLoginLiveGate(new URL(policy.login_origin).hostname);
    const parsed = validateLiveBrowserFormLoginPolicy(policy, gate);
    if (parsed.replay_method !== 'GET' || parsed.replay_path !== new URL(request.url).pathname ||
        ![parsed.form_action, parsed.login_path].every((p) => canonicalPath(p) && !parsed.allowed_paths.includes(p))) {
      return { ...report, code: 'invalid_policy' };
    }
  } catch {
    return { ...report, code: 'invalid_policy' };
  }
  const missing = REQUIRED_CHECKS.filter((key) => checks[key] !== true);
  return {
    ...report, missing, offline_complete: !missing.length,
    code: missing.length ? 'evidence_missing' : 'offline_checklist_only',
  };
}
