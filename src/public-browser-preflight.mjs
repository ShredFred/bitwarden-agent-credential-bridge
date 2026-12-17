/** Pure preflight only. No browser, network, secret resolver, or live readiness. */
export function inspectPublicBrowserPreflight(policy, request) {
  const deny = (code) => ({ allowed: false, code, authorization_ready: false });
  if (policy?.enabled !== true) return deny('disabled');

  const keys = (value, names) => value && typeof value === 'object'
    && !Array.isArray(value) && Object.keys(value).length === names.length
    && names.every((name) => Object.hasOwn(value, name));
  const canonicalPath = (value) => typeof value === 'string' && value.length <= 256
    && /^\/(?:[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*\/?)?$/.test(value);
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
  return { allowed: true, code: 'preflight_match_only', authorization_ready: false };
}
