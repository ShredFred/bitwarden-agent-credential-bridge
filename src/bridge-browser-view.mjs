import { BridgeBrowserTargetingError } from './bridge-browser-targeting.mjs';

// One versioned view owned by the synthetic fixture. Never render an
// arbitrary selector, HTML fragment, URL parameter, title, or string value.
export const LOGIN_VIEW =
  '<section data-bridge-view="login"><h1>Sign in</h1><span data-bridge-mask="">Account</span></section>';
export const HOME_VIEW =
  '<section data-bridge-view="home"><h1>home</h1><output>ready</output><span data-bridge-mask="">Account</span></section>';

export function readHomeView(html) {
  const body = documentBody(html);
  if (body === HOME_VIEW) return { state: 'ready' };
  if (body === HOME_VIEW.replace('>ready<', '>busy<')) return { state: 'busy' };
  throw new BridgeBrowserTargetingError('view_denied');
}

function documentBody(html) {
  if (typeof html !== 'string' || html.length > 8192) return null;
  return /^(?:<!doctype html>)?<html>(?:<head><\/head>)?<body>(.*)<\/body><\/html>$/i.exec(html)?.[1];
}

export function checkLoginView(html) {
  const body = documentBody(html);
  if (!body?.startsWith(LOGIN_VIEW) ||
      !/^<form method="POST" action="\/[\w/-]+"><input name="[\w-]+"><input name="[\w-]+" type="password">(?:<input type="hidden" name="[\w-]+" value="[\w-]+">){0,16}<button type="submit">login<\/button><\/form>$/.test(body.slice(LOGIN_VIEW.length))) {
    throw new BridgeBrowserTargetingError('view_denied');
  }
}
