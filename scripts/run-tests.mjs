#!/usr/bin/env node
/**
 * Cross-platform unit-test entrypoint for CI and local `npm test`.
 * Avoids shell glob differences between Windows and Unix runners.
 */
import { spawn } from 'node:child_process';
import process from 'node:process';
import { discoverTests } from './test-inventory.mjs';

const mode = process.argv[2] ?? '--all';
if (process.argv.length > 3 || !['--all', '--browser'].includes(mode)) {
  throw new Error('invalid_test_mode');
}
const { all, browser } = await discoverTests('test');
const files = mode === '--browser' ? browser : all;
const env = { ...process.env };
if (mode === '--browser') {
  env.BRIDGE_REQUIRED_BROWSER ||= 'chromium';
  if (!['chromium', 'firefox', 'webkit'].includes(env.BRIDGE_REQUIRED_BROWSER)) {
    throw new Error('invalid_required_browser');
  }
  // Fail even if the integration cases are accidentally changed to skip.
  const playwright = await import('playwright');
  const probe = await playwright[env.BRIDGE_REQUIRED_BROWSER].launch({ headless: true });
  await probe.close();
}
console.log(`Test group ${mode.slice(2)}: ${files.length} files`);

const child = spawn(
  process.execPath,
  ['--test', '--test-concurrency=1', ...files],
  { stdio: 'inherit', windowsHide: true, env },
);

child.on('exit', (code, signal) => {
  if (signal) {
    process.exit(1);
  }
  process.exit(code ?? 1);
});
