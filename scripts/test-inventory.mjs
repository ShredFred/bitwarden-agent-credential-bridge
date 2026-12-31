import { readdir } from 'node:fs/promises';
import path from 'node:path';

// Every new conventional test joins the same all-platform group by default.
// These helpers are compiled or spawned BY tests and must never run on their own.
const fixtures = new Set([
  'helpers/required-browser.mjs',
  'fixtures/macos-code-snapshot-cleanup-failure.mjs',
  'fixtures/macos-launcher-bindings.h',
  'fixtures/macos-lifecycle-package-cleanup-failure.mjs',
  'fixtures/macos-provisioner-runner.h',
  'fixtures/macos-runner-artifacts.h',
]);

export async function discoverTests(root) {
  const all = [];
  const browser = [];
  async function visit(relative = '') {
    for (const entry of await readdir(path.join(root, relative), { withFileTypes: true })) {
      const file = path.posix.join(relative, entry.name);
      if (entry.isDirectory()) {
        await visit(file);
      } else if (entry.isFile() && /\.test\.[cm]?js$/.test(file)) {
        const name = path.join(root, file);
        all.push(name);
        if (/^bridge-(?:owned-)?browser[.-]/.test(entry.name)) browser.push(name);
      } else if (!entry.isFile() || !fixtures.has(file)) {
        throw new Error(`unassigned_test_file: ${file}`);
      }
    }
  }
  await visit();
  if (!all.length || !browser.includes(path.join(root, 'bridge-owned-browser-playwright.test.js'))) {
    throw new Error('incomplete_test_inventory');
  }
  return { all: all.sort(), browser: browser.sort() };
}
