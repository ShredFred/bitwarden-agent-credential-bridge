import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = file => readFileSync(new URL('../' + file, import.meta.url), 'utf8');
test('Windows release requires an annotated tag, tested Windows package and a matching digest', () => {
  const flow = read('.github/workflows/windows-installer-release.yml');
  assert.match(flow, /tags: \['v\*'\]/);
  assert.match(flow, /git cat-file -t/);
  assert.match(flow, /git merge-base --is-ancestor HEAD origin\/main/);
  assert.match(flow, /needs: \[validate, reviewed-tests, build, smoke\]/);
  assert.doesNotMatch(flow, /self-hosted|BRIDGE_INSTALLER_IDENTITY/);
  let prev = -1;
  for (const step of ['native-package.mjs check','native-package.mjs build','native-package.mjs smoke',
    'native-package.mjs windows-manifest','subject-checksums:', 'sha256sum --strict -c', 'gh release create']) {
    assert.ok(flow.indexOf(step) > prev, step);
    prev = flow.indexOf(step);
  }
  assert.match(flow, /--verify-tag --draft --prerelease/);
  assert.ok(read('docs/experimental-release.md').includes(JSON.parse(read('package.json')).version));
});

test('hosted Unix runners require a real different-UID action round trip', () => {
  const ci = read('.github/workflows/ci.yml');
  assert.match(ci,/distinct-user:[\s\S]*ubuntu-24.04, macos-latest[\s\S]*prove-action-boundary.mjs --hosted/);
});

test('the foreground launchers and the CI endurance run share a bounded V8 profile', () => {
  const limits = '--max-old-space-size=96 --max-semi-space-size=4';
  const scripts = JSON.parse(read('package.json')).scripts;
  for (const name of ['bench:bridge', 'start:operational', 'start:operational:sm']) {
    assert.ok(scripts[name].startsWith('node ' + limits + ' scripts/'));
  }
  assert.ok(read('scripts/start-windows-contained-demo.ps1').includes(limits));
  assert.ok(read('installer/windows/launchers/Start Bridge.cmd').includes(limits));
  assert.ok(read('.github/workflows/ci.yml').includes('npm run bench:bridge -- 500 --max-growth-mib=64'));
});
