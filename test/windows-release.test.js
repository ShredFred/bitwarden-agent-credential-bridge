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
