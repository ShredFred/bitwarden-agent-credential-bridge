import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { discoverTests } from '../scripts/test-inventory.mjs';
import { checkVersion, checkedPackage, distribution, releaseEvidence, stage, verifyNativeSmoke, writeManifest } from '../scripts/native-package.mjs';

const read = file => fs.readFileSync(file, 'utf8');
const parse = file => JSON.parse(read(file));
const manifest = parse('package.json');
const lock = parse('package-lock.json');
const commit = 'a'.repeat(40);
function temporary(t) {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'bridge-delivery-'));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  return temp;
}

describe('portable test selection', () => {
  it('runs the same inventory locally and in CI including browser and platform tests', async () => {
    assert.equal(manifest.scripts.test, manifest.scripts['test:ci']);
    const { all, browser } = await discoverTests('test');
    for (const name of ['sm-secret-entry-form', 'macos-secret-visibility', 'platform-delivery']) {
      assert.ok(all.includes(path.join('test', name + '.test.js')));
    }
    assert.ok(browser.every(name => all.includes(name)));
    assert.ok(browser.some(name => name.endsWith('bridge-owned-browser-playwright.test.js')));
  });
  it('accepts new conventional tests recursively and rejects unassigned files', async (t) => {
    const dir = temporary(t);
    fs.mkdirSync(path.join(dir, 'sub'));
    fs.writeFileSync(path.join(dir, 'bridge-owned-browser-playwright.test.js'), '');
    fs.writeFileSync(path.join(dir, 'sub', 'new.test.mjs'), '');
    assert.equal((await discoverTests(dir)).all.length, 2);
    fs.writeFileSync(path.join(dir, 'sub', 'forgotten.spec.js'), '');
    await assert.rejects(discoverTests(dir), /unassigned_test_file/);
  });
  it('refuses invalid engines even without an optional browser installation', () => {
    const probe = spawnSync(process.execPath, ['scripts/run-tests.mjs', '--browser'], {
      env: { ...process.env, BRIDGE_REQUIRED_BROWSER: 'invalid' }, encoding: 'utf8', windowsHide: true,
    });
    assert.notEqual(probe.status, 0);
    assert.match(probe.stderr, /invalid_required_browser/);
  });
  it('keeps test, native package and required-browser jobs on the review path', () => {
    const ci = read('.github/workflows/ci.yml');
    for (const token of ['main, develop', 'ubuntu-24.04', 'windows-latest', 'macos-latest',
      '20, 22, 24, 26', 'chromium, firefox, webkit', 'npm run test:browser',
      'npm run test:ci', 'native-package.mjs smoke', 'BRIDGE_REQUIRED_BROWSER']) {
      assert.ok(ci.includes(token), token);
    }
    assert.match(ci, /path: dist\/installer\/\*\.tested\.json/);
    for (const driver of ['installer/windows/smoke.ps1', 'installer/unix-smoke.sh']) {
      const script = read(driver);
      for (const marker of ['bw-sm call service_status', 'token_store_absent', 'authorization_ready',
        'bridge-native:checked:', 'bridge-native:removed']) assert.ok(script.includes(marker), marker);
    }
    assert.match(ci, /playwright@\d+\.\d+\.\d+/);
    const release = read('.github/workflows/reviewed-native-release.yml');
    assert.match(release, /needs: \[validate, reviewed-tests, build, smoke\]/);
    assert.match(release, /BRIDGE_SDK_RELEASE_APPROVED_COMMIT/);
    assert.match(release, /subject-checksums: dist\/installer\/SHA256SUMS/);
    assert.ok(release.indexOf('sha256sum --strict -c SHA256SUMS') < release.indexOf('gh release create'));
  });
});

describe('native packaging and release verification', () => {
  it('requires exact package, lock, and tag versions', () => {
    const v = manifest.version;
    assert.equal(checkVersion(manifest, lock, 'v' + v), v);
    assert.throws(() => checkVersion(manifest, lock, v), /version_mismatch/);
    assert.throws(() => checkVersion(manifest, { ...lock, version: '0.0.0' }, 'v' + v), /version_mismatch/);
    assert.throws(() => distribution('linux', 'arm64', v), /unsupported_package_platform/);
    assert.throws(() => distribution('linux', 'x64', '../bad'), /invalid_version/);
  });

  it('stages Windows, macOS and Linux payloads with detached CLI and no SDK binaries', (t) => {
    const dir = temporary(t);
    for (const [platform, arch] of [['win32', 'x64'], ['darwin', 'arm64'], ['linux', 'x64']]) {
      const target = path.join(dir, platform);
      const app = stage(target, platform, arch, manifest.version);
      assert.throws(() => stage(target, platform, arch, manifest.version), /stage_exists/);
      for (const rel of ['.git', 'node_modules', '.agent-broker', '.env']) {
        assert.equal(fs.existsSync(path.join(app, rel)), false, rel);
      }
      for (const rel of ['package-lock.json', 'scripts/installed-sdk.mjs', 'bin/bw-sm.mjs', 'scripts/run-sm-wizard.mjs']) {
        assert.equal(fs.existsSync(path.join(app, rel)), true, rel);
      }
      const result = JSON.parse(execFileSync(process.execPath, [path.join(app, 'bin/bw-sm.mjs'), 'presets'],
        { cwd: dir, windowsHide: true, encoding: 'utf8' }));
      assert.equal(result.ok, true);
      assert.equal(result.agent_secret_visible, false);
      const call = JSON.parse(execFileSync(process.execPath, [path.join(app, 'bin/bw-sm.mjs'), 'call', 'service_status'],
        { cwd: dir, windowsHide: true, encoding: 'utf8', timeout: 15000 }));
      assert.deepEqual(call, { ok: true, value: { ok: true, service: 'fake-sample-api', target_mode: 'simulation' } });
      if (platform === 'win32') {
        assert.match(read(path.join(app, 'bw-sm.cmd')), /bin\\bw-sm.mjs/);
        assert.doesNotMatch(read(path.join(app, 'installer/windows/launchers/Start Bridge.cmd')), /--i-approve/);
      } else if (platform === 'darwin') {
        assert.ok(fs.existsSync(path.join(app, 'uninstall')));
        assert.match(read(path.join(app, 'bin/bw-sm')), /\/Library\/AgentCredentialBridge\/bin\/bw-sm.mjs/);
      } else {
        assert.match(read(path.join(target, 'DEBIAN/control')), /Architecture: amd64/);
        assert.match(read(path.join(target, 'usr/bin/bw-sm')), /\/usr\/lib\/agent-credential-bridge/);
      }
    }
  });

  it('rejects SDK removal from an unrecognized tree', (t) => {
    const dir = temporary(t);
    const app = stage(path.join(dir, 'unknown'), 'win32', 'x64', '0.0.0');
    fs.mkdirSync(path.join(app, 'node_modules'));
    const foreign = path.join(app, 'node_modules', 'foreign');
    fs.writeFileSync(foreign, 'keep');
    const child = spawnSync(process.execPath, ['scripts/installed-sdk.mjs', '--remove'], {
      cwd: app, windowsHide: true, encoding: 'utf8',
    });
    assert.notEqual(child.status, 0);
    assert.equal(read(foreign), 'keep');
  });

  it('requires ordered native evidence for both installs and teardown', () => {
    const { version } = manifest;
    const steps = ['checked:0.0.0', 'checked:' + version, 'removed'];
    const output = events => 'installer progress\r\n' + events.map(step => 'bridge-native:' + step).join('\r\n');
    assert.deepEqual(verifyNativeSmoke(output(steps), version), steps);
    for (const bad of [[], steps.slice(1), steps.slice(0, 2), [...steps].reverse(), [...steps, 'removed']]) {
      assert.throws(() => verifyNativeSmoke(output(bad), version), /incomplete_native_smoke/);
    }
    assert.throws(() => verifyNativeSmoke(output(steps), '0.0.0'), /incomplete_native_smoke/);
  });

  it('verifies the upgrade fixture and candidate independently before installation', t => {
    const dir = temporary(t);
    const digest = data => createHash('sha256').update(data).digest('hex');
    for (const version of ['0.0.0', manifest.version]) {
      const file = path.join(dir, distribution('linux', 'x64', version).file);
      fs.writeFileSync(file, version);
      assert.throws(() => checkedPackage(file));
      fs.writeFileSync(file + '.before', digest(version));
      assert.equal(checkedPackage(file), digest(version));
      fs.appendFileSync(file, 'changed');
      assert.throws(() => checkedPackage(file), /package_changed/);
    }
  });

  it('rejects missing evidence, unsigned macOS, commit mismatch and changes after smoke', (t) => {
    const dir = temporary(t);
    const matrix = [['darwin', 'arm64']];
    const { version } = manifest;
    const { file } = distribution('darwin', 'arm64', version);
    const artifact = path.join(dir, file);
    const check = () => releaseEvidence(dir, version, commit, matrix);
    assert.throws(check);
    fs.writeFileSync(artifact, 'package');
    const sha256 = createHash('sha256').update('package').digest('hex');
    const save = patch => fs.writeFileSync(artifact + '.tested.json',
      JSON.stringify({ file, sha256, version, commit, smoke: 'passed', signed: true,
        platform: 'darwin', arch: 'arm64', fixture_sha256: 'c'.repeat(64),
        lifecycle: ['checked:0.0.0', 'checked:' + version, 'removed'], ...patch }));
    for (const invalid of [{ signed: false }, { commit: 'b'.repeat(40) }, { smoke: 'failed' },
      { platform: 'linux' }, { arch: 'x64' }, { lifecycle: [] }, { fixture_sha256: sha256 }, { fixture_sha256: ['a'.repeat(64)] },
      { version: '0.0.0' }]) {
      save(invalid);
      assert.throws(check, /release_evidence_mismatch/);
    }
    save({});
    assert.equal(check()[0].sha256, sha256);
    fs.appendFileSync(artifact, 'changed');
    assert.throws(check, /release_evidence_mismatch/);
  });

  it('publishes only the tested Windows file through its dedicated manifest, with no cross-platform fallback', t => {
    const dir = temporary(t);
    const { version } = manifest;
    const { file } = distribution('win32', 'x64', version);
    const artifact = path.join(dir, file);
    const sha256 = createHash('sha256').update('executable').digest('hex');
    const write = command => writeManifest(dir, version, commit, command);
    assert.throws(() => write('windows-manifest'));
    fs.writeFileSync(artifact, 'executable');
    fs.writeFileSync(artifact + '.tested.json', JSON.stringify({
      version, commit, file, sha256, signed: false, platform: 'win32', arch: 'x64', smoke: 'passed',
      fixture_sha256: 'c'.repeat(64), lifecycle: ['checked:0.0.0', 'checked:' + version, 'removed'],
    }));
    assert.throws(() => write('manifest'));
    assert.throws(() => write('invalid'), /invalid_package_command/);
    assert.ok(!fs.existsSync(path.join(dir, 'SHA256SUMS')));
    write('windows-manifest');
    assert.equal(read(path.join(dir, 'SHA256SUMS')), sha256 + '  ' + file + '\n');
    const records = parse(path.join(dir, 'provenance.json')).packages;
    assert.equal(records.length, 1);
    assert.equal(records[0].file, file);
    assert.equal(records[0].signed, false);
    assert.throws(() => write('windows-manifest'), /EEXIST/);
    fs.appendFileSync(artifact, 'changed');
    assert.throws(() => write('windows-manifest'), /release_evidence_mismatch/);
  });

  it('uses a synthetic wizard without returning any token or real authorization', () => {
    const output = execFileSync(process.execPath, ['scripts/run-sm-wizard.mjs', '--self-test'],
      { windowsHide: true, encoding: 'utf8', timeout: 45000 });
    assert.doesNotMatch(output, /fake-.*wizard-self-test/);
    const result = JSON.parse(output);
    assert.equal(result.ok, true);
    assert.equal(result.setup_complete, true);
    assert.equal(result.token_store_absent, true);
    assert.equal(result.authorization_ready, false);
  });
});
