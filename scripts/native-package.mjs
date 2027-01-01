#!/usr/bin/env node
// Native builders use the same tracked application payload. No account data,
// untracked configuration, source checkout or SDK binary goes into the archive.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const dist = path.join(root, 'dist', 'installer');
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const run = (command, args) => execFileSync(command, args, { cwd: root, encoding: 'utf8', windowsHide: true });
const stableVersion = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const identifier = 'org.agentcredentialbridge.cli';
const sha256 = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');
const pkg = read(path.join(root, 'package.json'));

export function checkVersion(manifest, lock, tag) {
  const { version, name } = manifest;
  if (!stableVersion.test(version) || tag !== 'v' + version ||
      lock.version !== version || lock.packages?.['']?.version !== version ||
      lock.name !== name || lock.packages[''].name !== name) throw new Error('version_mismatch');
  return version;
}

export function distribution(platform, arch, version) {
  if (!stableVersion.test(version)) throw new Error('invalid_version');
  if (platform === 'darwin' && ['arm64', 'x64'].includes(arch)) {
    return { file: `agent-credential-bridge-${version}-macos-${arch}.pkg`, home: 'Library/AgentCredentialBridge' };
  }
  if (platform === 'linux' && arch === 'x64') {
    return { file: `agent-credential-bridge_${version}_amd64.deb`, home: 'usr/lib/agent-credential-bridge' };
  }
  if (platform === 'win32' && arch === 'x64') {
    return { file: `BitwardenAgentCredentialBridge-Setup-${version}.exe`, home: 'app' };
  }
  throw new Error('unsupported_package_platform');
}

function put(file, content, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content, { flag: 'wx', mode });
  if (process.platform !== 'win32') fs.chmodSync(file, mode);
}

export function stage(target, platform, arch, version) {
  if (fs.existsSync(target)) throw new Error('stage_exists');
  const { home } = distribution(platform, arch, version);
  const app = path.join(target, home);
  put(path.join(app, '.bridge-native'), version + '\n');
  // Only committed paths. Release CI verifies a clean tree and exact tag first.
  const paths = run('git', ['ls-files', '-z', '--', 'bin', 'src', 'scripts', 'policies',
    'samples', 'docs', 'README.md', 'LICENSE', 'AGENTS.md', 'package.json', 'package-lock.json',
    ...(platform === 'win32' ? ['installer/windows/launchers', 'native/WindowsActionPipe.cs'] : [])]).split('\0').filter(Boolean);
  for (const file of paths) {
    if (!fs.lstatSync(path.join(root, file)).isFile() ||
        /(?:^|\/)(?:\.env(?:\.|$)|node_modules\/|\.agent-broker\/|sm-machine\.allow\.json$|.*\.token$)/i.test(file)) {
      throw new Error('unsafe_package_file');
    }
    const source = path.join(root, file);
    let bytes = fs.readFileSync(source);
    if (version !== pkg.version && ['package.json', 'package-lock.json'].includes(file)) {
      // Only for the previous-version upgrade fixture. Never shipped.
      if (version !== '0.0.0') throw new Error('unexpected_package_version');
      const value = JSON.parse(bytes);
      value.version = version;
      if (value.packages) value.packages[''].version = version;
      bytes = JSON.stringify(value, null, 2);
    }
    put(path.join(app, file), bytes);
  }
  for (const name of ['bin/bw-sm.mjs', 'scripts/run-sm-wizard.mjs', 'samples/operational/sm-secret-entry-presets.json']) {
    if (!fs.existsSync(path.join(app, name))) throw new Error('missing_payload_file');
  }
  checkVersion(read(path.join(app, 'package.json')), read(path.join(app, 'package-lock.json')), 'v' + version);
  if (platform === 'win32') {
    put(path.join(app, 'bw-sm.cmd'), fs.readFileSync(path.join(root, 'installer/windows/bw-sm.cmd')));
  } else {
    const launcher = platform === 'darwin' ? home + '/bin/bw-sm' : 'usr/bin/bw-sm';
    put(path.join(target, launcher), '#!/bin/sh\nexec node "/' + home + '/bin/bw-sm.mjs" "$@"\n', 0o755);
    if (platform === 'darwin') {
      put(path.join(target, 'private/etc/paths.d/agent-credential-bridge'), '/' + home + '/bin\n');
      put(path.join(app, 'uninstall'), fs.readFileSync(path.join(root, 'installer/macos/uninstall.sh')), 0o755);
    } else {
      put(path.join(target, 'DEBIAN/control'), [
        'Package: agent-credential-bridge', 'Version: ' + version, 'Architecture: amd64',
        'Maintainer: Agent Credential Bridge Maintainers <maintainers@example.invalid>',
        'Recommends: nodejs (>= 20)', 'Section: utils', 'Priority: optional',
        'Description: Policy-bound local credential bridge for coding agents', '',
      ].join('\n'));
    }
  }
  return app;
}

// The shell driver emits these markers only after it has verified each
// installed application from a fresh directory, and after complete removal.
const smokeSteps = version => ['checked:0.0.0', 'checked:' + version, 'removed'];
export function verifyNativeSmoke(output, version) {
  const events = output.split(/\r?\n/).filter(line => line.startsWith('bridge-native:'))
    .map(line => line.slice('bridge-native:'.length));
  if (version === '0.0.0' || !stableVersion.test(version) ||
      JSON.stringify(events) !== JSON.stringify(smokeSteps(version))) {
    throw new Error('incomplete_native_smoke');
  }
  return events;
}

export function checkedPackage(file) {
  const sidecar = file + '.before';
  if (!fs.lstatSync(file).isFile() || !fs.statSync(file).size || !fs.lstatSync(sidecar).isFile()) {
    throw new Error('package_changed');
  }
  const digest = sha256(file);
  if (fs.readFileSync(sidecar, 'utf8') !== digest) throw new Error('package_changed');
  return digest;
}

function build(version, signed) {
  const { platform, arch } = process;
  const { file } = distribution(platform, arch, version);
  const output = path.join(dist, file);
  if (fs.existsSync(output)) throw new Error('package_already_exists');
  const target = path.join(root, 'dist', 'stage-' + version);
  const app = stage(target, platform, arch, version);
  fs.mkdirSync(dist, { recursive: true });
  if (platform === 'win32') {
    const compiler = path.join(process.env['ProgramFiles(x86)'], 'Inno Setup 6', 'ISCC.exe');
    run(compiler, ['/Qp', '/DMyAppVersion=' + version, '/DPayload=' + app, 'installer/windows/bridge-sm.iss']);
  } else if (platform === 'linux') {
    run('dpkg-deb', ['--root-owner-group', '--build', target, output]);
    if (run('dpkg-deb', ['-f', output, 'Version']).trim() !== version) throw new Error('deb_version_mismatch');
  } else {
    const identity = process.env.BRIDGE_INSTALLER_IDENTITY;
    if (signed && !/^Developer ID Installer: .+ \([A-Z0-9]{10}\)$/.test(identity ?? '')) {
      throw new Error('mac_installer_identity_required');
    }
    run('/usr/bin/pkgbuild', ['--root', target, '--identifier', identifier, '--version', version,
      '--ownership', 'recommended', '--install-location', '/',
      ...(signed ? ['--sign', identity, '--timestamp'] : []), output]);
    if (signed) {
      const details = run('/usr/sbin/pkgutil', ['--check-signature', output]);
      if (!details.includes(identity)) throw new Error('mac_installer_identity_mismatch');
    }
  }
  if (!fs.statSync(output).size) throw new Error('empty_package');
  return output;
}

export function releaseEvidence(directory, version, commit, matrix) {
  if (!/^[a-f0-9]{40}$/.test(commit)) throw new Error('invalid_commit');
  const packages = [];
  for (const [platform, arch] of matrix) {
    const { file } = distribution(platform, arch, version);
    const artifact = path.join(directory, file);
    const receipt = artifact + '.tested.json';
    if (!fs.lstatSync(receipt).isFile()) throw new Error('release_evidence_mismatch');
    const report = read(receipt);
    if (!fs.lstatSync(artifact).isFile() || !fs.statSync(artifact).size ||
        report.platform !== platform || report.arch !== arch ||
        typeof report.fixture_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(report.fixture_sha256) ||
        report.fixture_sha256 === report.sha256 ||
        JSON.stringify(report.lifecycle) !== JSON.stringify(smokeSteps(version)) ||
        report.version !== version || report.file !== file || report.commit !== commit ||
        report.sha256 !== sha256(artifact) || report.smoke !== 'passed' ||
        report.signed !== (platform === 'darwin')) throw new Error('release_evidence_mismatch');
    packages.push({ file, sha256: report.sha256, version, commit, platform, arch,
      fixture_sha256: report.fixture_sha256, lifecycle: smokeSteps(version), smoke: 'passed', signed: report.signed });
  }
  return packages;
}

export function writeManifest(directory, version, commit, command) {
  // Both publication channels verify exact evidence. The separately
  // dispatched multi-platform job cannot fall back to a partial manifest.
  if (!['windows-manifest', 'manifest'].includes(command)) throw new Error('invalid_package_command');
  const matrix = [['win32', 'x64']];
  if (command === 'manifest') matrix.push(['linux', 'x64'], ['darwin', 'arm64']);
  const records = releaseEvidence(directory, version, commit, matrix);
  put(path.join(directory, 'SHA256SUMS'), records.map(r => r.sha256 + '  ' + r.file + '\n').join(''));
  put(path.join(directory, 'provenance.json'), JSON.stringify({ version, commit, packages: records }, null, 2) + '\n');
}

function main() {
  const command = process.argv[2];
  const version = checkVersion(pkg, read(path.join(root, 'package-lock.json')),
    process.env.BRIDGE_RELEASE_TAG ?? 'v' + pkg.version);
  const commit = run('git', ['rev-parse', 'HEAD']).trim();
  const release = process.env.BRIDGE_RELEASE_TAG !== undefined;
  if (release && (process.env.GITHUB_SHA !== commit || run('git', ['status', '--porcelain', '--untracked-files=no']).trim())) {
    throw new Error('release_source_mismatch');
  }
  if (command === 'check') return;
  if (command === 'build') {
    if (version === '0.0.0') throw new Error('reserved_test_version');
    const fixture = build('0.0.0', false);
    put(fixture + '.before', sha256(fixture));
    const file = build(version, release);
    put(file + '.before', sha256(file));
    console.log(path.basename(file));
  } else if (command === 'smoke') {
    // These scripts install packages only on disposable hosted CI runners.
    if (process.env.GITHUB_ACTIONS !== 'true' || process.env.RUNNER_ENVIRONMENT !== 'github-hosted') {
      throw new Error('disposable_ci_runner_required');
    }
    const platform = process.platform;
    const { file } = distribution(platform, process.arch, version);
    const artifact = path.join(dist, file);
    const digest = checkedPackage(artifact);
    if (platform === 'darwin' && release) {
      const signature = run('/usr/sbin/pkgutil', ['--check-signature', artifact]);
      const identity = process.env.BRIDGE_INSTALLER_IDENTITY;
      if (!identity || !signature.includes(identity)) throw new Error('mac_installer_identity_mismatch');
    }
    const previous = path.join(dist, distribution(platform, process.arch, '0.0.0').file);
    const fixtureDigest = checkedPackage(previous);
    if (fixtureDigest === digest) throw new Error('identical_upgrade_fixture');
    const output = platform === 'win32'
      ? run('pwsh', ['-NoProfile', '-NonInteractive', '-File', 'installer/windows/smoke.ps1', previous, artifact, version])
      : run('/bin/bash', ['installer/unix-smoke.sh', previous, artifact, version]);
    const lifecycle = verifyNativeSmoke(output, version);
    if (checkedPackage(artifact) !== digest || checkedPackage(previous) !== fixtureDigest) throw new Error('package_changed');
    put(artifact + '.tested.json', JSON.stringify({
      version, commit, file, platform, arch: process.arch, lifecycle, fixture_sha256: fixtureDigest,
      sha256: digest, smoke: 'passed', signed: platform === 'darwin' && release,
    }) + '\n');
  } else if (release && ['manifest', 'windows-manifest'].includes(command)) {
    writeManifest(dist, version, commit, command);
  } else {
    throw new Error('invalid_package_command');
  }
}

if (path.resolve(process.argv[1] ?? '') === fileURLToPath(import.meta.url)) main();
