#!/usr/bin/env node
// Native installations only. SDK packages are obtained directly by the operator.
// npm never runs in an existing node_modules tree. Removal only considers an
// unchanged tree created by this command.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const modules = path.join(root, 'node_modules');
const receipt = '.bridge-sdk-receipt.json';
const digest = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function snapshot(dir, prefix = '', files = []) {
  if (!fs.lstatSync(dir).isDirectory()) throw new Error('sdk_path_invalid');
  for (const name of fs.readdirSync(dir).sort()) {
    const file = path.join(dir, name);
    if (!prefix && name === receipt) continue;
    const rel = prefix + name;
    const stat = fs.lstatSync(file);
    if (stat.isDirectory()) {
      snapshot(file, rel + '/', files);
      files.push([rel, 'dir']);
    } else if (stat.isFile() && stat.nlink === 1) {
      files.push([rel, digest(file)]);
    } else {
      throw new Error('sdk_path_invalid');
    }
  }
  return files;
}

function verify() {
  const files = snapshot(modules);
  const marker = path.join(modules, receipt);
  if (!fs.lstatSync(marker).isFile()) throw new Error('sdk_not_managed');
  const record = JSON.parse(fs.readFileSync(marker, 'utf8'));
  if (!files.length || JSON.stringify(record.files) !== JSON.stringify(files)) throw new Error('sdk_modified');
  return { files, lock: record.lock };
}

function install(offline) {
  const lock = digest(path.join(root, 'package-lock.json'));
  if (fs.existsSync(modules)) {
    if (verify().lock !== lock) throw new Error('sdk_upgrade_requires_remove');
    return;
  }
  const stage = fs.mkdtempSync(path.join(root, '.bridge-install-'));
  try {
    for (const name of ['package-lock.json', 'package.json']) {
      fs.copyFileSync(path.join(root, name), path.join(stage, name));
    }
    const args = ['ci', '--omit=dev', '--ignore-scripts', '--no-fund', '--no-audit'];
    if (offline) args.push('--offline');
    const windows = process.platform === 'win32';
    execFileSync(windows ? path.join(process.env.SystemRoot, 'System32', 'cmd.exe') : 'npm',
      windows ? ['/d', '/c', 'npm.cmd', ...args] : args,
      { cwd: stage, windowsHide: true, timeout: 120000, stdio: 'ignore' });
    const target = path.join(stage, 'node_modules');
    const load = createRequire(path.join(stage, 'package.json'));
    const resolved = load.resolve('@bitwarden/sdk-napi');
    if (!resolved.startsWith(target + path.sep)) throw new Error('sdk_missing');
    // A child owns the native handle. Windows can rename the directory on exit.
    execFileSync(process.execPath, ['-e',
      "if(typeof require('@bitwarden/sdk-napi').BitwardenClient!=='function') process.exit(1)"],
    { cwd: stage, timeout: 15000, windowsHide: true, stdio: 'ignore' });
    const files = snapshot(target);
    fs.writeFileSync(path.join(target, receipt), JSON.stringify({ lock, files }), { flag: 'wx' });
    fs.renameSync(target, modules);
  } finally {
    fs.rmSync(stage, { recursive: true, force: true });
  }
}

function remove() {
  if (!fs.existsSync(modules)) return;
  const { files } = verify();
  for (const [file, hash] of files) {
    const full = path.join(modules, file);
    if (hash === 'dir') fs.rmdirSync(full);
    else fs.unlinkSync(full);
  }
  fs.unlinkSync(path.join(modules, receipt));
  fs.rmdirSync(modules);
}

try {
  if (!fs.lstatSync(path.join(root, '.bridge-native')).isFile()) throw new Error('not_installed');
  const args = process.argv.slice(2).join(' ');
  if (args === '--install' || args === '--install --offline') install(args.endsWith('--offline'));
  else if (args === '--remove') remove();
  else throw new Error('invalid_operation');
  console.log(JSON.stringify({ ok: true, sdk_installed: fs.existsSync(modules) }));
} catch {
  console.error(JSON.stringify({ ok: false, code: 'sdk_installation_rejected' }));
  process.exitCode = 1;
}
