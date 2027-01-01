import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { lstatSync, realpathSync, openSync, readSync, closeSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const src = path.dirname(fileURLToPath(import.meta.url));
const root = path.dirname(src);
const sdk = path.join(root, 'node_modules', '@bitwarden', 'sdk-napi');
export const worker = path.join(src, 'sm-sdk-worker.mjs');

// SDK 1.0.0, SHA-256 of executable files and manifests extracted from the
// npm tarballs after checking their SHA-512 integrity against package-lock.
const packages = {
  'win32-x64': ['win32-x64-msvc', 'ac92593a6b2a568e8446e01e1b2f812df481c537fbc4d9edd67156b539f4e7c0',
    '4f43098f16271326235b5b715155392ddadeb0bc7a660242a3da3523dffbf482'],
  'linux-x64': ['linux-x64-gnu', '048d3de1a37036d0f02e1ae9918050424d8dde98766975261b7fff4b534c8b8c',
    '4618578e8a3a6e68d5303c8371b99bad1e2ccd13a68a752261657e81aaabab66'],
  'darwin-arm64': ['darwin-arm64', '84ba6b0a6123c05e63f8f2aedab736d491f1be2d114589293fc25c16c84502bd',
    '32dee79f5e75ffcd2ce41ad94c7cbd205ac79a014e80c50cb61cf51d33e70197'],
  'darwin-x64': ['darwin-x64', '6c74b766e326a700a9602f7a1a5fb2e0c3618a25dd355f5105ac6a9bbed6de09',
    '156d6db792a65ac0a3decb5fa0397c67a4ac73d7f5d7b403766e3b8557503988'],
};
const [target, manifestHash, addonHash] = packages[process.platform + '-' + process.arch] ?? [];
const native = sdk + '-' + target;
const binding = path.join(native, 'sdk-napi.' + target + '.node');
const index = path.join(sdk, 'dist/index.js');
const files = [
  [path.join(sdk, 'package.json'), '17ecff615d641e840034b5f6721005e26d5085d92cc16304b755493a7cd05be6'],
  [index, '2b0997f568c4f291bcf407d335338a00521fd463ab70d161078481bb864673ca'],
  [path.join(sdk, 'binding.js'), '7dd3a502877d0e3fc1ebe69494ccee8544e7f55407701b54d0db5d8f0ff27b2f'],
  [path.join(sdk, 'dist/bitwarden_client/index.js'), 'c8b0b0eff9644a5aba5e4c753a9f5c92761448400abe5615ef1ca2c863921f16'],
  [path.join(sdk, 'dist/bitwarden_client/schemas.js'), '111d9198840bc540bc7d5036dc3625199d4692ef8057b60673cd147758e2ef2a'],
  [path.join(native, 'package.json'), manifestHash],
  [binding, addonHash],
];
// The upstream loader performs existsSync before requiring the installed
// addon. These exact paths must stay absent, including dangling links.
const absent = [path.join(sdk, path.basename(binding))];
if (process.platform === 'darwin') absent.push(path.join(sdk, 'sdk-napi.darwin-universal.node'));
const sources = [worker, ...['sm-sdk-policy', 'sm-operation', 'sm-sdk'].map(name => path.join(src, name + '.mjs'))];

function check(ok) {
  if (!ok) throw new Error('sdk_policy_unavailable');
}

export function sdkWorkerArgs() {
  const flags = process.allowedNodeEnvironmentFlags;
  const permission = flags.has('--permission') ? '--permission' : '--experimental-permission';
  check(target && flags.has(permission) && flags.has('--allow-addons') && !/[*,\r\n]/.test(root));
  return [permission, '--allow-addons', '--disable-proto=throw', '--disallow-code-generation-from-strings',
    '--max-old-space-size=96', '--max-semi-space-size=4',
    ...[...sources, ...files.map(([file]) => file), ...absent].map(file => '--allow-fs-read=' + file)];
}

function checkFileHash(file, expected, size, buffer) {
  const digest = createHash('sha256');
  const fd = openSync(file, 'r');
  try {
    let count = 0;
    for (;;) {
      const n = readSync(fd, buffer, 0, buffer.length, null);
      if (n === 0) break;
      count += n;
      check(count <= size);
      digest.update(buffer.subarray(0, n));
    }
    check(count === size && digest.digest('hex') === expected);
  } finally { closeSync(fd); }
}

function checkSdkFiles(parent) {
  const buffer = Buffer.alloc(65536);
  for (const file of absent) check(lstatSync(file, { throwIfNoEntry: false }) === undefined);
  for (const [file, hash] of files) {
    const stat = lstatSync(file);
    check(stat.isFile() && stat.nlink === 1 && stat.size <= 32 * 1024 * 1024);
    if (parent) check(realpathSync.native(file) === file);
    checkFileHash(file, hash, stat.size, buffer);
  }
  const load = createRequire(path.join(sdk, 'binding.js'));
  check(load.resolve('@bitwarden/sdk-napi-' + target) === binding);
  if (process.platform === 'darwin') {
    // Reject a separately installed universal package before upstream probing.
    try { load.resolve('@bitwarden/sdk-napi-darwin-universal'); }
    catch (error) {
      if (error.code === 'MODULE_NOT_FOUND') return;
      // The parent requires a missing package. Newer Node workers can deny
      // the optional manifest probe before checking existence. This is safe
      // only in the restricted child, which never grants that package a read.
      if (!parent && error.code === 'ERR_ACCESS_DENIED' && error.permission === 'FileSystemRead' &&
          process.permission.has('fs.read', error.resource) === false) return;
      throw error;
    }
    check(false);
  }
}

export function hasSecretsManagerSdk() {
  try {
    sdkWorkerArgs();
    for (const file of sources) {
      check(lstatSync(file).isFile() && realpathSync.native(file) === file);
    }
    checkSdkFiles(true);
    return true;
  } catch { return false; }
}

// The same grant list is recomputed by the child. No data or authentication
// travels over IPC before the restricted process has loaded the pinned SDK.
export function loadWorkerSdk() {
  check(process.connected && process.argv.length === 2 && process.argv[1] === worker &&
    JSON.stringify(process.execArgv) === JSON.stringify(sdkWorkerArgs()));
  const has = process.permission?.has;
  check(has && ['fs.read', 'fs.write', 'child', 'worker', 'wasi', 'inspector'].every(scope => !has(scope)));
  check(sources.every(file => has('fs.read', file)));
  check(!has('fs.read', path.join(root, 'package.json')));
  checkSdkFiles(false);
  const load = createRequire(import.meta.url);
  const { BitwardenClient } = load(index);
  check(typeof BitwardenClient === 'function');
  return BitwardenClient;
}

export function workerEnvironment() {
  // libuv supplies Windows defaults for omitted keys. Blank them explicitly.
  const env = { NODE_V8_COVERAGE: '' };
  if (process.platform !== 'win32') return env;
  return { ...env, SystemRoot: process.env.SystemRoot, windir: process.env.SystemRoot,
    HOMEDRIVE: '', HOMEPATH: '', PATH: '', SYSTEMDRIVE: '', TEMP: '',
    USERDOMAIN: '', USERNAME: '', USERPROFILE: '' };
}
