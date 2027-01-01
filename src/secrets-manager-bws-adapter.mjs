import { fork } from 'node:child_process';
import { sdkWorkerArgs, worker, workerEnvironment } from './sm-sdk-policy.mjs';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { executeSmRequest, hasSecretsManagerSdk, makeSmRequest } from './sm-sdk.mjs';
import {
  createSmQueue, smDeadline, smPhase, remainingMs, withSmSlots,
  SecretsManagerBwsAdapterError as Failure,
} from './sm-operation.mjs';

export { hasSecretsManagerSdk };
export { SecretsManagerBwsAdapterError, DEFAULT_BWS_TIMEOUT_MS, resolveBwsTimeoutMs } from './sm-operation.mjs';

// Legacy executable discovery is strictly for diagnostic compatibility. No
// credential operation shells out to bws or accepts an executable override.
export const BWS_MISSING_HINT =
  'Install Bitwarden Secrets Manager CLI (bws). Windows default is LocalAppData\\Programs\\Bitwarden\\bws.exe; macOS checks Homebrew, /usr/local/bin/bws, and ~/.local/bin/bws; Linux checks ~/.local/bin/bws, /usr/local/bin/bws, and /usr/bin/bws. PATH is not required if those files exist. authorization_ready is LocalService writer evidence, not this error.';

/** Homebrew Intel + Apple Silicon well-known paths (tests pin these). */
export const MACOS_BWS_CANDIDATES = Object.freeze([
  '/opt/homebrew/bin/bws',
  '/usr/local/bin/bws',
]);

/**
 * @param {{ home?: string }} [options]
 * @returns {string[]}
 */
export function macosBwsCandidatePaths(options = {}) {
  const home = typeof options.home === 'string' && options.home.length > 0
    ? options.home
    : os.homedir();
  return [
    ...MACOS_BWS_CANDIDATES,
    path.posix.join(home, '.local', 'bin', 'bws'),
  ];
}

/** Well-known Linux bws locations (tests pin these). */
export const LINUX_BWS_CANDIDATES = Object.freeze([
  '/usr/local/bin/bws',
  '/usr/bin/bws',
]);

/**
 * @param {{ home?: string }} [options]
 * @returns {string[]}
 */
export function linuxBwsCandidatePaths(options = {}) {
  const home = typeof options.home === 'string' && options.home.length > 0
    ? options.home
    : os.homedir();
  return [
    path.posix.join(home, '.local', 'bin', 'bws'),
    ...LINUX_BWS_CANDIDATES,
  ];
}

/**
 * Prefer an explicit path, then well-known install locations, then PATH
 * lookup via the bare `bws` name. Never returns host usernames or expands
 * LocalAppData into agent-readable error payloads.
 *
 * @param {{
 *   bwsPath?: string,
 *   platform?: NodeJS.Platform,
 *   env?: NodeJS.ProcessEnv,
 *   pathExists?: (filePath: string) => boolean,
 * }} [options]
 * @returns {string}
 */
export function resolveBwsExecutable(options = {}) {
  if (typeof options.bwsPath === 'string' && options.bwsPath.length > 0) {
    return options.bwsPath;
  }
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const exists = typeof options.pathExists === 'function'
    ? options.pathExists
    : defaultBwsPathExists;
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA;
    if (typeof local === 'string' && local.length > 0) {
      const candidate = path.join(local, 'Programs', 'Bitwarden', 'bws.exe');
      if (exists(candidate)) {
        return candidate;
      }
    }
  }
  if (platform === 'darwin') {
    const home = typeof env.HOME === 'string' && env.HOME.length > 0
      ? env.HOME
      : os.homedir();
    for (const candidate of macosBwsCandidatePaths({ home })) {
      if (exists(candidate)) {
        return candidate;
      }
    }
  }
  if (platform === 'linux') {
    const home = typeof env.HOME === 'string' && env.HOME.length > 0
      ? env.HOME
      : os.homedir();
    for (const candidate of linuxBwsCandidatePaths({ home })) {
      if (exists(candidate)) {
        return candidate;
      }
    }
  }
  return 'bws';
}

function defaultBwsPathExists(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch {
    return false;
  }
}

/**
 * Attach a value-free hint when the failure is missing bws, without treating
 * authorization_ready as the primary error code.
 * @param {Record<string, unknown>} payload
 */
export function withBwsDiagnostic(payload) {
  if (payload?.code === 'sdk_unavailable') {
    return { ...payload, sdk_available: false, hint: 'Install the pinned Bitwarden SDK with npm ci on a supported platform.' };
  }
  if (!payload || payload.code !== 'bws_missing') {
    return payload;
  }
  return {
    ...payload,
    hint: typeof payload.hint === 'string' && payload.hint.length > 0
      ? payload.hint
      : BWS_MISSING_HINT,
    bws_available: false,
  };
}

const enqueue = createSmQueue();


async function invokeSdk(request, ctx, write) {
  if (!hasSecretsManagerSdk()) throw new Failure('sdk_unavailable');
  const ms = remainingMs(ctx);
  // Reserve cleanup time, including cancellation of an unresponsive native call.
  const workerContext = { ...ctx, deadlineMs: ctx.deadlineMs - Math.min(250, Math.ceil(ms / 10)) };
  let child, closed, stopping = false, dispatched = false, response;
  try {
    response = await smPhase(workerContext, 'sdk', () => new Promise((resolve, reject) => {
      child = fork(worker, [], {
        windowsHide: true, cwd: path.dirname(worker),
        execArgv: sdkWorkerArgs(),
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
        env: workerEnvironment(),
      });
      const fail = () => reject(new Failure(dispatched ? 'sdk_interrupted' : 'sdk_unavailable'));
      closed = new Promise(done => child.once('close', () => { done(); fail(); }));
      child.on('error', fail);
      child.once('message', ready => {
        if (stopping || ready !== 'bridge-sdk-ready-v1' || !child.connected) return fail();
        try {
          remainingMs(workerContext);
          child.once('message', resolve);
          dispatched = true;
          child.send({ request, deadlineMs: workerContext.deadlineMs }, err => { if (err) fail(); });
        } catch { fail(); }
      });
    }));
    if (!response || !Array.isArray(response.timings) || typeof response.ok !== 'boolean') {
      throw new Failure('sdk_interrupted');
    }
  } catch (e) {
    if (write && dispatched) throw new Failure('write_unconfirmed', 'unknown');
    throw e instanceof Failure ? e : new Failure('sdk_interrupted');
  } finally {
    stopping = true;
    if (child) {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL'); } catch { /* wait for close below */ }
      }
      // Never release the local operation slot before cleanup or its deadline.
      let timer;
      const settled = await Promise.race([closed.then(() => true), new Promise(resolve => {
        timer = setTimeout(() => resolve(false), Math.max(1, Math.min(250, ctx.deadlineMs - Date.now())));
      })]);
      clearTimeout(timer);
      if (!settled) {
        if (write && dispatched) throw new Failure('write_unconfirmed', 'unknown');
        throw new Failure('sdk_interrupted');
      }
    }
  }
  if (Array.isArray(ctx.timings)) {
    ctx.timings.push(...response.timings.slice(0, Math.max(0, 128 - ctx.timings.length)));
  }
  if (!response.ok) throw new Failure(response.code, response.outcome);
  return response.data;
}

async function operation(op, opts) {
  const request = makeSmRequest(op, opts);
  const write = op === 'upsert' || op === 'delete';
  const ctx = { deadlineMs: smDeadline(opts.deadlineMs), signal: opts.signal, timings: opts.timings };
  const id = request.projectIds[0];
  return enqueue(id, ctx, async () => {
    try {
      return await withSmSlots(opts.allowConfig.path, id, ctx, write, () => {
        if (opts.clientFactory === undefined) return invokeSdk(request, ctx, write);
        // Same protocol with an injected, in-memory test client. No subprocess.
        return executeSmRequest(request, ctx, opts.clientFactory);
      });
    } catch (e) {
      if (e instanceof Failure) throw e;
      throw new Failure('sdk_failure', write ? 'unknown' : 'not_written');
    }
  });
}

export async function fetchSecretsManagerSecretValues(options) {
  return new Map(await operation('values', options));
}
export async function fetchSecretsManagerSecretValue(options) {
  const map = await fetchSecretsManagerSecretValues({ ...options, secretKeys: [options.secretKey] });
  return map.get(options.secretKey);
}
export async function inspectSecretsManagerSecrets(options) {
  return new Map(await operation('inspect', options));
}
export async function inspectSecretsManagerSecret(options) {
  const map = await inspectSecretsManagerSecrets({ ...options, secretKeys: [options.secretKey] });
  return map.get(options.secretKey);
}
export const upsertSecretsManagerSecret = options => operation('upsert', options);
export const deleteSecretsManagerSecret = options => operation('delete', options);
export const listSecretsManagerSecretKeys = options => operation('list', options);
export const readSecretsManagerNoteStatus = options => operation('note', options);
export const verifySecretsManagerMachineToken = options => operation('verify', options);
