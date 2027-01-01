import { setTimeout as sleep } from 'node:timers/promises';
import { createHash } from 'node:crypto';
import { closeSync, openSync, unlinkSync } from 'node:fs';
import path from 'node:path';

export class SecretsManagerBwsAdapterError extends Error {
  constructor(code, outcome = 'not_written') {
    super(`Secrets Manager adapter rejected: ${code}`);
    this.name = 'SecretsManagerBwsAdapterError';
    this.code = code;
    this.outcome = outcome;
  }
}
export const DEFAULT_BWS_TIMEOUT_MS = 90000;
export function resolveBwsTimeoutMs(env = process.env) {
  const raw = Number(env?.BWS_BRIDGE_BWS_TIMEOUT_MS);
  return Number.isInteger(raw) && raw >= 1000 && raw <= 600000 ? raw : DEFAULT_BWS_TIMEOUT_MS;
}
export function smDeadline(deadlineMs) {
  const ceiling = Date.now() + resolveBwsTimeoutMs();
  if (deadlineMs === undefined) return ceiling;
  if (!Number.isSafeInteger(deadlineMs)) throw new SecretsManagerBwsAdapterError('invalid_deadline');
  return Math.min(ceiling, deadlineMs);
}
export function remainingMs({ deadlineMs, signal }) {
  if (signal?.aborted) throw new SecretsManagerBwsAdapterError('operation_aborted');
  const ms = deadlineMs - Date.now();
  if (!(ms > 0)) throw new SecretsManagerBwsAdapterError('operation_timeout');
  return ms;
}

// Every awaited boundary uses the same absolute deadline. Native SDK calls run
// inside a disposable Bridge process so cancellation can tear down the runtime.
export async function smPhase(context, phase, run) {
  const { timings, signal } = context;
  const start = performance.now();
  let timer, cancel, outcome = 'error';
  try {
    const timeout = remainingMs(context);
    const stop = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new SecretsManagerBwsAdapterError('operation_timeout')), timeout);
      cancel = () => reject(new SecretsManagerBwsAdapterError('operation_aborted'));
      signal?.addEventListener('abort', cancel, { once: true });
    });
    const result = await Promise.race([run(timeout), stop]);
    remainingMs(context);
    outcome = 'ok';
    return result;
  } finally {
    clearTimeout(timer);
    if (cancel) signal?.removeEventListener('abort', cancel);
    if (Array.isArray(timings) && timings.length < 128) {
      timings.push({ phase, ms: Math.round(performance.now() - start), outcome });
    }
  }
}

export function createSmQueue({ concurrency = 2, maxWaiting = 32 } = {}) {
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 8 ||
      !Number.isInteger(maxWaiting) || maxWaiting < 1 || maxWaiting > 128) {
    throw new SecretsManagerBwsAdapterError('invalid_limits');
  }
  const profiles = new Map();
  return async (profile, context, task) => {
    remainingMs(context);
    const lane = profiles.get(profile) ?? { active: 0, pending: [] };
    if (lane.pending.length >= maxWaiting) throw new SecretsManagerBwsAdapterError('queue_full');
    profiles.set(profile, lane);
    let release, granted = false;
    const start = () => {
      lane.active++;
      granted = true;
      release();
    };
    try {
      await smPhase(context, 'queue', () => new Promise(resolve => {
        release = resolve;
        if (lane.active < concurrency) start();
        else lane.pending.push(start);
      }));
      remainingMs(context);
      return await task();
    } finally {
      if (granted) lane.active--;
      else {
        const pos = lane.pending.indexOf(start);
        if (pos >= 0) lane.pending.splice(pos, 1);
      }
      while (lane.pending.length && lane.active < concurrency) lane.pending.shift()();
      if (lane.active === 0) profiles.delete(profile);
    }
  };
}

// A second limit covers independent CLI processes sharing one local config.
// Locks contain no values. Exclusive creation never opens an existing entry.
// After an unclean host shutdown stale locks must be reviewed by the operator.
export async function withSmSlots(allowPath, profile, context, write, task) {
  if (!allowPath) return task();
  const id = createHash('sha256').update(profile).digest('hex').slice(0, 24);
  const base = path.join(path.dirname(allowPath), '.sm-' + id);
  const held = [];
  function acquire(name) {
    try {
      const file = base + name + '.lock';
      const fd = openSync(file, 'wx', 0o600);
      held.push(file);
      closeSync(fd);
      return true;
    } catch (e) {
      if (e.code === 'EEXIST') return false;
      throw new SecretsManagerBwsAdapterError('slot_unavailable');
    }
  }
  try {
    const until = async tryAcquire => {
      for (;;) {
        const ms = remainingMs(context);
        if (tryAcquire()) return;
        try { await sleep(Math.min(ms, 35), undefined, { signal: context.signal }); }
        catch { throw new SecretsManagerBwsAdapterError('operation_aborted'); }
      }
    };
    if (write) await until(() => acquire('-write'));
    await until(() => acquire('-0') || acquire('-1'));
    remainingMs(context);
    return await task();
  } finally {
    for (const file of held.reverse()) {
      try { unlinkSync(file); } catch { /* A missed release blocks reuse, never breaks exclusivity. */ }
    }
  }
}
