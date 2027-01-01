import { createLoopbackFetch } from './loopback-http.mjs';
import { readFileSync } from 'node:fs';
import { createActionAccess } from './action-access.mjs';
import { SERVICE_STATUS, checkAction, explainAction, projectActionResult, requireReviewedPolicy } from './action-catalog.mjs';
import { startBroker } from './broker.js';
import { CREDENTIAL_PLACEHOLDER, generateFakeSentinel } from './constants.js';
import { startFakeApi } from './fake-api.js';
import { withUpstream } from './policy.js';

const approved = Object.freeze({
  version: 1, service: 'fake-sample-api', credential_class: 'http_bearer',
  bind: 'http://127.0.0.1:0', upstream: 'http://127.0.0.1:0',
  method: SERVICE_STATUS.method, path: SERVICE_STATUS.path, authorization: CREDENTIAL_PLACEHOLDER,
});
const policyPath = new URL('../policies/sample-fake-service.json', import.meta.url);

async function simulateStatus({ signal, markDispatched, input }, policy) {
  // Start listeners only after the caller, action, input and reviewed policy match.
  const timeout = AbortSignal.timeout(input.max_wait_ms ?? 5000);
  const bounded = AbortSignal.any([signal, timeout]);
  bounded.throwIfAborted();
  const sentinel = generateFakeSentinel();
  const api = await startFakeApi({ sentinel, path: policy.path, method: policy.method });
  let broker;
  try {
    bounded.throwIfAborted();
    broker = await startBroker({
      sentinel, policy: withUpstream(policy, api.baseUrl),
      fetchImpl: createLoopbackFetch(api.baseUrl, { signal: bounded }),
    });
    bounded.throwIfAborted();
    markDispatched();
    const response = await createLoopbackFetch(broker.baseUrl, { signal: bounded })(broker.url);
    if (response.status !== 200) throw new Error('action_failed');
    const body = await response.json();
    return { ok: body?.ok, service: body?.service, target_mode: 'simulation' };
  } finally {
    broker?.server.closeAllConnections();
    api.server.closeAllConnections();
    await Promise.allSettled([broker?.close(), api.close()]);
  }
}

// Session and actor are bound by the caller's trusted adapter, never deserialized.
// The agent runtime deliberately has no reference to the operator-only pilot.
export function createActionRuntime({ session, caller, project, simulate = simulateStatus, candidate = approved }) {
  // Both dry-run and dispatch use a single immutable validated policy snapshot.
  let policy;
  try { policy = Object.freeze(requireReviewedPolicy(approved, candidate)); }
  catch { policy = null; }
  function catalog() {
    if (!policy || !session || session.project !== project || session.profile !== 'simulation') return [];
    try {
      return session.list(caller).includes(SERVICE_STATUS.name) ? [SERVICE_STATUS] : [];
    } catch { return []; }
  }
  return Object.freeze({
    catalog,
    explain: (name, args, version) => policy
      ? explainAction(catalog(), name, args, version)
      : { ok: false, code: 'policy_review_required', decision: 'denied', rule: 'policy.activation' },
    async call(name, input, version = 1) {
      if (!policy) return { ok: false, code: 'policy_review_required' };
      const decision = checkAction(catalog(), name, input, version);
      if (!decision.ok) return { ok: false, code: decision.code };
      let invalidResponse = false;
      try {
        const value = await session.run(caller, { name, input: decision.args }, async context => {
          if (context.alias !== 'status_demo') throw new Error('access_denied');
          const projected = projectActionResult(decision.action, await simulate(context, policy));
          if (!projected) {
            invalidResponse = true;
            throw new Error('invalid_response');
          }
          return projected;
        });
        return { ok: true, value };
      } catch (error) {
        if (invalidResponse) return { ok: false, code: 'invalid_response' };
        return { ok: false, code: error?.code === 'action_failed' ? 'action_failed' : 'access_denied' };
      }
    },
    close() { session.close(); },
  });
}

export function demoRuntime(caller) {
  const project = 'demo';
  const profile = 'simulation';
  const access = createActionAccess({ profiles: [{
    project, profile, account: 'demo_reader', mode: 'read',
    actions: [{ name: SERVICE_STATUS.name, alias: 'status_demo', effect: 'read' }],
  }] });
  const session = access.bind({ project, profile, caller, actions: [SERVICE_STATUS.name],
    ttlMs: 600_000, maxUses: 100 });
  let candidate;
  try { candidate = JSON.parse(readFileSync(policyPath, 'utf8')); }
  catch { candidate = null; }
  return createActionRuntime({ session, caller, project, candidate });
}
