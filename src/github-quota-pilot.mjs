import { createActionAccess } from './action-access.mjs';
import { GITHUB_QUOTA, projectActionResult } from './action-catalog.mjs';
import { redactSentinel } from './broker.js';
import { SM_DEFAULT_ALLOWED_PROJECT_IDS, SM_RESOLVE_APPROVAL_FLAG } from './secrets-manager-defaults.mjs';
import { buildSecretsManagerLiveScope } from './secrets-manager-live-gate.mjs';

const project = 'github-pilot';
const profile = 'quota-reader';
const hostname = 'api.github.com';
const key = 'github_pilot_quota_readonly';
const maxBytes = 65536;
const blocked = () => { throw new Error('pilot_denied'); };

async function projectQuota(response, token) {
  const headers = response.headers;
  if (response.statusCode !== 200 || headers.location !== undefined ||
      (headers['content-encoding'] && headers['content-encoding'] !== 'identity') ||
      !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(headers['content-type'] ?? '') ||
      Number(headers['content-length'] ?? 0) > maxBytes) blocked();
  const headerText = JSON.stringify(headers);
  if (redactSentinel(headerText, token) !== headerText) blocked();
  const chunks = [];
  let size = 0;
  for await (const chunk of response) {
    size += chunk.length;
    if (size > maxBytes) blocked();
    chunks.push(chunk);
  }
  if (response.complete !== true) blocked();
  const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  if (redactSentinel(text, token) !== text) blocked();
  const quota = projectActionResult(GITHUB_QUOTA, JSON.parse(text)?.resources?.core);
  if (!quota) blocked();
  return quota;
}

async function sendOnce(request, credential, context) {
  // A fixed endpoint, no caller headers, proxy configuration, body or redirect handler.
  // Limit this pilot to the fine-grained PAT family. The prefix is not proof of
  // permissions. The operator must independently verify them in the provider UI.
  if (typeof credential !== 'string' || !/^github_pat_[A-Za-z0-9_]{20,200}$/.test(credential)) blocked();
  const signal = AbortSignal.any([context.signal, AbortSignal.timeout(10000)]);
  const options = {
    hostname, servername: hostname, protocol: 'https:', port: 443, agent: false,
    rejectUnauthorized: true, minVersion: 'TLSv1.2', maxHeaderSize: 16384, signal,
    path: GITHUB_QUOTA.path, method: GITHUB_QUOTA.method,
    headers: {
      authorization: 'Bearer ' + credential,
      accept: 'application/vnd.github+json',
      'user-agent': 'bridge-quota-pilot',
      'accept-encoding': 'identity',
    },
  };
  context.markDispatched();
  const response = await new Promise((resolve, reject) => {
    const req = request(options, resolve);
    req.once('error', reject);
    req.end();
  });
  try {
    return await projectQuota(response, credential);
  } finally {
    response.destroy();
  }
}

// The dedicated operator entrypoint supplies ALL dependencies. Tests substitute
// a full synthetic stack, so omitting a mock cannot fall through to a real vault
// or network call. No client-controlled endpoint, profile, key or token parameter.
export async function runGithubQuotaPilot(argv, {
  caller, interactive, confirm, resolveProject, loadAllowlist, collect, fetchValue, request,
}) {
  if (interactive !== true || argv.length !== 2 ||
      argv[0] !== SM_RESOLVE_APPROVAL_FLAG || argv[1] !== '--i-approve-github-quota-read') {
    return { ok: false, code: 'operator_approval_required' };
  }
  let access;
  try {
    if (![resolveProject, loadAllowlist, confirm, collect, fetchValue, request].every(f => typeof f === 'function')) blocked();
    const local = resolveProject(project);
    if (local.alias !== project || local.prefix !== 'github_pilot' || local.mode !== 'read' ||
        typeof local.projectId !== 'string' || SM_DEFAULT_ALLOWED_PROJECT_IDS.includes(local.projectId)) blocked();
    const id = local.projectId;
    const accountSnapshot = allow => {
      if (!Array.isArray(allow?.allowed_project_ids) || allow.allowed_project_ids.length !== 1 ||
          allow.allowed_project_ids[0] !== id || !allow.machine_id) blocked();
      return JSON.stringify([allow.machine_id, allow.server_url, allow.api_url, allow.identity_url]);
    };
    const approvedAccount = accountSnapshot(await loadAllowlist());
    const name = GITHUB_QUOTA.name;
    const action = { name, alias: 'github_quota', effect: 'read', requireApproval: true };
    access = createActionAccess({
      profiles: [{ project, profile, account: 'github_readonly', mode: 'read', actions: [action] }],
      prompt: confirm,
    });
    const deadlineMs = Date.now() + 90000;
    const session = access.bind({ caller, project, profile, actions: [name], maxUses: 1, ttlMs: 90000 });
    const value = await session.run(caller, { name, input: {} }, async context => {
      const current = resolveProject(project);
      if (current.alias !== project || current.prefix !== local.prefix ||
          current.projectId !== id || current.mode !== 'read') blocked();
      const bounds = { signal: context.signal, deadlineMs };
      const bundle = await collect(buildSecretsManagerLiveScope(), bounds);
      if (bundle.evidence?.sm_preflight_passed !== true ||
          accountSnapshot(bundle.allow) !== approvedAccount) blocked();
      context.signal.throwIfAborted();
      const credential = await fetchValue({ ...bounds, accessToken: bundle.accessToken,
        projectId: id, secretKey: key, allowConfig: bundle.allow, requireSingleProject: true });
      return sendOnce(request, credential, context);
    });
    return { ok: true, target_mode: 'github_quota', value };
  } catch {
    return { ok: false, code: 'pilot_denied_or_failed' };
  } finally {
    access?.close();
  }
}
