import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { setTimeout as sleep } from 'node:timers/promises';
import { remainingMs, smPhase, SecretsManagerBwsAdapterError as Failure } from './sm-operation.mjs';

const require = createRequire(import.meta.url);
const SDK_VERSION = '1.0.0';
const targets = {
  'win32-x64': 'win32-x64-msvc', 'linux-x64': 'linux-x64-gnu',
  'darwin-arm64': 'darwin-arm64', 'darwin-x64': 'darwin-x64',
};
export function hasSecretsManagerSdk() {
  const target = targets[process.platform + '-' + process.arch];
  if (!target) return false;
  try {
    const pkg = '@bitwarden/sdk-napi';
    const native = pkg + '-' + target;
    const sdkRequire = createRequire(require.resolve(pkg));
    sdkRequire.resolve(native);
    return require(pkg + '/package.json').version === SDK_VERSION &&
      sdkRequire(native + '/package.json').version === SDK_VERSION;
  } catch { return false; }
}

export function sdkClient(settings) {
  if (!hasSecretsManagerSdk()) throw new Failure('sdk_unavailable');
  try {
    const { BitwardenClient } = require('@bitwarden/sdk-napi');
    return new BitwardenClient(settings, 4 /* LogLevel.Error is a TypeScript const enum */);
  } catch { throw new Failure('sdk_unavailable'); }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const KEY = /^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/;
const HEX = /^[0-9a-f]{64}$/;
function validString(value, pattern) { return typeof value === 'string' && pattern.test(value); }
function uuid(value) {
  if (!validString(value, UUID)) throw new Failure('invalid_sdk_response');
  return value.toLowerCase();
}
function boundedValue(value) {
  return typeof value === 'string' && value.length >= 1 && value.length <= 4096;
}

function endpoint(raw) {
  try {
    const url = new URL(raw);
    if (url.protocol === 'https:' && url.hostname && !/[#?@]/.test(raw) &&
        !url.username && !url.password && typeof raw === 'string' && raw.length <= 256) {
      return url.href.replace(/\/$/, '');
    }
  } catch { /* fixed failure below */ }
  throw new Failure('invalid_endpoint');
}

export function makeSmRequest(op, opts) {
  const { accessToken, allowConfig: allow, secretKey, expectedRevision } = opts;
  if (typeof accessToken !== 'string' || accessToken.length < 16 || accessToken.length > 8192 ||
      /[\r\n\0]/.test(accessToken)) throw new Failure('invalid_token');
  if (opts.runCommand !== undefined || opts.bwsPath !== undefined || opts.serverUrl !== undefined) {
    throw new Failure('legacy_transport_forbidden');
  }
  if (!Array.isArray(allow?.allowed_project_ids)) throw new Failure('invalid_allow_config');
  const projects = op === 'verify' ? opts.allowedProjectIds : [opts.projectId];
  if (!Array.isArray(projects) || !projects.length || projects.length > 16 ||
      Array.from(projects).some(p => !validString(p, UUID))) throw new Failure('invalid_project_id');
  const projectIds = projects.map(uuid);
  if (new Set(projectIds).size !== projectIds.length ||
      (opts.requireSingleProject && projectIds.length !== 1)) throw new Failure('invalid_scope');
  if (projectIds.some(p => !allow.allowed_project_ids.includes(p))) throw new Failure('project_not_allowed');

  const settings = { deviceType: 'SDK', userAgent: 'Agent Credential Bridge' };
  const server = allow.server_url === undefined ? null : endpoint(allow.server_url);
  if (allow.api_url !== undefined || allow.identity_url !== undefined) {
    settings.apiUrl = endpoint(allow.api_url);
    settings.identityUrl = endpoint(allow.identity_url);
  } else {
    settings.apiUrl = server ? server + '/api' : 'https://api.bitwarden.com';
    settings.identityUrl = server ? server + '/identity' : 'https://identity.bitwarden.com';
  }
  if (opts.requireSingleProject !== undefined && typeof opts.requireSingleProject !== 'boolean') {
    throw new Failure('invalid_scope');
  }
  const request = { op, accessToken, settings, projectIds, requireSingleProject: opts.requireSingleProject === true };
  if (op === 'verify') return request;
  const keys = op === 'list' ? opts.onlyKeys : ['values', 'inspect'].includes(op) ? opts.secretKeys : [secretKey];
  if (!(op === 'list' && keys === undefined)) {
    if (!Array.isArray(keys) || keys.length < 1 || keys.length > 64 ||
        Array.from(keys).some(k => !validString(k, KEY))) throw new Failure('invalid_secret_key');
    request.keys = [...new Set(keys)];
  }
  if (op === 'upsert' || op === 'delete') {
    if (expectedRevision != null && !validString(expectedRevision, HEX)) throw new Failure('invalid_revision');
    request.expectedRevision = expectedRevision ?? null;
    if (op === 'delete') {
      if (!validString(opts.secretId, UUID)) throw new Failure('invalid_secret_id');
      if (!expectedRevision) throw new Failure('revision_required');
      request.secretId = uuid(opts.secretId);
    } else {
      if (!boundedValue(opts.secretValue)) throw new Failure('invalid_secret_value');
      if (opts.note !== undefined && (typeof opts.note !== 'string' || opts.note.length > 512)) {
        throw new Failure('invalid_note');
      }
      if (opts.createOnly !== undefined && typeof opts.createOnly !== 'boolean') throw new Failure('invalid_mode');
      if (opts.createOnly && expectedRevision) throw new Failure('invalid_mode');
      request.includeReceipt = opts.includeReceipt === true;
      request.value = opts.secretValue;
      request.note = opts.note;
      request.createOnly = opts.createOnly === true;
    }
  }
  return request;
}

function revision(record) {
  const date = record.revisionDate;
  if (!(date instanceof Date) || !Number.isFinite(date.getTime())) throw new Failure('revision_unavailable');
  // Opaque precondition over non-secret metadata. No value-derived digest.
  return createHash('sha256').update(JSON.stringify([
    record.organizationId, record.projectId, record.key, record.id, date.toISOString(),
  ])).digest('hex');
}

const TRANSIENT = new Set(['ECONNRESET', 'ETIMEDOUT', 'EAI_AGAIN', 'ECONNREFUSED']);
async function read(ctx, phase, call) {
  for (let attempt = 0; ; attempt++) {
    try { return await smPhase(ctx, phase, call); }
    catch (error) {
      if (error instanceof Failure) throw error;
      // Do not infer safety from provider-supplied free text, parse or log it.
      if (attempt >= 2 || !TRANSIENT.has(error?.code)) throw new Failure('sdk_read_failed');
      const delay = 40 * 2 ** attempt + Math.floor(Math.random() * 20);
      await smPhase(ctx, 'retry', () => sleep(delay, undefined, { signal: ctx.signal }));
    }
  }
}

function collection(response) {
  if (!Array.isArray(response?.data) || response.data.length > 10000) throw new Failure('invalid_sdk_response');
  return response.data;
}

export async function executeSmRequest(req, ctx, clientFactory = sdkClient) {
  const { settings, op, accessToken, projectIds, keys } = req;
  const projectId = projectIds[0];
  const client = clientFactory(settings);
  await read(ctx, 'auth', () => client.auth().loginAccessToken(accessToken));
  let org;
  for (const id of projectIds) {
    const project = await read(ctx, 'project', () => client.projects().get(id));
    if (uuid(project?.id) !== id) throw new Failure('project_mismatch');
    org = uuid(project.organizationId);
  }
  // 1.0.0 returns organization-wide identifiers, without a project id.
  // Never mass-fetch values on broad grants for a names-only search.
  if ((op === 'list' && !keys) || req.requireSingleProject) {
    const visible = collection(await read(ctx, 'projects', () => client.projects().list(org)));
    if (visible.length !== 1 || uuid(visible[0]?.id) !== projectId) throw new Failure('project_scoped_token_required');
  }
  if (op === 'verify') {
    return { ok: true, projects_listed: projectIds.length, allowed_projects_visible: projectIds.length };
  }
  const secrets = client.secrets();
  const identifiers = collection(await read(ctx, 'list', () => secrets.list(org)));
  if (!keys && identifiers.length > 100) throw new Failure('scoped_search_required');
  const selected = new Map(), ids = new Set();
  for (const item of identifiers) {
    if (typeof item?.key !== 'string' || !item.key.length || item.key.length > 500 ||
        uuid(item.organizationId) !== org || ids.has(uuid(item.id))) throw new Failure('invalid_sdk_response');
    ids.add(uuid(item.id));
    if (keys && !keys.includes(item.key)) continue;
    if (!validString(item.key, KEY)) throw new Failure('unsupported_key');
    if (selected.has(item.key)) throw new Failure('secret_ambiguous');
    selected.set(item.key, uuid(item.id));
  }
  const records = new Map();
  if (selected.size > 0) {
    const ids = [...selected.values()];
    for (let pos = 0; pos < ids.length; pos += 50) {
      const part = ids.slice(pos, pos + 50);
      const data = collection(await read(ctx, 'get', () => secrets.getByIds(part)));
      for (const row of data) {
        if (!row || uuid(row.organizationId) !== org || uuid(row.projectId) !== projectId ||
            !part.includes(uuid(row.id)) || selected.get(row.key) !== uuid(row.id) || records.has(row.key)) {
          throw new Failure('secret_binding_mismatch');
        }
        records.set(row.key, op === 'list' ? true : row);
      }
    }
    if (selected.size !== records.size) throw new Failure('secret_binding_mismatch');
  }
  if (op === 'list') return Array.from(selected, ([key, id]) => ({ id, key }));
  if (op === 'inspect') return keys.map(k => [k, records.has(k)
    ? { exists: true, revision: revision(records.get(k)) }
    : { exists: false, revision: null }]);
  if (op === 'values') return keys.map(k => {
    if (!records.has(k)) throw new Failure('secret_not_found');
    const { value } = records.get(k);
    if (!boundedValue(value)) throw new Failure('invalid_secret_value');
    return [k, value];
  });
  const key = keys[0], row = records.get(key);
  if (op === 'note') {
    if (!row) throw new Failure('secret_not_found');
    if (typeof row.note !== 'string' || row.note.length > 10000) throw new Failure('invalid_note');
    return Boolean(row.note.length);
  }
  if (op !== 'upsert' && op !== 'delete') throw new Failure('invalid_operation');
  if (row && req.createOnly) throw new Failure('secret_exists');
  if (row && !req.expectedRevision) throw new Failure('revision_required');
  if (req.expectedRevision && (!row || req.expectedRevision !== revision(row))) throw new Failure('revision_conflict');
  if (op === 'delete' && (!row || uuid(row.id) !== req.secretId)) throw new Failure('revision_conflict');
  if (row && typeof row.note !== 'string') throw new Failure('invalid_note');
  const note = req.note ?? row?.note ?? '';
  remainingMs(ctx);
  // No retries after dispatch, even if the SDK claims a transient failure.
  try {
    return await smPhase(ctx, 'write', async () => {
      if (op === 'delete') {
        const deleted = collection(await secrets.delete([req.secretId]));
        if (deleted.length !== 1 || deleted[0].error || uuid(deleted[0].id) !== req.secretId) {
          throw new Failure('write_unconfirmed');
        }
        return { ok: true, action: 'deleted' };
      }
      const result = row
        ? await secrets.update(org, row.id, key, req.value, note, [projectId])
        : await secrets.create(org, key, req.value, note, [projectId]);
      if (uuid(result.projectId) !== projectId || uuid(result.organizationId) !== org ||
          result.key !== key || result.value !== req.value || result.note !== note ||
          !uuid(result.id) || (row && uuid(result.id) !== uuid(row.id))) throw new Failure('write_unconfirmed');
      return {
        ok: true, action: row ? 'updated' : 'created',
        ...(req.includeReceipt ? { id: uuid(result.id), revision: revision(result) } : {}),
      };
    });
  } catch { throw new Failure('write_unconfirmed', 'unknown'); }
}
