import { once } from 'node:events';
import { isRecord } from './action-catalog.mjs';

const modern = '2026-07-28';
const legacy = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const capabilities = { tools: { listChanged: false } };
const serverInfo = { name: 'bridge-actions', version: '1.0.0' };
const protocol = 'io.modelcontextprotocol/protocolVersion';
const clientCapabilities = 'io.modelcontextprotocol/clientCapabilities';
const validId = id => Number.isSafeInteger(id)
  || (typeof id === 'string' && id.length <= 128 && !/[\x00-\x1f]/.test(id));
const exact = (obj, names) => isRecord(obj) && Object.keys(obj).every(k => names.includes(k));
const error = (id, code, message, data) => ({ jsonrpc: '2.0', id, error: {
  code, message, ...(data ? { data } : {}),
} });

function describe(entry, revision) {
  if (entry.version !== 1) throw new Error('unsupported_contract');
  const { name, inputSchema, outputSchema } = entry;
  return {
    name, description: 'Read the status of the local synthetic sample API (simulation only).',
    inputSchema, ...(legacy.slice(2).includes(revision) ? {} : { outputSchema }),
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  };
}

function dispatcher(runtime) {
  let phase = 'new';
  let negotiated;
  return async request => {
    if (!isRecord(request) || request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
      return error(null, -32600, 'Invalid Request');
    }
    const { id, method, params = {} } = request;
    if (id === undefined) {
      if (method === 'notifications/initialized' && phase === 'starting') phase = 'ready';
      return null; // No notifications can invoke actions.
    }
    if (!validId(id)) return error(null, -32600, 'Invalid Request');
    const invalid = () => error(id, -32602, 'Invalid params');
    if (!exact(request, ['jsonrpc', 'id', 'method', 'params']) || !isRecord(params)) return invalid();
    const meta = params._meta;
    if (meta !== undefined && !isRecord(meta)) return invalid();
    const revision = meta?.[protocol];
    const current = revision !== undefined;
    if (current) {
      if (phase === 'ready' || phase === 'starting') return invalid();
      if (typeof revision !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(revision)) return invalid();
      if (revision !== modern) return error(id, -32022, 'Unsupported protocol version',
        { requested: revision, supported: [modern] });
      if (!isRecord(meta[clientCapabilities])) return invalid();
      phase = 'modern';
    } else if (phase === 'modern') return invalid();
    const reply = result => ({ jsonrpc: '2.0', id, result: current ? {
      resultType: 'complete', _meta: { 'io.modelcontextprotocol/serverInfo': serverInfo }, ...result,
    } : result });
    if (method === 'initialize') {
      if (phase !== 'new' || typeof params.protocolVersion !== 'string' ||
          !isRecord(params.capabilities) || !isRecord(params.clientInfo)) return invalid();
      negotiated = legacy.includes(params.protocolVersion) ? params.protocolVersion : legacy[0];
      phase = 'starting';
      return reply({ protocolVersion: negotiated, serverInfo, capabilities });
    }
    if (method === 'ping') return reply({});
    if (method === 'server/discover' && current) return reply({ supportedVersions: [modern], capabilities });
    if (!current && phase !== 'ready') return error(id, -32600, 'Initialization required');
    if (method === 'tools/list') {
      if (!exact(params, ['_meta', 'cursor']) || params.cursor != null) return invalid();
      return reply({ tools: runtime.catalog().map(entry => describe(entry, revision ?? negotiated)) });
    }
    if (method !== 'tools/call') return error(id, -32601, 'Method not found');
    if (!exact(params, ['_meta', 'name', 'arguments']) || typeof params.name !== 'string'
      || !runtime.catalog().some(entry => entry.name === params.name)) return invalid();
    const args = params.arguments === undefined ? {} : params.arguments;
    const run = await runtime.call(params.name, args);
    if (!run.ok) return reply({ isError: true, content: [{ type: 'text', text: run.code }] });
    const text = JSON.stringify(run.value);
    return reply({ content: [{ type: 'text', text }], isError: false,
      ...(current || !legacy.slice(2).includes(negotiated) ? { structuredContent: run.value } : {}) });
  };
}

// A single, serial client per process. Bound bytes before decoding any JSON.
// An oversized frame terminates the stream rather than parsing a trailing suffix.
export async function* readActionFrames(input, maxBytes = 65536) {
  const frame = Buffer.alloc(maxBytes);
  const decoder = new TextDecoder('utf-8', { fatal: true });
  let used = 0;
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let offset = 0;
    while (offset < bytes.length) {
      const newline = bytes.indexOf(10, offset);
      const end = newline === -1 ? bytes.length : newline;
      if (used + end - offset > maxBytes) throw new Error('frame_limit');
      used += bytes.copy(frame, used, offset, end);
      if (newline === -1) break;
      yield decoder.decode(frame.subarray(0, used));
      used = 0;
      offset = newline + 1;
    }
  }
  if (used > 0) throw new Error('unterminated_frame');
}

export async function serveActionMcp(runtime, input, output) {
  const dispatch = dispatcher(runtime);
  try {
    for await (const line of readActionFrames(input)) {
      let response;
      try {
        response = await dispatch(JSON.parse(line));
      } catch (e) {
        response = e instanceof SyntaxError
          ? error(null, -32700, 'Parse error') : error(null, -32603, 'Internal error');
      }
      if (response && !output.write(JSON.stringify(response) + '\n')) await once(output, 'drain');
    }
    return 0;
  } catch {
    return 1;
  } finally {
    runtime.close();
  }
}
