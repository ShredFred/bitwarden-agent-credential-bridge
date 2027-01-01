import http from 'node:http';

// Transient listeners are assigned a different origin at every launch. Keep
// their sockets out of the process-wide fetch dispatcher and its origin pools.
// This transport is only for the bridge's own local fixtures and their brokers.
// It has no DNS, proxy, redirect-following or arbitrary-destination interface.
const MAX_BYTES = 1024 * 1024;
const invalid = () => new Error('loopback_request_failed');
const methods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'];
const blocked = ['host', 'connection', 'upgrade', 'expect', 'content-length', 'transfer-encoding'];

export function createLoopbackFetch(origin, { signal, timeoutMs = 10_000 } = {}) {
  if (typeof origin !== 'string' || !/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(origin) ||
      !Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) throw invalid();
  const port = Number(origin.split(':').at(-1));
  if (port > 65535) throw invalid();

  return async function localFetch(url, options = {}) {
    let request, timer;
    try {
      const { method = 'GET', body, redirect = 'error' } = options;
      if (typeof url !== 'string' || !url.startsWith(origin + '/') ||
          url.includes('#') || !methods.includes(method) || signal?.aborted || !['manual', 'error'].includes(redirect) ||
          (body != null && typeof body !== 'string' && !Buffer.isBuffer(body)) ||
          (body != null && Buffer.byteLength(body) > MAX_BYTES)) throw invalid();
      const target = new URL(url);
      const headers = new Headers(options.headers);
      if (target.origin !== origin || blocked.some(name => headers.has(name))) throw invalid();
      headers.set('connection', 'close');

      return await new Promise((resolve, reject) => {
        request = http.request({
          hostname: '127.0.0.1', port, path: target.pathname + target.search,
          method, headers: Object.fromEntries(headers), agent: false, signal,
        });
        // Total deadline also covers a stalled body, even if data keeps arriving.
        timer = setTimeout(fail, timeoutMs);
        function fail() {
          clearTimeout(timer);
          request.destroy();
          reject(invalid());
        }
        request.on('error', fail);
        request.once('response', response => {
          response.on('error', fail);
          const status = response.statusCode;
          if ((redirect === 'error' && status >= 300 && status < 400) ||
              Number(response.headers['content-length']) > MAX_BYTES ||
              response.headers['content-encoding']) return fail();
          let size = 0;
          const chunks = [];
          response.on('data', chunk => {
            size += chunk.length;
            if (size > MAX_BYTES) return fail();
            chunks.push(chunk);
          });
          response.once('end', () => {
            clearTimeout(timer);
            if (!response.complete) return fail();
            try {
              const fields = new Headers();
              for (let i = 0; i < response.rawHeaders.length; i += 2) {
                fields.append(response.rawHeaders[i], response.rawHeaders[i + 1]);
              }
              const bytes = size === 0 ? null : Buffer.concat(chunks, size);
              resolve(new Response(bytes, { status, headers: fields }));
            } catch { fail(); }
          });
        });
        request.end(body);
      });
    } catch {
      clearTimeout(timer);
      request?.destroy();
      throw invalid();
    }
  };
}
