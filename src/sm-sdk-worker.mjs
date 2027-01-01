import { loadWorkerSdk } from './sm-sdk-policy.mjs';
import { executeSmRequest } from './sm-sdk.mjs';
import { SecretsManagerBwsAdapterError } from './sm-operation.mjs';

// The Bridge owns both ends of this single-use pipe. Neither the SDK's native
// logger nor stdout/stderr is inherited by the invoking agent. No state file.
if (typeof process.send !== 'function') process.exit(1);
process.once('disconnect', () => process.exit(1));
// The runtime may add platform-specific defaults or test tracing variables.
for (const name of Object.keys(process.env)) {
  if (process.platform !== 'win32' || !/^(?:SystemRoot|windir)$/i.test(name)) delete process.env[name];
}
const Client = loadWorkerSdk();
const waiting = setTimeout(() => process.exit(1), 10000);
process.once('message', async ({ request, deadlineMs }) => {
  clearTimeout(waiting);
  if (!Number.isSafeInteger(deadlineMs) || deadlineMs <= Date.now() ||
      deadlineMs - Date.now() > 600000) process.exit(1);
  const factory = settings => {
    try { return new Client(settings, 4); }
    catch { throw new SecretsManagerBwsAdapterError('sdk_unavailable'); }
  };
  const timings = [];
  let result;
  try {
    result = { ok: true, data: await executeSmRequest(request, { deadlineMs, timings }, factory) };
  } catch (error) {
    result = error instanceof SecretsManagerBwsAdapterError
      ? { ok: false, code: error.code, outcome: error.outcome }
      : { ok: false, code: 'sdk_failure', outcome: 'unknown' };
  }
  process.send({ ...result, timings }, err => process.exit(err ? 1 : 0));
});
process.send('bridge-sdk-ready-v1', err => { if (err) process.exit(1); });
