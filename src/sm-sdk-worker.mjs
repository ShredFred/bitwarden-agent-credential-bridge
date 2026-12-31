import { executeSmRequest } from './sm-sdk.mjs';
import { SecretsManagerBwsAdapterError } from './sm-operation.mjs';

// The Bridge owns both ends of this single-use pipe. Neither the SDK's native
// logger nor stdout/stderr is inherited by the invoking agent. No state file.
if (typeof process.send !== 'function') process.exit(1);
process.once('disconnect', () => process.exit(1));
process.once('message', async ({ request, deadlineMs }) => {
  const timings = [];
  let result;
  try {
    result = { ok: true, data: await executeSmRequest(request, { deadlineMs, timings }) };
  } catch (error) {
    result = error instanceof SecretsManagerBwsAdapterError
      ? { ok: false, code: error.code, outcome: error.outcome }
      : { ok: false, code: 'sdk_failure', outcome: 'unknown' };
  }
  process.send({ ...result, timings }, err => process.exit(err ? 1 : 0));
});
