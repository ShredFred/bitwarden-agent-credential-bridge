import { comparePolicyRights, isRecord } from './action-catalog.mjs';
import { demoRuntime } from './action-runtime.mjs';
import { serveActionMcp } from './action-mcp.mjs';

async function readDiff(input) {
  const chunks = [];
  let size = 0;
  for await (const chunk of input) {
    size += Buffer.byteLength(chunk);
    if (size > 131072) throw new Error('policy_limit');
    chunks.push(Buffer.from(chunk));
  }
  const doc = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
  if (!isRecord(doc) || Object.keys(doc).sort().join() !== 'after,before') throw new Error('invalid_diff');
  return comparePolicyRights(doc.before, doc.after);
}

export async function runActionsCli(args = process.argv.slice(2), input = process.stdin, output = process.stdout) {
  const [op, name, json = '{}'] = args;
  const emit = body => { output.write(JSON.stringify(body) + '\n'); return body.ok ? 0 : 1; };
  if (op === 'mcp') {
    if (args.length !== 1) return 1;
    try { return await serveActionMcp(demoRuntime(input), input, output); }
    catch { return 1; }
  }
  let runtime;
  try {
    if (op === 'diff' && args.length === 1) {
      const diff = await readDiff(input);
      const code = emit(diff);
      return code || (diff.review_required ? 2 : 0);
    }
    runtime = demoRuntime(input);
    if (op === 'catalog' && args.length === 1) {
      return emit({ ok: true, version: 1, actions: runtime.catalog() });
    }
    if (['explain', 'call'].includes(op) && (args.length === 2 || args.length === 3)
      && Buffer.byteLength(json) <= 4096) {
      const values = JSON.parse(json);
      return emit(op === 'explain' ? runtime.explain(name, values) : await runtime.call(name, values));
    }
    return emit({ ok: false, code: 'usage' });
  } catch {
    return emit({ ok: false, code: 'invalid_request' });
  } finally {
    runtime?.close();
  }
}
