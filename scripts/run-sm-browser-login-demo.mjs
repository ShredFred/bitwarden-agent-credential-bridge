#!/usr/bin/env node
// A login demo never needs a real project or a machine token.
import { operationalSelfTest } from '../src/operational-self-test.mjs';

const result = process.argv.length === 2
  ? await operationalSelfTest(['demo_browser']).catch(() => ({ ok: false, code: 'simulation_failed' }))
  : { ok: false, code: 'unexpected_arguments' };
console.log(JSON.stringify(result));
process.exitCode = result.ok ? 0 : 1;
