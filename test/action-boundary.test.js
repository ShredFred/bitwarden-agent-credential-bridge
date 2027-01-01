import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { proveBoundary } from '../scripts/prove-action-boundary.mjs';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const ordinary = ['darwin','linux'].includes(process.platform) &&
  process.getuid() !== 0 && existsSync('/usr/bin/python3');

test('same-UID client cannot produce a positive process isolation result',
  { skip: !ordinary }, async () => {
    assert.deepEqual(await proveBoundary(false), { control_rejected:true });
  });

test('no local invocation of the hosted distinct-user proof elevates or reports success', () => {
  const script = fileURLToPath(new URL('../scripts/prove-action-boundary.mjs',import.meta.url));
  for (const args of [[],['--hosted'],['--hosted','unexpected']]) {
    const run = spawnSync(process.execPath,[script,...args],{ env:{}, encoding:'utf8', windowsHide:true });
    assert.equal(run.status,1);
    assert.equal(run.stdout,'');
    assert.match(run.stderr,/^distinct_user_action_proof_failed\s*$/);
  }
});
