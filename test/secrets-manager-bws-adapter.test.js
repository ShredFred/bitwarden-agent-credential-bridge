import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  resolveBwsExecutable,
  withBwsDiagnostic,
} from '../src/secrets-manager-bws-adapter.mjs';

describe('secrets manager bws adapter', () => {
  it('resolves the default Windows bws.exe without requiring PATH', () => {
    const local = path.join(os.tmpdir(), 'fake-localappdata');
    const expected = path.join(local, 'Programs', 'Bitwarden', 'bws.exe');
    assert.equal(resolveBwsExecutable({
      platform: 'win32',
      env: { LOCALAPPDATA: local },
      pathExists: (filePath) => filePath === expected,
    }), expected);
    assert.equal(resolveBwsExecutable({
      platform: 'win32',
      env: { LOCALAPPDATA: local },
      pathExists: () => false,
    }), 'bws');
    assert.equal(resolveBwsExecutable({
      bwsPath: '/custom/bws',
      platform: 'win32',
      env: { LOCALAPPDATA: local },
      pathExists: () => true,
    }), '/custom/bws');
    assert.equal(resolveBwsExecutable({
      platform: 'darwin',
      env: { LOCALAPPDATA: local },
      pathExists: () => false,
    }), 'bws');
    assert.equal(resolveBwsExecutable({
      platform: 'darwin',
      env: {},
      pathExists: (filePath) => filePath === '/opt/homebrew/bin/bws',
    }), '/opt/homebrew/bin/bws');
    assert.equal(resolveBwsExecutable({
      platform: 'darwin',
      env: { HOME: '/tmp/fake-home' },
      pathExists: (filePath) => filePath === '/tmp/fake-home/.local/bin/bws',
    }), '/tmp/fake-home/.local/bin/bws');
    assert.equal(resolveBwsExecutable({
      platform: 'linux',
      env: { HOME: '/tmp/fake-linux-home' },
      pathExists: (filePath) => filePath === '/tmp/fake-linux-home/.local/bin/bws',
    }), '/tmp/fake-linux-home/.local/bin/bws');
    assert.equal(resolveBwsExecutable({
      platform: 'linux',
      env: { HOME: '/tmp/fake-linux-home' },
      pathExists: (filePath) => filePath === '/usr/bin/bws',
    }), '/usr/bin/bws');
  });

  it('keeps bws_missing as the primary code and does not leak host paths', () => {
    const payload = withBwsDiagnostic({
      ok: false,
      code: 'bws_missing',
      authorization_ready: false,
    });
    assert.equal(payload.code, 'bws_missing');
    assert.equal(payload.bws_available, false);
    assert.equal(payload.authorization_ready, false);
    assert.match(payload.hint, /bws/i);
    assert.match(payload.hint, /authorization_ready/i);
    assert.doesNotMatch(payload.hint, /C:\\Users\\/i);
    assert.equal(
      withBwsDiagnostic({ ok: false, code: 'startup_failed' }).hint,
      undefined,
    );
  });
});
