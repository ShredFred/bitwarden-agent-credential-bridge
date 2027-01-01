// Private launcher companion. No credential lookup, executable input or custom service.
// The parent creates and verifies the Windows Job Object before sending "serve".
import { fileURLToPath } from 'node:url';

let bridge;
let stopping = false;
let timer;

async function close(code) {
  if (stopping) return;
  stopping = true;
  clearTimeout(timer);
  try { await bridge?.close(); } catch { code = 1; }
  process.stdin.destroy();
  process.exitCode = code;
}

// The parent's anonymous pipe can split a line at any byte. Refuse all other
// input without buffering an arbitrary line or executing a client command.
function expectLine(expected) {
  const frame = Buffer.from(expected + '\r\n');
  let offset = 0;
  return new Promise((resolve, reject) => {
    const onData = bytes => {
      if (!bytes.equals(frame.subarray(offset, offset + bytes.length))) return finish(false);
      offset += bytes.length;
      if (offset === frame.length) finish(true);
    };
    const fail = () => finish(false);
    function finish(ok) {
      process.stdin.pause();
      process.stdin.off('data', onData);
      process.stdin.off('end', fail);
      process.stdin.off('error', fail);
      if (ok) resolve();
      else reject(new Error());
    }
    process.stdin.once('error', fail);
    process.stdin.once('end', fail);
    process.stdin.on('data', onData);
    process.stdin.resume();
  });
}

async function start() {
  if (process.platform !== 'win32' || process.argv.length !== 2 || process.stdin.isTTY ||
      process.env.NODE_OPTIONS || process.execArgv.length !== 2 ||
      process.execArgv[0] !== '--max-old-space-size=96' ||
      process.execArgv[1] !== '--max-semi-space-size=4') throw new Error();
  timer = setTimeout(() => process.exit(1), 15000);
  await expectLine('serve');

  const { loadOperationalBindingsFile, startOperationalBridge } =
    await import('../src/operational-bridge.mjs');
  const repoRoot = fileURLToPath(new URL('../', import.meta.url));
  const bindings = await loadOperationalBindingsFile(repoRoot, 'samples/operational/bindings.json');
  if (bindings.profile !== 'operational_disposable_dev') throw new Error();
  bridge = await startOperationalBridge({
    repoRoot, bindings, aliases: ['demo_bearer'], discoveryBind: 'http://127.0.0.1:0',
  });
  const result = await bridge.smoke();
  if (result.demo_bearer !== true || bridge.services.length !== 1 ||
      bridge.authorization_ready !== false || bridge.credential_source !== 'synthetic') throw new Error();
  clearTimeout(timer);
  timer = setTimeout(() => void close(0), 600_000);
  process.on('SIGINT', () => void close(0));
  process.on('SIGTERM', () => void close(0));
  const stop = expectLine('stop');
  process.stdout.write('ready ' + new URL(bridge.discoveryUrl).port + '\n');
  await stop;
  await close(0);
}

void start().catch(() => close(1));
