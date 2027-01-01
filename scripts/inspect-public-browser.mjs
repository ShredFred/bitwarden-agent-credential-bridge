import { assessPublicBrowserProfile } from '../src/public-browser-preflight.mjs';

let profile;
try {
  if (process.argv.length !== 2 || process.stdin.isTTY) throw new Error();
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > 16 * 1024) throw new Error();
    chunks.push(chunk);
  }
  profile = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
} catch {
  // Neither raw input nor JSON exceptions are allowed on this surface.
}
const result = assessPublicBrowserProfile(profile);
process.stdout.write(JSON.stringify(result) + '\n');
process.exitCode = result.offline_complete ? 0 : 1;
