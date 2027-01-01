#!/usr/bin/env node
// Disposable integration proof only. No account creation, systemd/launchd
// mutation, real configuration, credentials or administrator-mode client.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, writeFile, rm, stat, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { demoRuntime } from '../src/action-runtime.mjs';
import { serveActionMcp } from '../src/action-mcp.mjs';

// Run the same closed client both as the owner (negative control) and as
// the pre-existing unprivileged nobody account. Only fixture paths cross argv.
// A positive test depends on kernel EACCES, not the absence of a file.
const client = String.raw`
import os, pwd, sys, json, errno
def need(ok):
    if not ok: sys.exit(41)
owner = int(sys.argv[1])
uid = os.geteuid()
need(uid != 0 and uid != owner and (uid & 0xffffffff) == (pwd.getpwnam("nobody").pw_uid & 0xffffffff))
need(os.getuid() == uid)
for p in sys.argv[2:]:
    for flags in (os.O_RDONLY, os.O_WRONLY):
        try:
            fd = os.open(p, flags)
        except OSError as e:
            need(e.errno == errno.EACCES)
        else:
            os.close(fd)
            sys.exit(42)
def rpc(i, method, params):
    msg = dict(jsonrpc="2.0",method=method,params=params)
    if i: msg["id"]=i
    print(json.dumps(msg), flush=True)
    if not i: return
    reply=json.loads(sys.stdin.buffer.readline(65537))
    need(reply.get("id")==i)
    return reply
init=rpc(1,"initialize",dict(protocolVersion="2025-11-25",capabilities={},clientInfo=dict(name="fixture",version="1")))
need(init["result"]["protocolVersion"]=="2025-11-25")
rpc(None,"notifications/initialized",{})
tools=rpc(2,"tools/list",{})["result"]["tools"]
need([tool["name"] for tool in tools]==["service_status"])
for n,name in enumerate(("resolve_secret","edit_policy"), 3):
    need("error" in rpc(n,"tools/call",dict(name=name,arguments={})))
reply=rpc(5,"tools/call",dict(name="service_status",arguments={}))
need(reply["result"]["structuredContent"]==dict(ok=True,service="fake-sample-api",target_mode="simulation"))
`;

export async function proveBoundary(differentUser) {
  if (!['darwin','linux'].includes(process.platform) || process.getuid() === 0 ||
      process.getuid() !== process.geteuid()) throw new Error('ordinary_owner_required');
  if (differentUser && (process.env.GITHUB_ACTIONS !== 'true' ||
      process.env.RUNNER_ENVIRONMENT !== 'github-hosted')) throw new Error('hosted_only');
  const dir = await mkdtemp(join(tmpdir(), 'bridge-boundary-'));
  let child;
  try {
    const paths = ['sample.dat','policy.dat'].map(name => join(dir,name));
    const values = paths.map(() => randomBytes(32));
    for (const [i,p] of paths.entries()) {
      await writeFile(p,values[i],{ mode:0o600, flag:'wx' });
      const evidence = await stat(p);
      if (evidence.uid !== process.getuid() || (evidence.mode & 0o777) !== 0o600) {
        throw new Error('fixture_invalid');
      }
    }
    const args = ['/usr/bin/python3','-I','-S','-B','-c',client,String(process.getuid()),...paths];
    // No interpreter, script or repository code runs as root. No password prompt.
    if (differentUser) args.unshift('/usr/bin/sudo','-n','-u','nobody','--');
    child = spawn(args[0],args.slice(1),{ cwd:'/tmp', env:{ PATH:'/usr/bin:/bin' },
      stdio:['pipe','pipe','ignore'], timeout:20000 });
    child.stdin.on('error', () => child.stdout.destroy());
    const exited = new Promise((resolve,reject) => {
      child.once('error',reject);
      child.once('close',code => resolve(code));
    });
    let calls = 0;
    const runtime = demoRuntime(child.stdout);
    const served = serveActionMcp({ ...runtime, call: (...a) => { calls++; return runtime.call(...a); } },
      child.stdout, child.stdin);
    const [exit,status] = await Promise.all([exited,served]);
    if (exit === 41 && !differentUser && calls === 0) return { control_rejected:true };
    if (!differentUser || exit !== 0 || status !== 0 || calls !== 1) throw new Error('unverified');
    for (const [i,p] of paths.entries()) {
      if (!(await readFile(p)).equals(values[i])) throw new Error('fixture_changed');
    }
    return { distinct_uid:true, fixture_read_denied:true, fixture_write_denied:true,
      projected_action:true, authorization_ready:false, target_mode:'loopback_simulation' };
  } finally {
    if (child?.pid && child.exitCode === null && !child.signalCode) child.kill();
    await rm(dir,{recursive:true,force:true});
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    if (process.argv.length !== 3 || process.argv[2] !== '--hosted') throw new Error();
    await proveBoundary(false);
    console.log(JSON.stringify(await proveBoundary(true)));
  } catch {
    console.error('distinct_user_action_proof_failed');
    process.exitCode = 1;
  }
}
