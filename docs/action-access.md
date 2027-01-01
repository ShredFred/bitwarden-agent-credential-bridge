# Scoped actions and the local operator console

The controller is a **local host API**. An agent can request a named action on
its own connection. Only trusted owner code creates grants, installs an
executor, or handles approvals. Never route a JSON method to arbitrary
properties of the controller or session.

## Try it with synthetic jobs

In an interactive terminal run

```sh
node scripts/run-access-console.mjs --demo
```

The foreground parent starts three disposable Node children with empty
environments and individual pipes. They request their own catalogs and launch
two simulated reads (90 seconds) plus one simulated edit (60-second approval
window). No vault or network is involved. The parent displays activity and
exits when all jobs finish. The terminal must be local and interactive on
stdin and stderr. An agent's stdio cannot double as the operator terminal.

| Command | Effect |
| --- | --- |
| `jobs` | List sessions, remaining uses, expiry, queued and active work, locked projects and unresolved deliveries. |
| `stop <job>` | Cancel one operation using the full job ID. Leave other jobs alone. |
| `approve <job>` or `deny <job>` | Answer the specific pending preview once. |
| `lock sample_work` | Stop every local grant for this project and refuse new ones. |
| `audit` | Display recent activity. Correlate a job by its ID. |
| `quit` | Revoke all local grants and close the console. |

## Windows desktop

Use the optional desktop view instead of the terminal on Windows.

```powershell
node scripts/run-access-console.mjs --demo --desktop
```

Select one job to inspect the exact project, profile, operation, target and
expiry. Only a pending preview enables **Approve once** or **Deny**. Select
**Stop selected job** to cancel one operation, or choose a project and
**Lock project locally** to close that scope. Closing the window revokes all
grants, including queued jobs and pending approvals. The last eight unresolved
deliveries are visible in the lower list. Closing does not reverse a dispatch.

An owner host can import `attachAccessDesktop` from `src/access-desktop.mjs`
and use `const ui = await attachAccessDesktop(host)` in place of
`attachAccessConsole(host)`. Await the private startup handshake before
issuing grants. The fixed Windows PowerShell child receives a value-free
projection through an inherited pipe. Only bounded job decisions, individual
stops, project locks and quit events are accepted. There is no HTTP listener,
file mailbox or command interpreter. The UI shares the operator's OS account,
so protecting the host account and installation files remains essential.
Launch errors or broken channels revoke the controller. No fallback supplies
approval. macOS and Linux retain the terminal interface.

The hidden Windows control test exercises the form's selection, confirmation,
denial, stop and lock logic without displaying it or launching a real job.

```powershell
node scripts/run-access-console.mjs --desktop-self-test
```

Local stop is immediate for admission. Executors must pass the supplied
AbortSignal through to their operations, recheck it before any outbound work,
and call `markDispatched()` immediately before sending. A delivered operation
cannot be recalled. A dispatch without a confirmed result remains
`outcome_unknown` and must be reconciled separately. Remote token revocation
is always reported as unverified. A lock lasts for the lifetime of this
controller. It cannot revoke other processes or persist across restarts.

## Host contract

Use local public slugs for project, profile, account slot, action and target
alias. A trusted operator owns the association between each slot and its
machine account. Provision distinct least-privilege accounts externally.
The controller rejects reuse of a slot across projects or read/write modes.
It cannot attest to permissions granted by an upstream provider. A scope does
not unlock Secrets Manager or switch to another account after a denial.

```js
import { createActionAccess } from './src/action-access.mjs';
import { attachAccessConsole } from './src/access-console.mjs';

// The owner launches a fixed, trusted client and retains its ChildProcess.
// The client must have a private stdout pipe.
const host = createActionAccess({
  profiles: [{
    project: 'demo', profile: 'worker', account: 'demo_reader', mode: 'read',
    actions: [{ name: 'status', alias: 'service', effect: 'read' }],
  }],
});
const ui = attachAccessConsole(host);
const session = host.bindChild({
  project: 'demo', profile: 'worker', child, actions: ['status'],
  ttlMs: 600_000, maxUses: 1,
});
const caller = child.stdout;
const catalog = session.list(caller);
const result = await session.run(caller, { name: 'status', input: {} },
  async ({ signal, markDispatched, input, account, alias }) => {
    // The host validates the schema, resolves only the pinned account and
    // target, and projects the result before returning to the client.
    signal.throwIfAborted();
    markDispatched();
    return { state: 'synthetic' };
  });
session.close();
ui.close();
```

A repository may only narrow an owner's action set. Reuse of a bound stream,
a caller mismatch, a duplicate action, an unknown action or extra grant fields
are errors. The authority object and the callback above belong inside the
trusted host. The serialized client contract never accepts executable code,
a stream object, a PID, account mapping, operator decision or arbitrary URL.

Write actions always require local approval. A read may additionally set
`requireApproval: true`. The console displays project, profile, target,
action, effect, field count and a single-use decision ID. Use narrow action
names and aliases so these labels explain the scope without exposing input.
The host snapshots approved input and rechecks it after the decision and at
dispatch. Only the immutable copy should be used by adapters. A rejected or
aborted request spends its reserved use. Jobs expire after at most an hour.
Approvals time out after 30 seconds by default and cannot outlive the session.

The owner may attach cleanup through `host.onLock(project, closeResources)`.
Cleanup failure is recorded without reopening the gate. Audit and unresolved
outcomes are independent local in-memory rings (256 records each by default,
configurable up to 4096). They contain host-generated correlation IDs, clock,
public labels, and fixed statuses. No request values, response bodies, raw
exceptions, resolver references or persisted audit files. Use `audit` before
closing the process when a review is needed.

## Boundary checks and limits

| Actor | Resolve a value | Change policy | Execute an action |
| --- | --- | --- | --- |
| Agent | No resolver method | No control handle | Named action through its own grant |
| Operator host | Requires a separate SM gate | Local profile provisioning | May issue or revoke grants |
| Installer helper | No vault path | No controller handle | None |

`bindChild` requires the actual Node ChildProcess, its private pipe, a live
captured PID, and the original child lifetime. Changing the stream or losing
the child invalidates the grant. A pipe may be delegated by a compromised
owner or client. This mechanism assumes trusted process creation and does
not prove a separate OS user. For stdio clients that launch their own server,
`bind` pins the existing stream object only. Neither route proves peer
identity for unrelated TCP listeners. The loopback harness is a separate
simulation. Never enable an isolated mode based on this evidence.

The operator and agent remain in the same OS trust domain. A TTY check
rejects redirected input but cannot prove a human owns an emulated terminal.
These controls do not establish `authorization_ready`. The
[platform-specific writer proofs](cross-platform-production-authorization.md)
remain independent. Test CPU and OS boundaries separately on each target.

```sh
node --test test/action-access.test.js test/access-console.test.js test/access-desktop.test.js
```

The tests cover two real child processes, stream substitution, stale grants,
cross-project selection, profile immutability, write refusal, approval races,
timeouts, queue cancellation, post-dispatch ambiguity, log rollover,
redaction, and operator denial on redirected input.

## Separate client identity check

The hosted Linux and macOS jobs start the fixed test client as the existing
unprivileged nobody account. The ordinary runner owns a temporary directory
with two private fixtures. The test requires the kernel to deny reads and
writes to both, then verifies that private stdio still permits just the
projected simulation action. The same-UID control must fail. No machine
token, user creation, persistent service or real policy is involved. No
client input selects a command. This tests that specific process arrangement
and never sets production authorization or attributes identity to HTTP.
