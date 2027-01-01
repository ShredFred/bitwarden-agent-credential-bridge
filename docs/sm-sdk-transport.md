# Secrets Manager SDK transport

The existing adapter in `src/secrets-manager-bws-adapter.mjs` now delegates all
credential operations to the pinned [Bitwarden Secrets Manager Node SDK](https://www.npmjs.com/package/@bitwarden/sdk-napi/v/1.0.0).
Run `npm ci` in the checkout. The native package is available for Windows x64,
macOS x64 and arm64, and glibc Linux x64. A missing or mismatched SDK fails
closed. The old executable lookup remains for diagnostic compatibility only.
There is no CLI fallback for a credential operation.

## Trust boundary

The platform store and operator approval gates still apply. The adapter sends
one bounded request over an inherited IPC channel to a disposable Node process
running Bridge code. The SDK runs in that process, without a state file. No
token, value or note goes in the worker's process arguments or environment.
The worker inherits no console streams or parent Node flags. Native logs and SDK
exception messages cannot reach the caller through stderr. The parent cancels
the worker on timeout or abort. This remains a same-user process with no
claim of isolation from an administrator or a hostile peer under that account.

The parent and child verify the installed SDK against SHA-256 pins for the
wrapper, schemas, binding loader, two manifests and platform addon. Paths
must resolve inside this installation. The parent rejects linked files.
The child uses the [Node permission model](https://nodejs.org/api/permissions.html)
with exact read grants. The SDK loader probes one missing local addon path
and, on macOS, one additional missing universal path. A file at either
probe location prevents startup. There is no Node file-write grant, worker
thread permission or subprocess permission. Unsupported Node builds fail
closed. The native addon requires an explicit addon grant.

Before dispatch the child checks its effective Node permissions, loads the
verified SDK and signals readiness. The parent transfers one request only
after that signal. A lost write after dispatch has an uncertain outcome.
A child waiting for its first request exits after ten seconds. Worker cleanup
uses the remaining operation budget, capped at 250 ms. V8 old-space and
semi-space limits of 96 and 4 MiB respectively limit JavaScript allocations.
They do not cap native memory, total RSS or CPU usage.

The SDK's native code, application files and Node installation are trusted.
These controls cannot confine native code or prevent changes by a concurrent
privileged writer. They establish neither a network firewall nor a distinct
OS identity. Keep installation permissions and machine-account scope tight.
To update the pins, verify each upstream tarball against the npm lock's
SHA-512 integrity and recompute SHA-256 over the listed files before review.
Do not place package archives or binaries in this repository.

Cloud endpoints are the default. A validated HTTPS server URL supplies the
`/api` and `/identity` roots. An explicit HTTPS API and identity pair takes
precedence. User information, query strings, and fragments are rejected.
Do not pass process-specific URLs, commands or paths to the adapter.

The legacy `Resolve-SmSecret.ps1 -Project ... -Key ...` route still returns
plaintext to the trusted wrapper over a private pipe. Never expose that
command or its stdout as an agent tool. Use `Resolve-SmSecret.ps1 -Action service_status`
for the projected local demonstration.

## Lookup and grants

Startup checks the entire alias set before collecting a token. Each selected
project needs a single identifier lookup per batch. For example, a username
and password are read in one batch. The operator specifies each selected
service with `--alias=<name>` on `start:operational:sm`. The selection cannot be
empty. Startup clears its transient value map once the brokers have their
inputs. The SDK generates no reusable session cache.

SDK 1.0.0 lists secret identifiers by organization. These identifier records
do not establish the project. The adapter obtains the organization from the
approved project, limits matches to the requested keys, then checks every
returned secret against its organization, project, key and identifier before
use. Duplicate keys, including duplicates across grants, fail closed. Grant
only the intended project to each machine account to limit exposure inside the
worker. Even a targeted lookup can return metadata for other authorized
projects to the SDK. No cross-project values are returned to the caller.

Broad name listing requires exactly one visible project. It refuses more than
100 identifiers and checks record bindings inside the worker, which can read
the matching values even when returning only identifiers and names. For
multi-project accounts or larger inventories, specify exact keys instead.
Note status returns a boolean. Wizard verification counts only the requested
project IDs and requires access to each of them. The diagnostic
`projects_listed` does not count unrelated projects.

## Time, load and diagnostics

A shared Unix millisecond deadline covers queueing, token collection, SDK
login, lookup, retries and writes when supplied by the caller. The adapter's
default maximum is 90 seconds. `BWS_BRIDGE_BWS_TIMEOUT_MS` bounds that maximum
to 1,000 through 600,000 milliseconds. The Windows probe additionally uses
the smaller of the remaining budget and `BWS_BRIDGE_SM_TOKEN_PROBE_TIMEOUT_MS`
(default 60 seconds). The caller can shorten the budget. The worker reserves
cleanup time before that deadline. Only structured transient read failures
are retried, at most twice, with jitter. Opaque native errors, permission
denials, invalid data and uncertain writes are never retried automatically.

Each process queues up to 32 waiting jobs in FIFO order per profile with two
active jobs. Local-config clients additionally share two exclusive slots per
project across processes. Token probes share a separate pair per machine.
Writers take one exclusive slot per project. Slot files beside the machine
configuration are empty and removed on normal completion, abort and timeout.
After a hard host interruption, check for surviving jobs before manually
clearing stale `.sm-*.lock` files. No running lock is reclaimed automatically.
Cross-process admission uses polling and has no guarantee of FIFO ordering.

The optional timing array includes fixed phase names, elapsed milliseconds and
an outcome. The `sdk` measurement includes child startup and nested phases.
Do not sum parent and child timings. Diagnostics exclude provider responses,
paths, credential names, identifiers and values.

## Updating an existing entry

A new entry defaults to create-only. The entry dialog takes a metadata preview
before a change. The adapter rechecks the exact record and a digest over its
identity and server revision immediately before mutation. A missing revision,
a changed record, a duplicate match or a missing prior entry stops the update.
Local imports may create new entries only. A changed value is never retried
after dispatch. A lost response means the outcome is unknown. Recheck the
record before any decision to retry.

The SDK does not expose an atomic compare-and-set. The last check and the
server write are separate operations. Another host or an external writer can
race the write. Revision precision is limited to the SDK's JavaScript Date.
Neither creation uniqueness nor a collision-free update can be guaranteed
against independent writers.

## Verification

Run `node --test test/sm-sdk.test.js test/sm-sdk-worker.test.js test/sm-operation.test.js`.
All cases use generated data, isolated temporary config paths and injected
clients. The IPC fixture runs a real child with synthetic SDK files and fixture-local pins. A separate installed-SDK test checks readiness and disconnect without logging in.
No test connects to an operator account or establishes live compatibility.
