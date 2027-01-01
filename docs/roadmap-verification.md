# Implementation and verification of the 50 Bridge changes

The numbers identify the original work items. Evidence here is limited to
generated fixtures and isolated local runs. **External** means the integration
code and local tests exist but an acceptance condition requires an additional
system, permission or review. **Scoped** identifies a deliberately limited
capability. The other rows describe local behavior. No row grants access.

## Local baseline before the 0.2.0 hardening pass

The test inventory contained 143 files. Both runs used the project's CI mode
locally, with live probes disabled. Counts include the same cases across
platforms. The browser rows repeat a subset with a required engine.

| Environment | Passed | Failed | Cancelled | Skipped |
| --- | ---: | ---: | ---: | ---: |
| Windows x64, Node 24.13.1 | 657 | 0 | 0 | 46 |
| Ubuntu 24.04.4 x64 in WSL, Node 22.22.1 | 643 | 0 | 0 | 60 |
| Windows, Playwright 1.66.1, Chromium | 33 | 0 | 0 | 0 |
| Windows, Playwright 1.66.1, Firefox | 33 | 0 | 0 | 0 |
| Windows, Playwright 1.66.1, WebKit | 33 | 0 | 0 | 0 |

Skips include other operating systems, optional dependencies, live probes
and native toolchain requirements. The Linux run omitted Playwright.
The Windows operator console also listed and locked a running foreground
demo. The Windows form self-test ran without showing the form.
The Ubuntu package was installed, upgraded from a 0.0.0 fixture and
removed using dpkg with an empty temporary root under an unprivileged user.
The installed CLI entrypoint, wizard self-test and simulated action ran
outside the checkout. The system-wide shell launcher was not activated.

A Windows run of `node scripts/benchmark-bridge.mjs 500` measured a 168.30 ms
cold cycle, 29.13 ms median and 48.80 ms p95. It exercised the synthetic
HTTP and browser-session brokers. The deliberately stuck adapter stopped
after 5007 ms and the restart passed. Server, socket and child counts were
zero before and after the run. RSS increased from 67.6 MB to 237.3 MB.
In a separate 500-cycle diagnostic with explicit garbage collection every
100 cycles, heap use stayed between 12 and 13 MB at those checkpoints and
RSS reached 200 MB.

## 0.2.0 hardening

The previous benchmark above records the baseline. With an origin-bound
one-shot HTTP client for ephemeral loopback services, the controlled
500-cycle Windows comparison measured 20.1 MB RSS growth versus 169.2 MB
before. See the [reproduction steps and measurements](loopback-memory.md).

The [single-use SDK process](sm-sdk-transport.md) now checks its permission
profile and pinned dependencies before the parent dispatches a request.
The [Windows job](windows-contained-demo.md) binds the synthetic service
lifetime to its foreground owner. The [Unix test](action-access.md) checks
a separate client UID against private fixtures on disposable CI runners.
These proofs cover different conditions. None authorizes a live vault.

## Setup and service selection

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 01 | Default onboarding exercises an in-memory store. Prune is rejected. Disposable cleanup needs a separate reviewed selection. | [Seed tests](../test/disposable-seed.test.js) |
| 02 | Disposable writes require a dedicated empty project. Deletion rechecks created IDs and revisions. | [Seed guards](../src/disposable-seed.mjs), synthetic store only |
| 03 | Read and write permissions are distinct across the operator commands. | [Command matrix](../test/sm-operator.test.js) |
| 04 | The pinned SDK receives values over private IPC. No CLI secret arguments or fallback on missing SDK. | [Worker tests](../test/sm-sdk-worker.test.js), [transport](sm-sdk-transport.md) |
| 05 | Receipts distinguish saved, missing and unknown fields. No automatic replay. | [Workflow tests](../test/sm-operator.test.js) |
| 06 | Discovery reports credential source, simulated target, external contact and isolation separately. | [Operational bridge](../src/operational-bridge.mjs) |
| 07 | Selection happens before token collection. SM startup requires explicit aliases. | [Operational tests](../test/operational-bridge.test.js), [CLI options](../test/operational-watch.test.js) |
| 08 | Windows payload includes executable launchers, presets, setup, upgrade and removal logic. | **External** · [Package tests](../test/platform-delivery.test.js) stage a detached payload. A fresh Windows VM and Inno Setup lifecycle are outstanding. |

## Local trust and access

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 09 | Read profiles reject writes. Account selection is fixed by the trusted owner. | **Scoped** · [Access tests](../test/action-access.test.js). Separate real identities require independently provisioned accounts and local stores. |
| 10 | A parent can bind a grant to a spawned child and its private pipe. | **Scoped** · [Two-process test](../test/action-access.test.js). HTTP clients are outside this binding. |
| 11 | Each grant restricts project, caller, action, lifetime and use count. | [Controller](../src/action-access.mjs) |
| 12 | Local locking cancels queued and running work and records uncertain dispatch. | [Locks and races](../test/action-access.test.js), [foreground shutdown](../test/operational-watch.test.js). Remote revocation stays separate. |
| 13 | Time-limited approval binds a single request snapshot. Parameter changes fail closed. | [Console](../test/access-console.test.js), [desktop](../test/access-desktop.test.js), [controller](../test/action-access.test.js) |
| 14 | Identical service names can use independent project scopes. File policy can only narrow approved rights. | [Action runtime](../test/action-runtime.test.js) |
| 15 | Bounded in-memory events identify the operation, project label, action, time and result. | [Audit rollover tests](../test/action-access.test.js). Events expire on exit. |
| 16 | Agent, owner and helper permissions are reported separately from platform evidence. | **External** · [Platform proof plan](cross-platform-production-authorization.md), [gate tests](../test/cross-platform-production-authorization.test.js). No distinct OS principal has been certified. |

## Actions

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 17 | Versioned contracts describe inputs, results and errors. Unknown versions fail. | [Catalog](../src/action-catalog.mjs), [tests](../test/action-catalog.test.js) |
| 18 | MCP stdio exposes the single simulated service_status action. | **Scoped** · [Codex and Claude protocol fixtures](../test/action-runtime.test.js). No client installation or account modification. |
| 19 | Offline explain and execution share validation. | [Runtime](../src/action-runtime.mjs) |
| 20 | Policy comparison ignores reordering and blocks unreviewed privilege expansion in the demo runtime. | [Policy tests](../test/action-catalog.test.js) |
| 21 | Each action rejects extra fields, invalid types and out-of-range values before dispatch. | [Runtime tests](../test/action-runtime.test.js) |
| 22 | Response projection drops unrelated fields and refuses malformed required fields. | [Projection tests](../test/action-catalog.test.js) |
| 23 | A PowerShell consumer can use an action instead of handling a value. | [Consumer](../scripts/Invoke-BridgeAction.ps1). Legacy project/key resolution remains restricted to trusted callers. |
| 24 | An operator-only pilot pins GitHub HTTPS GET /rate_limit, disallows redirects and returns only quota fields. | **External** · [Mocked tests](../test/github-quota-pilot.test.js), [live conditions](actions.md). No service token or request to GitHub's quota endpoint was used. |

## Operator experience

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 25 | Doctor reports individual prerequisites, optional tools and remedies. Live checks require separate approval. | [Diagnostics](../test/machine-operations.test.js). Node is needed to launch the CLI. |
| 26 | Add and remove custom profiles for already allowed projects without modifying source. | [Third project fixture](../test/machine-operations.test.js) |
| 27 | Ensure requests only required missing fields and verifies the result. | [Operator tests](../test/sm-operator.test.js) |
| 28 | The preview and result use the same username visibility choice. Default is private. | [Entry workflow](../src/sm-secret-entry-workflow.mjs), [visibility tests](../test/macos-secret-visibility.test.js) |
| 29 | The Windows dialog pumps events during slow saves and honors cancellation between fields. | [WinForms test](../test/windows-sm-entry-progress.test.js). macOS and Linux GUI behavior still needs native manual confirmation. |
| 30 | Local search limits displayed names and returns only summary information to the caller. | [Search tests](../test/sm-secret-name-search.test.js). Broad lookup requires a single visible project. |
| 31 | Note checks return true, false or unknown. Text is withheld. | [Metadata tests](../test/sm-sdk.test.js) |
| 32 | Export and compare public sample slots on another installation without transferring rights. | **Scoped** · [Two simulated configurations](../test/machine-operations.test.js). Custom projects and real credentials are excluded. |
| 33 | Rotation previews impact, verifies the candidate, requires activation, rechecks configuration and verifies readback. | [Rotation tests](../test/machine-operations.test.js). Remote revocation remains manual. |

## Runtime and operations

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 34 | Per-project queues and local cross-process slots limit concurrency and release cancelled requests. | [Queue tests](../test/sm-operation.test.js) |
| 35 | Batched lookup lists identifiers once per selected project. Duplicate names stop resolution. | [Batch tests](../test/sm-sdk.test.js) |
| 36 | Token collection and SDK requests consume the same deadline. Worker cleanup is bounded. | [Deadline tests](../test/sm-operation.test.js), [launcher timeout](../test/inherited-launcher-transfer.test.js) |
| 37 | Only recognized transient reads retry within the remaining budget. Writes never auto-retry. | [SDK tests](../test/sm-sdk.test.js) |
| 38 | Fixed phase labels, durations and outcomes identify slow operations without raw responses. | [Timing tests](../test/sm-operation.test.js) |
| 39 | Revision and identity checks reject stale previews before mutation. | **Scoped** · [Write tests](../test/sm-sdk.test.js). [A remote write can still race the final check](sm-sdk-transport.md). |
| 40 | Synthetic endurance runs capture cold start, median, p95, RSS, resources, stuck adapter cleanup and restart. | [Benchmark](../scripts/benchmark-bridge.mjs). No production latency or long-term memory guarantee. |
| 41 | Interactive console and optional Windows view show jobs and support selective cancellation. | [Console](action-access.md), [single-service supervision](machine-operations.md). Multiple concurrent jobs were exercised using synthetic children. |

## Browser, CI and distribution

| ID | Delivered behavior | Evidence and limits |
| --- | --- | --- |
| 42 | Two-stage login waits for both permitted navigation and document commit. Unexpected challenges stop the workflow. | [Staged browser tests](../test/bridge-browser-staged.test.js) |
| 43 | The recognized landing view projects only an allowed state. | [View parser](../src/bridge-browser-view.mjs) |
| 44 | The screenshot route clips an approved region, requires masking and rejects unknown layouts or active input. | [Browser integration](../test/bridge-browser-staged.test.js) |
| 45 | Public-target preflight validates offline without opening the target or authorizing access. | [Preflight tests](../test/public-browser-preflight.test.js) |
| 46 | Recursive test discovery rejects unidentified files. Fixture exceptions are explicit. | [Inventory](../scripts/test-inventory.mjs), [delivery tests](../test/platform-delivery.test.js) |
| 47 | CI schedules 3 operating systems across Node 20, 22, 24 and 26. | **External** · [CI](../.github/workflows/ci.yml). The full hosted matrix has not run. |
| 48 | A required browser group launches its selected engine and fails on absence. | [Runner](../scripts/run-tests.mjs). Chromium, Firefox and WebKit exercised locally. |
| 49 | Release checks tie version, commit, test evidence, package digest and macOS signature to publication. | **External** · [Delivery tests](../test/platform-delivery.test.js), [package guide](native-packaging.md). No signing, release execution or publication. |
| 50 | Native build scripts generate Ubuntu amd64 and macOS packages without a background service. | **External** · [Native builder](../scripts/native-package.mjs). Linux rootless lifecycle exercised. Clean-machine and macOS runs remain outstanding. |
