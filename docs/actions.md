# Scoped actions for agents

## Try the local simulation

Run these commands from the installed application directory or a checkout.

```sh
node bin/bridge-actions.mjs catalog
node bin/bridge-actions.mjs explain service_status
node bin/bridge-actions.mjs call service_status
```

The same subcommands are available under `bw-sm`. The only agent action in
this release is `service_status`. The optional last argument is one JSON
object. For example, in a shell with POSIX quoting use
`call service_status '{"max_wait_ms":2000}'`. Accepted wait values are integers
from 100 to 5000. No extra fields are accepted. Omit the argument for the
default of 5000 ms.

The action launches a temporary loopback HTTP API and broker with one
generated fake value. The broker performs the pinned GET, checks the response
for echoes and closes both listeners. A successful response looks like this.

```json
{"ok":true,"value":{"ok":true,"service":"fake-sample-api","target_mode":"simulation"}}
```

A simulation success proves that the local action round trip worked.
It provides no evidence of an external login or operating-system isolation.

## Use from PowerShell

```powershell
$health = & .\scripts\Invoke-BridgeAction.ps1 -Action service_status
if (-not $health.ok) { throw 'service_unavailable' }
$health.target_mode
```

The existing wrapper also accepts
`Resolve-SmSecret.ps1 -Action service_status` in a separate parameter set.
Use the named action for status consumers. Keep the legacy project/key
resolver in trusted operator code only. That legacy parameter set returns
plaintext to the calling pipeline. Never register the resolver as an MCP tool.

## MCP stdio

Configure the client to spawn Node directly with the absolute installation
path and `mcp` as its sole argument after the entrypoint. This JSON fragment
illustrates a desktop client's local configuration.

```json
{
  "mcpServers": {
    "bridge-demo": {
      "command": "node",
      "args": ["/absolute/path/bin/bridge-actions.mjs", "mcp"]
    }
  }
}
```

For clients using TOML configuration the equivalent subprocess configuration is

```toml
[mcp_servers.bridge-demo]
command = "node"
args = ["/absolute/path/bin/bridge-actions.mjs", "mcp"]
```

The server supports newline-delimited UTF-8 JSON-RPC over
[MCP stdio](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio).
It accepts the 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05 handshake
style. The 2026-07-28 path uses per-request protocol metadata and
`server/discover`. It implements ping and the two
[tool methods](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
`tools/list` and `tools/call`. Each connection runs serially. Frames are capped
at 64 KiB. Invalid UTF-8, an incomplete trailing frame or overflow ends the
process. End the stream to close the grant. Requests already in flight have
a bounded timeout. There is no remote listener, dynamic tool registration,
shell, supplied URL, browser control or store search.

Each local demo session is bound to the input stream in the shared
[access controller](action-access.md), with 100 uses and ten minutes at most.
The trusted host chooses the project and action grant. Client metadata cannot
change either. The CLI creates a fresh demo grant on each launch. This is a
simulation limit, not a persistent service quota. The tests drive real
subprocesses with synthetic client messages. They do not install or launch
Codex or Claude.

## Catalog and review

The operational discovery response includes `services[].contracts`.
The Bridge-owned browser lists `contracts` on its own `/contract` endpoint.
These contracts describe their respective broker surfaces. The stdio
catalog contains only reviewed executable actions for its own grant.
Each contract has a version, name, HTTP method and path, input and output
schemas, and fixed error codes. Clients must stop on unknown contract
versions. Inputs are checked before dispatch. Only approved, typed result
fields are returned from an action. Invalid or missing required fields fail
the action.

`explain` uses the caller grant, reviewed policy snapshot and exact input
checks used at dispatch. It does not open a socket, contact a vault or spend
a use. Its decision is informational. A subsequent call rechecks the grant.

`diff` expects a JSON object with `before` and `after` on standard input,
limited to 128 KiB. Each side is one validated policy or up to 64 policies.
The command accepts no file paths. This PowerShell example uses public
sample data and shows that adding a POST requires review.

```powershell
$old = Get-Content -Raw .\policies\sample-fake-service.json | ConvertFrom-Json
$new = $old.PSObject.Copy()
$new.method = 'POST'
@{before=$old; after=@($old,$new)} | ConvertTo-Json -Depth 6 | node bin/bridge-actions.mjs diff
```

Exit 0 means no expansion, 1 means invalid input, and 2 means review is
required. Each expansion identifies a candidate index and changed fields.
Array ordering is irrelevant. Each proposed grant must fit within a single
existing grant, including method, route, target, limits and allowed
operations. Review output contains no credentials or arbitrary policy
contents. The demo action compares its complete policy with its approved
definition before exposing it. Changing a sample file cannot expand the
demo grant. The tool does not approve or install policies for other brokers.

## Operator-only HTTPS pilot

The optional pilot is separate from the agent CLI, PowerShell action and
MCP. It permits one GET to
[GitHub's rate-limit route](https://docs.github.com/en/rest/rate-limit/rate-limit).
Only `limit`, `remaining` and `reset` from the core quota can leave the
operation. There is no user-selectable destination, token name, HTTP method,
query or request body.

1. Use a disposable, dedicated read-only Secrets Manager machine account.
   Its machine allowlist and visible projects must both contain exactly one
   dedicated project. Do not repurpose the existing default projects.
2. In that local installation register the custom project alias
   `github-pilot`, prefix `github_pilot`, mode `read`. The fixed key is
   `github_pilot_quota_readonly`. Only the operator provisions it.
3. Independently verify the machine-account permissions and the disposable
   fine-grained GitHub token. The endpoint requires no extra GitHub
   permissions. The Bridge checks the token family and the selected project
   scope. It cannot infer all actual provider-side permissions from a token.
4. Only after explicit authorization, from a trusted human terminal, run
   `node scripts/read-github-quota.mjs --i-approve-secrets-manager-machine-resolve --i-approve-github-quota-read`.
   Confirm the one-use prompt within 30 seconds. Noninteractive invocation,
   mismatched profiles and incomplete approvals stop the operation.

The operation has a 90-second overall budget and a 10-second network
timeout. HTTPS requires certificate verification. Redirects, oversized or
malformed replies, credential echoes and failed checks return no quota.
After failure, verify the outcome separately before starting another run.
No automatic retry of the GitHub request is implemented. No external
endpoint was contacted by the tests. The pilot still needs separate
authorization and an observed live run to establish interoperability.

## Verification

```sh
node --test --test-concurrency=1 test/action-catalog.test.js test/action-runtime.test.js test/github-quota-pilot.test.js
```
