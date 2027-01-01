# Machine operations

Use a trusted local terminal. In a checkout replace `bw-sm` with
`node bin/bw-sm.mjs`. For package prerequisites and SDK terms see
[native packaging](native-packaging.md) and [SDK transport](sm-sdk-transport.md).
Never paste a token into a command, issue, log or agent conversation.

## Check the installation

Run `bw-sm doctor` for platform, Node, SDK, optional legacy CLI, dialog,
machine configuration, token store presence and a synthetic loopback check.
This command requires Node itself to start. Presence alone does not establish
token validity. A missing optional CLI or UI does not fail the whole report.
A GUI availability check is a hint, not a full interaction test. After separate
approval, `bw-sm doctor --approve-read` checks project visibility with the
configured account. It does not test external service logins.

`npm run seed:sm` uses generated data in memory. It never writes to a vault.
The old prune command is rejected. Keep disposable tests separate from setup.
The optional disposable seed path requires its own dedicated machine,
project and operator approvals. It must never point to a personal or company
project. See [the seed safeguards](../src/disposable-seed.mjs).

## Configure a project

The graphical wizard supports the built-in projects. For a custom set on a
new machine, an authorized operator can use the interactive terminal route
`npm run setup:sm -- --i-approve-sm-machine-setup`. Enter a local machine
label, then the comma-separated set of allowed project UUIDs. An empty
selection chooses both built-ins. Enter the token only at the hidden prompt.
This changes the local configuration. For an existing installation, review
the entire allowlist before replacing it. The CLI route uses default cloud
endpoints. Preserve any non-default endpoints via the appropriate wizard.

- Run `bw-sm profile add` for a project already present in the machine
  allowlist. Choose a unique alias, project UUID and key prefix. Prefer
  the default read mode. Confirm the exact alias when prompted.
- Run `bw-sm profile remove` to remove a custom mapping. Removal does not
  revoke server-side rights or edit the allowlist. Built-ins are reserved.
- Up to 16 custom mappings live in `sm-projects.json` beside the machine
  allowlist. They cannot change the server or grant a new project.
  The two built-in mappings allow write requests subject to the separate
  operator approval and actual account permissions.
- Use distinct least-privilege machine accounts and separate local user
  stores when the trust domains must be independent. One installation
  resolves through its configured account. A profile is a local limit,
  never evidence of a separate remote identity.

See [entry and checks](sm-secret-entry-dialog.md) for missing fields,
private previews, names-only search and the handling of partial writes.

## Compare a second machine

Run `bw-sm device export` on the reference installation. Transfer the
resulting JSON to the other machine outside the repository. Supply that
JSON to `bw-sm device compare` on standard input. For example, in
PowerShell use `Get-Content -Raw .\slots.json | bw-sm device compare`.
The report names missing public sample service aliases. A successful
comparison only checks those aliases against the local project allowlist.
It neither transfers nor verifies credentials, endpoints, custom projects,
machine IDs, user permissions or target health. Configure each machine
independently. The input limit is 4096 bytes.

## Replace the local token

A human operator runs `bw-sm rotate --approve-rotation`. Review the affected
slots and project count, type `CHECK` and supply the candidate at the hidden
prompt. A failed preflight leaves the store unchanged. Type `ACTIVATE` only
after review. The bridge rereads machine settings before writing, then reads
the token back and checks project visibility again.

If `activated` is null, the local write outcome is uncertain. If it is true
and `verified` is false, the new state has not been verified. In either case
stop and check the local installation before any further changes. There is
no automatic rollback, retry or remote revocation. Keep the old credential
available through the authorized recovery route until all consumers have
been checked. Revocation in Bitwarden is a separate operator decision.

## Supervise a foreground service

For a synthetic test run `npm run start:operational -- --alias=demo_bearer --console`.
On Windows, `--desktop` selects the local operator window. Use one view
and exactly one service alias. The same view flags work with the separately
approved `start:operational:sm` command. The UI must start before token
collection. The alias identifies the foreground job in the operator view.

Stopping the job, locking the alias, closing the view or reaching the
ten-minute deadline shuts down the foreground process. This limits the
service lifetime. It cannot revoke a remote token or authenticate clients
of an HTTP listener. Both operational modes use loopback targets. See
[access controls](action-access.md) for private child-process sessions
and [scoped actions](actions.md) for the separate MCP interface.
