# Secrets Manager entry and presence checks

Use `bw-sm` to check a service and open the native entry dialog. Paste credentials
only into that local dialog. A command line, chat message, issue or log must
never contain the value. Run from source with `npm run bw-sm -- <command>`.

## Choose the operation

| Command | Scope and result |
| --- | --- |
| `bw-sm presets` | Lists bundled form names offline. |
| `bw-sm exists mivia mivia_demo_user --approve-read` | Checks one exact key. Ambiguous results stop the operation. |
| `bw-sm exists mivia prefix:mivia_demo_ --approve-read` | Reports presence and count only. |
| `bw-sm search mivia demo --approve-read` | Opens a local names-only dialog. The CLI reports count and truncation only. |
| `bw-sm note mivia mivia_demo_user --approve-read` | Returns `note_present` as true, false or null. Null means the status could not be established. There is no option to return note contents. |
| `bw-sm ensure klicktipp --approve-read` | Reports missing required fields for a preset, without opening a dialog. |
| `bw-sm ensure --project mivia --service demo --approve-read --approve-write` | Prompts only for missing required fields, creates them with overwrite protection and checks the full set again. |
| `bw-sm ask klicktipp --approve-write` | Opens the preset for intentional creation or replacement. |
| `bw-sm ask-pair --project mivia --service demo --approve-write` | Opens a username and password form for intentional creation or replacement. |

Use the machine-local project alias. The configured prefix determines the
generated keys for `ask-pair` and `ensure`. A read profile cannot start a
write dialog. Missing or unknown profiles never select a fallback project.

The long forms are `--i-approve-secrets-manager-machine-resolve` and
`--i-approve-secrets-manager-machine-write`. Read permission cannot authorize
a prompt. Write permission covers the metadata preview necessary for a write.
Only `ensure` combines both explicit flags. The older `--approve` and `-y`
aliases remain available solely for `exists`, `note` and `search`.

Search uses a 3–64 character query with at least three letters or digits.
The default mode matches a substring. `--mode prefix` and the limited
`--mode regex` are optional. The local display shows up to 20 names. Results
never select a target for a later write. A broad listing may require an
account restricted to one project and a bounded inventory. Use an exact
presence check if the provider cannot verify that scope.

## Review visibility and intent

The native dialog shows which fields would be created or updated and whether
a value will be visible to the agent. Usernames are private in `bw-sm` by
default. The agent can use the project and key names to identify the account.
For a non-sensitive public username, the operator can explicitly choose
`--public-user`. It applies only to allowed text fields in the preset or
generated pair. Password fields always remain private.

The lower-level `npm run sm:secret-entry -- --i-approve-secrets-manager-machine-write --form-file path/to/form.json`
accepts a value-free form with up to eight fields. Its version 1 schema keeps
the existing text field default of public. Set `"secret": true` explicitly
for every private text field. Public values have a 256-character cap. The
dialog presents actual field visibility separately from caller-supplied hints.

## Handle interruptions

On Windows, use **Stop** while saving. On macOS or Linux, close the progress
window. The active field can finish. No subsequent field starts after the stop
request has been processed. The operation has a ten-minute overall budget.
Closing or losing a dialog cannot undo a request already sent.

- `written` contains confirmed saves. `actions` maps each to `created` or
  `updated`.
- `unknown` identifies requests without a definitive outcome. Recheck those
  keys before doing anything else. A lost native receipt can make the whole
  selection uncertain.
- `pending` lists fields without a confirmed write or unresolved request,
  including omitted optional fields.
- `live_secret_written` is true if at least one save was confirmed, null if
  there were only uncertain saves, and false when no save took place.
- `complete` on successful `ensure` means all required names were confirmed.
  A failed follow-up check returns `verification_failed` and retains the
  receipt for confirmed saves. Presence alone cannot establish that an
  updated value matches what was entered.
- `timings` contains bounded phase durations and outcomes. Partial operations
  never return public values.

For a new account, rerun `ensure` with read approval. If any fields remain
missing, use a fresh write approval and enter only those missing values.
For changes to an existing account, verify its state with the operator before
a new intentional update. Revision checks detect changes since preview but
cannot guarantee atomicity across unrelated writers on another machine.
