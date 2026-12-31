# Secrets Manager onboarding and import

This is the canonical operator/agent guide for making **MiViA** and
**private-hq** usable on a Windows, macOS, or Linux machine without putting
tokens or secret values in chat, logs, or agent `process.env`.

Related:

- Install / token paste: [`agent-windows-install.md`](agent-windows-install.md) ·
  [`agent-macos-install.md`](agent-macos-install.md) ·
  [`agent-linux-install.md`](agent-linux-install.md)
- Laptop quickstart: [`windows-laptop-onboarding.md`](windows-laptop-onboarding.md) ·
  [`macos-laptop-onboarding.md`](macos-laptop-onboarding.md) ·
  [`linux-laptop-onboarding.md`](linux-laptop-onboarding.md)
- Key naming rules: [`sm-operational-key-naming.md`](sm-operational-key-naming.md)
- Bindings source of truth: [`samples/operational/bindings-sm.json`](../samples/operational/bindings-sm.json)

## Model (read this once)

```text
Machine account (Freddy Desktop, MacBook, Linux box, …)
  └─ access token  →  DPAPI / Keychain / owner-only file (once)
        └─ allowlisted SM projects
              ├─ MiViA
              └─ private-hq
                    └─ secrets named {project}_{service}_{role}
                          └─ repo bindings alias → policy + class + keys
```

1. **Account boundary** = Bitwarden SM **project** (MiViA vs private-hq).  
   Repo field: `sm_project_id`.
2. **Service** = site/system (`web`, `api`, later `github`, …).  
   Repo field: `alias` + key prefix.
3. **Role** = credential shape (`bearer`, `user`/`pass`, …).  
   Repo fields: `sm_secret_key` (+ `sm_secret_key_password` when needed).
4. Secret **values** never live in git — only names and project ids.

## Onboarding checklist

### A. Human once in Bitwarden SM

1. Create a **machine account** for this PC.
2. Assign projects **MiViA** and **private-hq**.
3. Create an **access token** (Zugriffstoken). Do not paste it into chat.

### B. Local bridge setup (DPAPI / Keychain / owner-only file)

Preferred on Windows: Release Setup EXE → Start Menu **Bitwarden Agent Bridge Setup**.  
Preferred on macOS: `npm run setup:sm:wizard` (dialog; Keychain store).  
Preferred on Linux: `npm run setup:sm:wizard` (zenity/kdialog; `0600` XDG file).

From source:

```bash
npm ci --omit=dev --ignore-scripts
npm run setup:sm:wizard
# or: npm run setup:sm -- --i-approve-sm-machine-setup
```

Paste the token only into the setup window. Cloud is default.

### C. Import real local secrets into SM (preferred)

If this PC already has MiViA / personal-hq secrets under `~\.codex\secrets\`
(DPAPI CliXml or `ConvertFrom-SecureString` `.dpapi` files), import them
**agent-blind** into the allowlisted SM projects. Default is dry-run (no SM
write, no local delete):

```powershell
npm run import:local-to-sm
# when dry-run is all green (add --env-root for a local app repo with .env files):
npm run import:local-to-sm -- --apply --i-approve-secrets-manager-machine-write --env-root "C:\path\to\your-app"
```

Manifest: `samples/operational/local-to-sm-import-manifest.json`  
Local purge stays **disabled** until a later digest-verified gate — old DPAPI
files are kept after a successful apply. See
[`sm-local-purge-later.md`](sm-local-purge-later.md).

Team journey: once SM holds the keys, assign the same machine/project access to
Miriam or Jessica; they run setup once and do **not** need your local DPAPI
files.

### D. Verify the local simulation

Run `npm run seed:sm`. The command uses generated values and never opens a
machine store. See [machine operations](machine-operations.md) for the
separately approved test of a disposable project.

### E. Start the operational bridge

```powershell
npm run start:operational:sm -- --i-approve-secrets-manager-machine-resolve --alias=phq_api
```

Or re-verify the full matrix:

```powershell
npm run live:sm-matrix -- --i-approve-secrets-manager-machine-resolve
```

## Adding a real website / service

1. Pick the SM project (`mivia` or `phq`).
2. Choose a **service** slug (`github`, `heroku`, `intranet`, …).
3. Create keys in **that** Bitwarden project using the naming formula
   (`docs/sm-operational-key-naming.md`), e.g. `phq_github_api_bearer`.
4. Add a binding row in `samples/operational/bindings-sm.json` (or a private
   overlay file) with matching `alias`, `credential_class`, `policy`, and
   `sm_secret_key` / `sm_secret_key_password`.
5. Use the local entry dialog in [operator instructions](sm-secret-entry-dialog.md).
6. Confirm the selected alias against its local fixture. No external login
   is implied by a successful loopback smoke test.

Do **not** store real passwords in the repo. Do **not** put `BWS_ACCESS_TOKEN`
in agent-visible environment variables.

## Import from an existing SM inventory

If secrets already exist in MiViA / private-hq:

1. Rename (or recreate) keys to `{project}_{service}_{role}` when practical.
2. Point bindings at those exact key names.
3. Prefer `npm run import:local-to-sm` when the source is local DPAPI / `.env`.
4. Review conflicts individually. Cleanup of local source files is separate.

## Uninstall / revoke

```powershell
npm run uninstall:sm -- --i-approve-sm-machine-uninstall
```

Also revoke the machine token in Bitwarden SM when the PC should lose access.
Installed product: Windows **Apps & features**.

## Agent hard rules

- Never print tokens, passwords, or secret values.
- Never claim `authorization_ready=true` from SM unlock or seed alone.
- Keep the helper vault-free; resolve only in the Bridge/broker process.
- Use approval flags only on explicit CLI entrypoints — not as library inputs.
