# Agent Credential Bridge 0.2.0

This experimental Windows x64 build includes local action scopes, an MCP
simulation, operator controls, machine diagnostics, and revised browser and
package checks. Keep your existing configuration until the new setup passes
its synthetic checks.

## Upgrade

1. Use a current x64 Node.js installation. Review the
   [Windows instructions](https://github.com/ShredFred/bitwarden-agent-credential-bridge/blob/v0.2.0/docs/phase15-windows-installer.md)
   and check the installer digest against SHA256SUMS.
2. Run `bw-sm presets` and the wizard self-test before considering live setup.
   A simulation uses generated values and does not verify a service login.
3. For approved Secrets Manager use, review the
   [separate SDK license](https://github.com/bitwarden/sdk-sm/blob/main/LICENSE)
   before installing the SDK. No SDK binary is included in this installer.
4. Replace generic approvals with explicit read or write approval, and pass
   selected aliases when starting a machine-backed simulation. Automatic
   pruning has been removed.

## Scope

The Windows installer is unsigned. The checksums and workflow attestation
cover the installer artifact. Local same-user controls do not establish a
separate operating-system identity. The optional GitHub quota pilot requires
separate operator approval. No real vault or provider login was tested.

Only the latest experimental release is supported for security triage.
Use [Discussions](https://github.com/ShredFred/bitwarden-agent-credential-bridge/discussions)
for questions and [private reporting](https://github.com/ShredFred/bitwarden-agent-credential-bridge/security/advisories/new)
for security concerns.
