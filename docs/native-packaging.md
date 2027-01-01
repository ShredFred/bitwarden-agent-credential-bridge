# Native packaging and verification

## Test paths

`npm ci --omit=dev --ignore-scripts` installs the locked runtime. `npm test`
and `npm run test:ci` share one recursive test inventory. Every conventional
`.test.js`, `.test.mjs` or `.test.cjs` belongs to the all-platform group.
Fixture-only paths must be explained in `scripts/test-inventory.mjs`.
Other files under `test/` stop the run. Platform-specific native cases
may skip outside their supported host. Read the skip counts in each job.

CI covers Node 20, 22, 24 and 26 on Windows x64, Ubuntu 24.04 x64 and macOS.
The separate browser matrix installs Playwright 1.66.1 transiently and runs
`npm run test:browser` once per browser with `BRIDGE_REQUIRED_BROWSER` set
to chromium, firefox or webkit. The selected engine must actually launch.
All browser login tests use synthetic local pages.

## Native builds

In a clean checkout, run `node scripts/native-package.mjs build`. Windows
requires Inno Setup 6 installed in its standard Program Files (x86) directory.
Ubuntu requires dpkg-deb. macOS requires pkgbuild. The builder reads Git's
tracked file list, stages the application under `dist/`, and writes to
`dist/installer/`. Use a fresh checkout for subsequent builds. The 0.0.0
fixture exercises an upgrade of the same source with an earlier version. It
does not demonstrate migration from a historic release and must never ship.

No service or auto-start job is installed. No SDK binaries are distributed.
A native package carries its dependency manifest and lock. The SDK has
separate terms. Obtain the necessary review and rights for the intended
usage before running the SDK installer or distributing the application.
For Windows, see [Setup and upgrade](phase15-windows-installer.md).

## Unix installation

Install Node.js 20+ and npm with a trusted, administrator-managed path.
Use an appropriate native installer for the reviewed artifact.

| Target | Install | Application directory |
| --- | --- | --- |
| Ubuntu 24.04 amd64 | `sudo dpkg --install ./agent-credential-bridge_VERSION_amd64.deb` | `/usr/lib/agent-credential-bridge` |
| macOS Apple silicon | `sudo installer -pkg ./agent-credential-bridge-VERSION-macos-arm64.pkg -target /` | `/Library/AgentCredentialBridge` |

On macOS open a new login shell so the paths.d entry is effective. Both
platforms expose `bw-sm presets`. From the application directory, the command
`node scripts/run-sm-wizard.mjs --self-test` tests setup with generated data.
The interactive wizard uses the same command without `--self-test` and
requires separate authorization.

### Operator-managed SDK

From the installed application directory run `node scripts/installed-sdk.mjs --install`
as the install owner. Use a trusted admin shell on Unix for that command only.
Append `--offline` to install exclusively from an already populated npm cache.
The installer uses `npm ci --omit=dev --ignore-scripts` in a fresh directory,
loads the native client without logging in, and records the managed file
digests. Unknown or modified dependency trees stop the operation.

Before updating the package or removing the application, run
`node scripts/installed-sdk.mjs --remove` as the installation owner. Reinstall
the SDK after updating. To uninstall on Ubuntu run
`sudo dpkg --remove agent-credential-bridge`. On macOS run
`sudo /Library/AgentCredentialBridge/uninstall`. Unix removal leaves per-user
state alone. Explicit local state cleanup and remote revocation are separate
operator operations.

## Package evidence

CI tests native packages on disposable hosted runners only. It installs
the version fixture, confirms the exact launcher and generated loopback
action before installing the SDK, then checks the cached SDK, presets and
synthetic wizard. It repeats these checks after the upgrade, then removes
the application. Both installer digests must match before and after the
run. The signed status in the evidence identifies macOS package signing
only. Passing a smoke test does not grant production authorization.

CI retains the per-platform `*.tested.json` receipts for seven days.
Each receipt binds the tested package and fixture digests, commit, version,
platform, architecture and ordered installation, upgrade and removal evidence.
Ordinary CI does not upload the installers. A Windows-only release uses
`windows-manifest` to validate Windows evidence. The separate multi-platform
release always uses `manifest`, which also requires Linux and signed macOS
evidence.

## Windows release

An annotated version tag on reviewed main history starts the
[Windows workflow](../.github/workflows/windows-installer-release.yml).
It runs CI, builds the installer, tests the exact bytes on a fresh Windows
runner, checks its evidence and attaches provenance and checksums to a GitHub
prerelease draft. Final publication follows the
[maintainer checklist](public-release-checklist.md), including the rights
review for the intended distribution. The upstream SDK binary is not bundled.
Windows publication does not require Apple's signing infrastructure.
For a planned multi-platform release coordinate the two workflows before
creating a release with the same tag.

## Optional reviewed multi-platform release

Local macOS test builds are unsigned. The release builder requires a Developer ID
Installer identity and checks the signed package again on a fresh runner.
Signing and Apple notarization are separate. No notarization is asserted.

After publication review, run [Reviewed native release](../.github/workflows/reviewed-native-release.yml) against an existing
`vMAJOR.MINOR.PATCH` tag on reviewed main history. This workflow requires:

- A matching package and lock version, and an exact reviewed commit in the
  repository variable `BRIDGE_SDK_RELEASE_APPROVED_COMMIT`.
- Protected deployment environments `native-release-build` and
  `native-release-publish` with mandatory reviewers and tag restrictions.
- An isolated, ephemeral Apple silicon signing runner in the
  `bridge-protected-release-only` group, restricted at the organization
  level to this reviewed release workflow. Never expose a signing runner
  to pull requests or untrusted workflow revisions. If this isolation
  cannot be enforced, do not enable the runner.
- A pre-provisioned signing identity named by the non-secret repository
  variable `BRIDGE_INSTALLER_IDENTITY`. No certificates or credentials
  are imported by the workflow.

The release job reruns all CI combinations and verifies exact artifacts
before and after native smoke tests. It checks each downloaded digest
and commit, emits `provenance.json` and `SHA256SUMS`, creates a
[GitHub artifact attestation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)
and verifies the tag and checksums again before creating a prerelease.
Check a downloaded file with `gh attestation verify FILE --repo ShredFred/bitwarden-agent-credential-bridge`
and verify the published checksum. A workflow definition alone supplies no
evidence of a successful run.
