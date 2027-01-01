# Windows installer

Build and release requirements are in [Native packaging](native-packaging.md).
Use a current x64 Node.js installation (minimum 20). Inno Setup checks the
interpreter's version, architecture and exit code before writing files.

1. Run the reviewed Setup EXE as the intended Windows user. It installs the
   application for that user and does not change the system PATH.
2. Open **Bridge CLI** in the Start Menu. The working directory contains
   `bw-sm.cmd`. Run `bw-sm presets` or `node scripts/run-sm-wizard.mjs --self-test`
   without a checkout. The self-test constructs the form off-screen and
   round-trips a synthetic value in a disposable directory.
3. **Start Bridge Simulation** runs local generated test services in the foreground.
4. Only for approved Secrets Manager use, review the SDK terms and open
   **Setup Bridge**. The first run offers a separate SDK download from npm
   using the packaged lockfile. Offline setup is documented in [Native packaging](native-packaging.md).
   Enter a machine token only in the local setup window.
5. For an upgrade, remove the managed SDK first if the lock changed, run
   the new installer and reinstall the pinned SDK from the new lock.
   A previous machine-wide installation must be handled separately.
6. Windows **Apps & Features** runs the uninstaller. It attempts to remove
   unchanged managed SDK files and the current user's local SM token and
   allowlist. It does not revoke a remote token. Review any retained files
   before manual cleanup.

No signed Windows executable is claimed. Verify checksums and release
attestations before running Setup.
