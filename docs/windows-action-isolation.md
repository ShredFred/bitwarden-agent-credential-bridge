# Windows MCP with separate accounts

This opt-in x64 transport is available from the source checkout after v0.2.0.
It serves the existing simulation catalog through a single local named pipe.
Only the owner runs the Node broker. The agent runs under a **different,
non-administrator Windows account** and needs only the client executable.
There is no vault pairing, HTTP discovery endpoint or credential handoff to
the client. The sole action is the synthetic service_status read.

## Run

Use existing independent accounts. Keep the owner checkout, Node installation,
policy and private data outside directories writable by the agent. Grant no
debug, backup or administrative privileges to the agent. Do not share a
Windows login, a writable installation or a service identity with unrelated
workloads. Check each account's SID separately with the following command.

~~~powershell
[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
~~~

From the owner's trusted checkout, build with Windows PowerShell and the
.NET Framework 4.8 x64 compiler. Give the agent a read-only copy of
dist\windows-actions\WindowsActionPipe.exe. Start the owner with the agent's
account SID. Use a fresh session for each client.

~~~powershell
powershell.exe -NoProfile -File .\scripts\build-windows-actions.ps1
node .\scripts\windows-actions.mjs <agent-SID>
~~~

Replace the placeholders before running. The owner prints pipe_pid on stderr.
This local rendezvous number identifies the pipe process for this session.
It is neither a credential nor evidence to publish. Configure the agent's
MCP stdio client under the separate account with this command and arguments.

~~~text
WindowsActionPipe.exe connect <owner-SID> <pipe_pid>
~~~

Keep stdin open while awaiting replies. The client and owner must be on the
same machine. Connections time out after 10 seconds on the client and startup
after 90 seconds on the server. An admitted session lasts at most ten minutes.
EOF closes the session. A refused handshake consumes that listener. Restart the
owner for another session. No fallback to a same-account transport occurs.

## What is checked

The owner creates the first and only pipe instance, rejects remote clients
in the kernel and restricts the DACL to its own SID and the selected client.
The client validates the kernel server PID and pipe owner before sending the
handshake. The owner checks the kernel client PID on both sides of the identity
check and compares the connection token's user SID with the configured SID.
It refuses its own user and enabled administrator group membership. The
identity check runs at identification level. No broker code executes under
the client's identity. Existing MCP limits, policy and projection still apply.

The Windows Node 24 CI job runs a one-use client under a fresh virtual service
account on a hosted VM. It requires denied read and write opens for two existing
owner files, denied process memory and handle rights on the broker and pipe
processes, denied out-of-scope calls and the projected status result. It checks
file contents after the run and removes the service and fixtures. Local tests
cover wrong identities, including the owner connecting directly to the pipe.

This is separate from the [Job Object launcher](windows-contained-demo.md)
and [writer authorization](phase5h2-windows-helper-evidence.md). It does not
move existing desktop, browser, SDK or loopback sessions to another account,
provision accounts, attest arbitrary filesystem ACLs or establish production
authorization. An administrator or a compromised owner remains trusted.
