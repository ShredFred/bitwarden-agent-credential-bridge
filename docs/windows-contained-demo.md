# Windows foreground process containment

On Windows x64, run the launcher from a trusted checkout or installation
with a trusted Node.js 20+ on PATH. Use a fresh PowerShell process. The
first command checks both shutdown paths. The second runs the service.

```powershell
powershell.exe -NoProfile -NonInteractive -File .\scripts\start-windows-contained-demo.ps1 --self-test
powershell.exe -NoProfile -NonInteractive -File .\scripts\start-windows-contained-demo.ps1
```

The foreground command starts only the synthetic `demo_bearer` broker.
Append `/services` to the reported loopback discovery URL for its contract.
The service stops after ten minutes or when the owner exits. Use Ctrl+C
to stop it sooner. There is no background job, installed service, real
credential or machine-account lookup.

The dedicated owner creates an unnamed Windows Job Object with a single
active process limit and a non-inheritable handle. The fixed Node child
starts with only SystemRoot supplied in its environment. It waits for a
private startup message before importing the broker or opening a listener.
The owner sends that message only after assigning and verifying the child
in the job. A denied assignment or an incompatible outer job stops startup.
The child has a 15-second startup deadline. No caller path, command,
credential, binding or alias is accepted.

On an orderly stop, the child closes its listeners. The Windows
[kill-on-close limit](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_basic_limit_information)
bounds the child lifetime if the owner disappears. The self-test also
closes the job without sending stop or closing the input pipe, and waits
for the child to exit. Run `node --test test/windows-contained-demo.test.js`
to check the two listeners after abrupt owner termination.

This is opt-in lifetime containment. The trusted launcher, Node installation
and scripts run under the same Windows account. The process limit applies
after assignment. This does not isolate memory or filesystem access under
another principal, authenticate loopback HTTP clients or change
`authorization_ready`. The [distinct-writer proof](phase5h2-windows-helper-evidence.md)
remains independent.
