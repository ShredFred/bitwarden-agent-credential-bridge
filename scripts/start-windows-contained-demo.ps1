# Windows-only. This launcher has no command, script, credential or profile argument.
# Use a dedicated powershell.exe -NoProfile -File process.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$selfTest = $args.Count -eq 1 -and $args[0] -ceq '--self-test'
if ($args.Count -ne 0 -and -not $selfTest) {
    [Console]::WriteLine('{"ok":false,"code":"invalid_arguments"}')
    exit 1
}

$exitCode = 1
$job = $null
$child = $null
$started = $false
$assigned = $false
try {
    if ([Environment]::OSVersion.Platform -ne 'Win32NT' -or -not [Environment]::Is64BitProcess) {
        throw 'unsupported_platform'
    }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

public static class BridgeDemoJob {
    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Limits {
        public BasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, string name);
    [DllImport("kernel32.dll")]
    static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref Limits data, uint length);
    [DllImport("kernel32.dll")]
    static extern bool AssignProcessToJobObject(SafeFileHandle job, IntPtr process);
    [DllImport("kernel32.dll")]
    static extern bool IsProcessInJob(IntPtr process, SafeFileHandle job, out bool member);

    public static SafeFileHandle Create() {
        // Null attributes and name create a non-inheritable, unnamed handle.
        var job = CreateJobObjectW(IntPtr.Zero, null);
        var limits = new Limits();
        const uint KillOnClose = 0x2000, ActiveProcessLimit = 8;
        limits.Basic.Flags = KillOnClose | ActiveProcessLimit;
        limits.Basic.ActiveProcesses = 1;
        if (job.IsInvalid || !SetInformationJobObject(job, 9, ref limits, (uint)Marshal.SizeOf(typeof(Limits)))) {
            job.Dispose();
            throw new InvalidOperationException();
        }
        return job;
    }
    public static bool Attach(SafeFileHandle job, IntPtr process) {
        bool member;
        return AssignProcessToJobObject(job, process) && IsProcessInJob(process, job, out member) && member;
    }
}
'@
    $job = [BridgeDemoJob]::Create()
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = (Get-Command -Name node.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $info.WorkingDirectory = $PSScriptRoot
    $info.Arguments = '--max-old-space-size=96 --max-semi-space-size=4 windows-contained-demo.mjs'
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.EnvironmentVariables.Clear()
    $info.EnvironmentVariables['SystemRoot'] = [Environment]::GetFolderPath('Windows')
    $phases = if ($selfTest) { 'graceful', 'job-close' } else { 'foreground' }
    foreach ($phase in $phases) {
        $started = $false
        $assigned = $false
        $child = [Diagnostics.Process]::new()
        $child.StartInfo = $info
        $started = $child.Start()
        if (-not $started) { throw 'start_failed' }
        $assigned = [BridgeDemoJob]::Attach($job, $child.Handle)
        if (-not $assigned) { throw 'containment_unavailable' }

        # The waiting child imports the broker and opens listeners only after admission.
        $child.StandardInput.WriteLine('serve')
        $line = $child.StandardOutput.ReadLineAsync()
        if (-not $line.Wait(15000) -or $line.Result -cnotmatch '^ready ([1-9][0-9]{0,4})$') {
            throw 'startup_failed'
        }
        $port = [int]$Matches[1]
        if ($port -gt 65535 -or $child.HasExited) { throw 'startup_failed' }
        if ($phase -eq 'graceful') {
            $child.StandardInput.WriteLine('stop')
            if (-not $child.WaitForExit(5000) -or $child.ExitCode -ne 0) { throw 'stop_failed' }
        } elseif ($phase -eq 'job-close') {
            # No stop command or stdin EOF. Only the job handle is closed.
            if ($child.HasExited) { throw 'early_exit' }
            $job.Dispose()
            if (-not $child.WaitForExit(5000)) { throw 'job_close_failed' }
        } else {
            [Console]::WriteLine('{"ok":true,"job_verified":true,"isolation":"same_user","authorization_ready":false,"target_mode":"loopback_simulation","discoveryUrl":"http://127.0.0.1:' + $port + '"}')
            while (-not $child.WaitForExit(200)) { }
            if ($child.ExitCode -ne 0) { throw 'demo_failed' }
        }
        $child.Dispose()
        $child = $null
        $started = $false
    }
    if ($selfTest) {
        [Console]::WriteLine('{"ok":true,"self_test":true,"job_verified":true,"clean_exit":true,"kill_on_close":true,"authorization_ready":false}')
    }
    $exitCode = 0
} catch {
    [Console]::WriteLine('{"ok":false,"code":"contained_demo_unavailable","authorization_ready":false}')
} finally {
    try {
        if ($started -and -not $child.HasExited) {
            if ($assigned) {
                try { $child.StandardInput.WriteLine('stop') } catch {}
                [void]$child.WaitForExit(1500)
            } else {
                $child.Kill()
            }
        }
    } finally {
        if ($null -ne $job) { $job.Dispose() }
        if ($null -ne $child) { $child.Dispose() }
    }
}
exit $exitCode
