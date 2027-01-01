// .NET Framework 4.8, x64. No shell, command execution or vault API.
using System;
using System.IO;
using System.IO.Pipes;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

internal static class WindowsActionPipe {
    [StructLayout(LayoutKind.Sequential)]
    struct SecurityAttributes {
        public int Length;
        public IntPtr Descriptor;
        public int Inherit;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafePipeHandle CreateNamedPipe(string name, uint access, uint mode,
        uint instances, uint output, uint input, uint timeout, ref SecurityAttributes attributes);
    [DllImport("kernel32.dll")]
    static extern bool GetNamedPipeClientProcessId(SafePipeHandle handle, out uint pid);
    [DllImport("kernel32.dll")]
    static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle, out uint pid);

    static readonly SecurityIdentifier Self = WindowsIdentity.GetCurrent().User;
    static readonly uint Pid = (uint)Process.GetCurrentProcess().Id;
    const PipeAccessRights ClientRights = PipeAccessRights.ReadData | PipeAccessRights.WriteData |
        // Opening the pipe also checks FILE_READ_ATTRIBUTES on Windows.
        PipeAccessRights.ReadAttributes | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize;

    static void Require(bool valid) {
        if (!valid) throw new InvalidOperationException();
    }

    static string Name(uint pid) {
        Require(pid > 0);
        return "Bridge.Actions.v1." + pid;
    }

    static NamedPipeServerStream Listen(SecurityIdentifier peer) {
        Require(!Self.Equals(peer));
        var acl = new PipeSecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(Self);
        acl.AddAccessRule(new PipeAccessRule(Self, PipeAccessRights.FullControl, AccessControlType.Allow));
        // No FILE_CREATE_PIPE_INSTANCE for the client. No inherited handles.
        acl.AddAccessRule(new PipeAccessRule(peer, ClientRights, AccessControlType.Allow));
        var bytes = GCHandle.Alloc(acl.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
        try {
            var sa = new SecurityAttributes {
                Length=Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor=bytes.AddrOfPinnedObject()
            };
            // PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED, PIPE_REJECT_REMOTE_CLIENTS
            var handle = CreateNamedPipe(@"\\.\pipe\" + Name(Pid), 3 | 0x80000 | 0x40000000, 8, 1, 8192, 8192, 0, ref sa);
            if (handle.IsInvalid) throw new IOException();
            return new NamedPipeServerStream(PipeDirection.InOut, true, false, handle);
        } finally { bytes.Free(); }
    }

    static void Accept(NamedPipeServerStream pipe, SecurityIdentifier peer) {
        pipe.WaitForConnection();
        uint client;
        Require(GetNamedPipeClientProcessId(pipe.SafePipeHandle, out client) && client != 0 && client != Pid);
        Require(pipe.ReadByte() == 1);
        // Inspect only the OS identity associated with the handshake byte.
        // Never run an action, read a file or open a process in this scope.
        bool verified = false;
        pipe.RunAsClient(delegate {
            using (var identity = WindowsIdentity.GetCurrent(true)) {
                verified = identity != null && peer.Equals(identity.User) &&
                    !Self.Equals(identity.User) && identity.Groups != null &&
                    !identity.Groups.Contains(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            }
        });
        uint after;
        Require(verified && GetNamedPipeClientProcessId(pipe.SafePipeHandle, out after) && after == client);
        pipe.WriteByte(1);
    }

    internal static NamedPipeClientStream Connect(uint server, SecurityIdentifier owner, Action<int> stage) {
        Require(!Self.Equals(owner));
        stage(21);
        var pipe = new NamedPipeClientStream(".", Name(server), ClientRights, PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification, HandleInheritability.None);
        try {
            stage(22);
            pipe.Connect(10000);
            stage(23);
            uint actual;
            Require(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out actual) && actual == server);
            stage(24);
            Require(owner.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))));
            stage(25);
            pipe.WriteByte(1);
            stage(26);
            Require(pipe.ReadByte() == 1);
            return pipe;
        } catch { pipe.Dispose(); throw; }
    }

    // One session. EOF or failure on either side closes both directions.
    static int Relay(Stream pipe) {
        var input = Console.OpenStandardInput();
        var output = Console.OpenStandardOutput();
        // A synchronous ReadFile on a duplex pipe can serialize a reply
        // behind the next request. Keep both directions overlapped.
        var requests = input.CopyToAsync(pipe, 8192);
        var replies = pipe.CopyToAsync(output, 8192);
        var finished = Task.WhenAny(requests, replies).GetAwaiter().GetResult();
        finished.GetAwaiter().GetResult();
        return 0;
    }

    public static int Main(string[] args) {
        try {
            Require(args.Length >= 2 && Environment.Is64BitProcess);
            var sid = new SecurityIdentifier(args[1]);
            Require(sid.Value == args[1]);
            using (var limit = new Timer(delegate { Environment.Exit(2); }, null, 90000, Timeout.Infinite)) {
                if (args.Length == 2 && args[0] == "serve") {
                    Require(sid.IsAccountSid() || sid.Value.StartsWith("S-1-5-80-", StringComparison.Ordinal));
                    using (var pipe = Listen(sid)) {
                        Console.Error.WriteLine("ready");
                        Accept(pipe, sid);
                        limit.Change(600000, Timeout.Infinite);
                        return Relay(pipe);
                    }
                }
                Require(args.Length == 3 && args[0] == "connect" && sid.IsAccountSid());
                using (var pipe = Connect(UInt32.Parse(args[2]), sid, delegate {})) {
                    limit.Change(600000, Timeout.Infinite);
                    return Relay(pipe);
                }
            }
        } catch { return 1; }
    }
}
