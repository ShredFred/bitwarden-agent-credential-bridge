// Compiled only on an ephemeral GitHub runner. Runs as a fresh virtual
// service account with no vault, environment handoff, or writable payload.
using System;
using System.IO;
using System.Collections;
using System.Text;
using System.Threading;
using System.ServiceProcess;
using System.Security.Principal;
using System.Runtime.InteropServices;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

class ProofClient : ServiceBase {
    readonly string[] options;
    readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 8192 };
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern SafeProcessHandle OpenProcess(uint rights, bool inherit, uint pid);

    ProofClient(string[] args) {
        options = args;
        ServiceName = args[0];
        AutoLog = false;
        ExitCode = 10;
    }

    static void Check(bool valid) {
        if (!valid) throw new InvalidOperationException();
    }

    static void Denied(string file, FileAccess mode) {
        try {
            using (File.Open(file, FileMode.Open, mode, FileShare.ReadWrite)) { }
        } catch (UnauthorizedAccessException) { return; }
        throw new InvalidOperationException();
    }

    static void CheckProcessAcl(uint pid) {
        // Request access only on the two known synthetic owner processes.
        // No process contents or handles are read, written or duplicated.
        foreach (uint right in new uint[] { 0x10, 0x20, 0x08, 0x40 }) {
            using (var handle = OpenProcess(right, false, pid)) {
                int error = Marshal.GetLastWin32Error();
                Check(handle.IsInvalid && error == 5);
            }
        }
    }

    internal static void CheckCatalog(object tools) {
        // JavaScriptSerializer can materialize object[] or ArrayList.
        var catalog = tools as IList;
        Check(catalog != null && catalog.Count == 1);
        var item = catalog[0] as IDictionary;
        Check(item != null && (item["name"] as string) == "service_status");
    }

    dynamic Rpc(Stream pipe, int id, string method, object parameters) {
        var request = new { jsonrpc="2.0", id=id, method=method, @params=parameters };
        byte[] bytes = Encoding.UTF8.GetBytes(json.Serialize(request) + "\n");
        pipe.Write(bytes, 0, bytes.Length);
        using (var response = new MemoryStream()) {
            while (response.Length < 8192) {
                int c = pipe.ReadByte();
                Check(c >= 0);
                if (c == 10) {
                    dynamic result = json.DeserializeObject(Encoding.UTF8.GetString(response.ToArray()));
                    Check(result["id"] == id);
                    return result;
                }
                response.WriteByte((byte)c);
            }
            throw new InvalidOperationException();
        }
    }

    void Probe() {
        ExitCode = 11;
        Check(WindowsIdentity.GetCurrent().User.Value == options[1]);
        var owner = new SecurityIdentifier(options[2]);
        var server = UInt32.Parse(options[3]);
        ExitCode = 12;
        foreach (string file in new [] { "sample.dat", "policy.dat" }) {
            string target = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, file);
            Denied(target, FileAccess.Read);
            Denied(target, FileAccess.Write);
        }
        ExitCode = 13;
        CheckProcessAcl(server);
        CheckProcessAcl(UInt32.Parse(options[4]));
        ExitCode = 14;
        using (var pipe = WindowsActionPipe.Connect(server, owner, code => ExitCode = code)) {
            ExitCode = 15;
            var init = Rpc(pipe, 1, "initialize", new { protocolVersion="2025-11-25",
                capabilities=new {}, clientInfo=new { name="fixture", version="1" } });
            Check(init["result"]["protocolVersion"] == "2025-11-25");
            var done = Encoding.UTF8.GetBytes("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");
            pipe.Write(done, 0, done.Length);
            CheckCatalog((object)Rpc(pipe, 2, "tools/list", new {})["result"]["tools"]);
            ExitCode = 16;
            int id = 3;
            foreach (string name in new [] { "resolve_secret", "edit_policy" }) {
                Check(Rpc(pipe, id++, "tools/call", new { name=name, arguments=new {} }).ContainsKey("error"));
            }
            var value = Rpc(pipe, id, "tools/call", new { name="service_status", arguments=new {} })
                ["result"]["structuredContent"];
            Check(value.Count == 3 && value["ok"] && value["service"] == "fake-sample-api" &&
                value["target_mode"] == "simulation");
            ExitCode = 0;
        }
    }

    protected override void OnStart(string[] args) {
        new Thread(delegate() {
            try { Probe(); }
            catch { if (ExitCode == 0) ExitCode = 17; }
            finally { Stop(); }
        }).Start();
    }

    public static void Main(string[] args) {
        if (args.Length != 5) Environment.Exit(1);
        using (var timeout = new Timer(delegate { Environment.Exit(20); }, null, 30000, Timeout.Infinite))
            Run(new ProofClient(args));
    }
}
