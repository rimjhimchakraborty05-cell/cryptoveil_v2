// CryptoVeilBrowserHost.cs — Chrome/Edge Native Messaging stdio <-> Named Pipe host.
// Targets C# 5 / .NET Framework 4.8 (csc.exe) with zero stdout leakage.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

namespace CryptoVeilBrowserHost
{
    internal static class Program
    {
        private const int MaxNativeInBytes = 1024 * 1024;
        private const int MaxPipeBytes = 4 * 1024 * 1024;
        private static readonly object StdoutLock = new object();

        private static readonly HashSet<string> AllowedOps = new HashSet<string>(StringComparer.Ordinal)
        {
            "system.ping",
            "extension.complete_pairing",
            "extension.hello",
            "extension.heartbeat",
            "extension.ingest_events",
            "extension.disconnect",
            "open_cryptoveil"
        };

        private static readonly string HostSessionId = Guid.NewGuid().ToString("N");
        private static string _lastBindingId = "";
        private static string _lastInstallCred = "";
        private static string _lastExtOrigin = "";

        private static int Main(string[] args)
        {
            string fullPipe = Environment.GetEnvironmentVariable("CRYPTOVEIL_PIPE_NAME");
            if (string.IsNullOrEmpty(fullPipe))
            {
                fullPipe = @"\\.\pipe\CryptoVeilAgentV2";
            }
            string pipeShortName = fullPipe.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
                ? fullPipe.Substring(9)
                : fullPipe;

            var serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = MaxPipeBytes;

            using (var stdin = Console.OpenStandardInput())
            using (var stdout = Console.OpenStandardOutput())
            {
                while (true)
                {
                    byte[] rawMsg;
                    try
                    {
                        rawMsg = ReadFramed(stdin, MaxNativeInBytes);
                        if (rawMsg == null)
                        {
                            SendDisconnectBestEffort(pipeShortName, serializer);
                            return 0; // Clean EOF from browser
                        }
                    }
                    catch (Exception ex)
                    {
                        WriteError(stdout, serializer, null, "framing_error", ex.Message);
                        return 1;
                    }

                    Dictionary<string, object> msg;
                    object reqId = null;
                    try
                    {
                        string text = Encoding.UTF8.GetString(rawMsg);
                        msg = serializer.Deserialize<Dictionary<string, object>>(text);
                        if (msg == null) throw new InvalidDataException("Message root must be a JSON object.");
                        if (msg.ContainsKey("request_id")) reqId = msg["request_id"];
                    }
                    catch (Exception ex)
                    {
                        WriteError(stdout, serializer, reqId, "invalid_json", ex.Message);
                        continue;
                    }

                    string op = msg.ContainsKey("op") && msg["op"] != null ? msg["op"].ToString().Trim() : "";
                    if (!AllowedOps.Contains(op))
                    {
                        WriteError(stdout, serializer, reqId, "disallowed_operation", "Operation not permitted over Native Messaging.");
                        continue;
                    }

                    if (op == "open_cryptoveil")
                    {
                        Dictionary<string, object> launchResp = LaunchInstalledDesktopHost();
                        launchResp["request_id"] = reqId;
                        WriteFramedJson(stdout, serializer, launchResp);
                        continue;
                    }

                    try
                    {
                        CaptureBindingHints(op, msg, serializer);
                        byte[] pipePayload = PreparePipePayload(op, msg, rawMsg, serializer);
                        Dictionary<string, object> pipeResp = CallServicePipe(pipeShortName, pipePayload);
                        if (op == "extension.complete_pairing" && pipeResp != null && pipeResp.ContainsKey("ok") && Equals(pipeResp["ok"], true) && pipeResp.ContainsKey("data") && pipeResp["data"] is Dictionary<string, object>)
                        {
                            var d = (Dictionary<string, object>)pipeResp["data"];
                            if (d.ContainsKey("binding_id") && d["binding_id"] != null) _lastBindingId = d["binding_id"].ToString();
                            if (d.ContainsKey("installation_credential") && d["installation_credential"] != null) _lastInstallCred = d["installation_credential"].ToString();
                        }
                        WriteFramedJson(stdout, serializer, pipeResp);
                    }
                    catch (Exception ex)
                    {
                        WriteError(stdout, serializer, reqId, "service_unavailable", ex.Message);
                    }
                }
            }
        }

        private static byte[] PreparePipePayload(string op, Dictionary<string, object> msg, byte[] rawMsg, JavaScriptSerializer ser)
        {
            if (op == "extension.hello" || op == "extension.heartbeat" || op == "extension.ingest_events")
            {
                if (!msg.ContainsKey("params") || !(msg["params"] is Dictionary<string, object>))
                {
                    msg["params"] = new Dictionary<string, object>();
                }
                ((Dictionary<string, object>)msg["params"])["host_session_id"] = HostSessionId;
                return Encoding.UTF8.GetBytes(ser.Serialize(msg));
            }
            return rawMsg;
        }

        private static void CaptureBindingHints(string op, Dictionary<string, object> msg, JavaScriptSerializer ser)
        {
            if (msg == null || !msg.ContainsKey("params") || !(msg["params"] is Dictionary<string, object>)) return;
            var p = (Dictionary<string, object>)msg["params"];
            if (op == "extension.hello" || op == "extension.heartbeat" || op == "extension.ingest_events")
            {
                if (p.ContainsKey("binding_id") && p["binding_id"] != null) _lastBindingId = p["binding_id"].ToString();
                if (p.ContainsKey("installation_credential") && p["installation_credential"] != null) _lastInstallCred = p["installation_credential"].ToString();
                if (p.ContainsKey("extension_origin") && p["extension_origin"] != null) _lastExtOrigin = p["extension_origin"].ToString();
            }
            else if (op == "extension.complete_pairing")
            {
                if (p.ContainsKey("extension_origin") && p["extension_origin"] != null) _lastExtOrigin = p["extension_origin"].ToString();
            }
        }

        private static void SendDisconnectBestEffort(string pipeShortName, JavaScriptSerializer ser)
        {
            if (string.IsNullOrEmpty(_lastBindingId) || string.IsNullOrEmpty(_lastInstallCred)) return;
            try
            {
                var p = new Dictionary<string, object>();
                p["binding_id"] = _lastBindingId;
                p["installation_credential"] = _lastInstallCred;
                p["extension_origin"] = _lastExtOrigin;
                p["host_session_id"] = HostSessionId;
                var req = new Dictionary<string, object>();
                req["version"] = 2;
                req["request_id"] = "eof-disc";
                req["op"] = "extension.disconnect";
                req["params"] = p;
                byte[] data = Encoding.UTF8.GetBytes(ser.Serialize(req));
                CallServicePipe(pipeShortName, data);
            }
            catch { }
        }

        private static Dictionary<string, object> LaunchInstalledDesktopHost()
        {
            var resp = new Dictionary<string, object>();
            try
            {
                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string desktopExe = Path.Combine(baseDir, "CryptoVeilDesktop.exe");
                if (!File.Exists(desktopExe))
                {
                    resp["ok"] = false;
                    resp["error"] = "CryptoVeilDesktop.exe not found in installation directory.";
                    return resp;
                }
                var psi = new ProcessStartInfo(desktopExe);
                psi.UseShellExecute = false;
                psi.WorkingDirectory = baseDir;
                Process.Start(psi);
                resp["ok"] = true;
                resp["launched"] = true;
            }
            catch (Exception ex)
            {
                resp["ok"] = false;
                resp["error"] = ex.Message;
            }
            return resp;
        }

        private static Dictionary<string, object> CallServicePipe(string pipeShortName, byte[] jsonPayload)
        {
            string fullPath = @"\\.\pipe\" + pipeShortName;
            SafePipeHandle handle = OpenNamedPipeWithRetry(fullPath, 3000);
            using (var client = new NamedPipeClientStream(PipeDirection.InOut, false, true, handle))
            {
                byte[] lenBytes = BitConverter.GetBytes(jsonPayload.Length);
                client.Write(lenBytes, 0, 4);
                client.Write(jsonPayload, 0, jsonPayload.Length);
                client.Flush();

                byte[] respBytes = ReadFramed(client, MaxPipeBytes);
                if (respBytes == null)
                {
                    throw new IOException("CryptoVeilAgent service closed pipe before responding.");
                }
                var serializer = new JavaScriptSerializer();
                serializer.MaxJsonLength = MaxPipeBytes;
                return serializer.Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(respBytes));
            }
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile
        );

        private static SafePipeHandle OpenNamedPipeWithRetry(string fullPath, int timeoutMs)
        {
            const uint GENERIC_READ = 0x80000000;
            const uint GENERIC_WRITE = 0x40000000;
            const uint OPEN_EXISTING = 3;
            const uint SECURITY_SQOS_PRESENT = 0x00100000;
            const uint SECURITY_IDENTIFICATION = 0x00010000;
            IntPtr INVALID_HANDLE_VALUE = new IntPtr(-1);

            Stopwatch sw = Stopwatch.StartNew();
            while (true)
            {
                IntPtr raw = CreateFileW(
                    fullPath,
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    IntPtr.Zero
                );
                if (raw != INVALID_HANDLE_VALUE && raw != IntPtr.Zero)
                {
                    return new SafePipeHandle(raw, true);
                }
                int err = Marshal.GetLastWin32Error();
                if ((err == 2 || err == 231) && sw.ElapsedMilliseconds < timeoutMs)
                {
                    Thread.Sleep(25);
                    continue;
                }
                if (err == 5) throw new UnauthorizedAccessException("Access denied opening CryptoVeilAgent pipe.");
                throw new TimeoutException("Timed out connecting to CryptoVeilAgent pipe (Win32 err=" + err + ").");
            }
        }

        private static byte[] ReadFramed(Stream stream, int maxSize)
        {
            byte[] hdr = ReadExact(stream, 4, true);
            if (hdr == null) return null;
            int len = BitConverter.ToInt32(hdr, 0);
            if (len <= 0 || len > maxSize)
            {
                throw new InvalidDataException("Invalid native frame size: " + len);
            }
            byte[] body = ReadExact(stream, len, false);
            if (body == null) throw new EndOfStreamException("Unexpected EOF inside frame.");
            return body;
        }

        private static byte[] ReadExact(Stream stream, int count, bool allowCleanEofAtStart)
        {
            byte[] buf = new byte[count];
            int offset = 0;
            while (offset < count)
            {
                int n = stream.Read(buf, offset, count - offset);
                if (n <= 0)
                {
                    if (allowCleanEofAtStart && offset == 0) return null;
                    throw new EndOfStreamException("Pipe or stream ended prematurely.");
                }
                offset += n;
            }
            return buf;
        }

        private static void WriteError(Stream stdout, JavaScriptSerializer ser, object reqId, string code, string msg)
        {
            var errObj = new Dictionary<string, object>();
            errObj["code"] = code;
            errObj["message"] = msg;
            var resp = new Dictionary<string, object>();
            resp["version"] = 2;
            resp["request_id"] = reqId;
            resp["ok"] = false;
            resp["error"] = errObj;
            WriteFramedJson(stdout, ser, resp);
        }

        private static void WriteFramedJson(Stream stdout, JavaScriptSerializer ser, Dictionary<string, object> payload)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(ser.Serialize(payload));
            if (bytes.Length > MaxNativeInBytes)
            {
                throw new InvalidDataException("Response exceeds Chrome 1 MiB native limit.");
            }
            byte[] hdr = BitConverter.GetBytes(bytes.Length);
            lock (StdoutLock)
            {
                stdout.Write(hdr, 0, 4);
                stdout.Write(bytes, 0, bytes.Length);
                stdout.Flush();
            }
        }
    }
}
