// CryptoVeilDesktop.cs — Standard-user Windows desktop host + tray companion + WebView2 virtual host.
// Zero HTTP server, zero localhost URLs. Talks directly to \\.\pipe\CryptoVeilAgentV2.
// Targets C# 5 / .NET Framework 4.8 (csc.exe).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CryptoVeilDesktop
{
    internal static class NativeWin32
    {
        public const int WM_CLIPBOARDUPDATE = 0x031D;

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool AddClipboardFormatListener(IntPtr hwnd);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool RemoveClipboardFormatListener(IntPtr hwnd);

        [DllImport("user32.dll")]
        public static extern uint GetClipboardSequenceNumber();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile
        );

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool WaitNamedPipeW(string lpNamedPipeName, uint nTimeOut);
    }

    internal sealed class MainDesktopForm : Form
    {
        private const string VirtualHostName = "app.cryptoveil.local";
        private const string VirtualOriginPrefix = "https://app.cryptoveil.local/";
        private const int MaxFrameBytes = 4 * 1024 * 1024;

        private readonly string _uiDir;
        private readonly string _userDataDir;
        private readonly string _pipeShortName;
        private readonly EventWaitHandle _wakeEvent;
        private readonly bool _startInTray;

        private WebView2 _webView;
        private Panel _startupErrorPanel;
        private Label _startupStepLabel;
        private Label _startupDetailLabel;
        private NotifyIcon _trayIcon;
        private ToolStripMenuItem _trayStatusItem;
        private bool _explicitTrayExit = false;

        private readonly object _pipeWriteLock = new object();
        private NamedPipeClientStream _pipeStream;
        private CancellationTokenSource _pipeCts;
        private volatile bool _pipeConnected = false;
        private string _lastPipeError = "";
        private string _activeSessionToken = "";
        private bool _companionReportedActive = false;

        private string _lastClipboardHash = null;
        private DateTime _lastClipboardChangeUtc = DateTime.UtcNow;
        private uint _lastClipboardSeq = 0;

        private readonly JavaScriptSerializer _json = new JavaScriptSerializer();

        public MainDesktopForm(string uiDir, string userDataDir, string pipeShortName, EventWaitHandle wakeEvent, bool startInTray)
        {
            _uiDir = uiDir;
            _userDataDir = userDataDir;
            _pipeShortName = pipeShortName;
            _wakeEvent = wakeEvent;
            _startInTray = startInTray;
            _json.MaxJsonLength = MaxFrameBytes;

            this.Text = "CryptoVeil — Security Operations Center";
            this.Size = new Size(1380, 860);
            this.MinimumSize = new Size(920, 640);
            this.StartPosition = FormStartPosition.CenterScreen;

            string iconPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "cryptoveil.ico");
            if (!File.Exists(iconPath))
            {
                iconPath = Path.GetFullPath(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, @"..\..\cryptoveil.ico"));
            }
            if (File.Exists(iconPath))
            {
                try { this.Icon = new Icon(iconPath); } catch { }
            }

            SetupTrayIcon();
            BuildStartupErrorPanel();
            SetupWebView();
            StartWakeListener();
            ConnectPipeLoop();
            SystemEvents.PowerModeChanged += OnPowerModeChanged;
        }

        private void SetupTrayIcon()
        {
            var menu = new ContextMenuStrip();
            var openItem = new ToolStripMenuItem("Open CryptoVeil", null, delegate { ShowAndActivateWindow(); });
            _trayStatusItem = new ToolStripMenuItem("Monitoring: Connecting to Service...");
            _trayStatusItem.Enabled = false;
            var settingsItem = new ToolStripMenuItem("Settings & System Health", null, delegate {
                ShowAndActivateWindow();
                PostToWebView("{\"type\":\"navigate\",\"section\":\"settings\"}");
            });
            var exitItem = new ToolStripMenuItem("Exit Tray Companion", null, delegate {
                DialogResult ans = MessageBox.Show(
                    "Closing the tray companion pauses interactive session clipboard monitoring for your desktop session.\n\nThe CryptoVeilAgent background service and Windows sensors continue running.\n\nExit tray companion?",
                    "CryptoVeil Tray Companion",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information
                );
                if (ans == DialogResult.Yes)
                {
                    _explicitTrayExit = true;
                    Application.Exit();
                }
            });

            menu.Items.Add(openItem);
            menu.Items.Add(_trayStatusItem);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(settingsItem);
            menu.Items.Add(exitItem);

            _trayIcon = new NotifyIcon();
            _trayIcon.Text = "CryptoVeil Security Operations";
            _trayIcon.Icon = this.Icon ?? SystemIcons.Shield;
            _trayIcon.ContextMenuStrip = menu;
            _trayIcon.Visible = true;
            _trayIcon.DoubleClick += delegate { ShowAndActivateWindow(); };
        }

        private void BuildStartupErrorPanel()
        {
            _startupErrorPanel = new Panel();
            _startupErrorPanel.Dock = DockStyle.Fill;
            _startupErrorPanel.BackColor = Color.FromArgb(248, 250, 252);
            _startupErrorPanel.Padding = new Padding(48);
            _startupErrorPanel.Visible = false;

            var card = new Panel();
            card.BackColor = Color.White;
            card.BorderStyle = BorderStyle.FixedSingle;
            card.Size = new Size(640, 270);
            card.Location = new Point(48, 48);

            var title = new Label();
            title.Text = "CryptoVeil Desktop Initialization Failed";
            title.Font = new Font("Segoe UI", 14f, FontStyle.Bold);
            title.ForeColor = Color.FromArgb(15, 23, 42);
            title.Location = new Point(24, 22);
            title.AutoSize = true;

            _startupStepLabel = new Label();
            _startupStepLabel.Text = "Failed step: Unknown";
            _startupStepLabel.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
            _startupStepLabel.ForeColor = Color.FromArgb(180, 83, 9);
            _startupStepLabel.Location = new Point(24, 58);
            _startupStepLabel.Size = new Size(580, 24);

            _startupDetailLabel = new Label();
            _startupDetailLabel.Text = "";
            _startupDetailLabel.Font = new Font("Segoe UI", 9.5f);
            _startupDetailLabel.ForeColor = Color.FromArgb(51, 65, 85);
            _startupDetailLabel.Location = new Point(24, 90);
            _startupDetailLabel.Size = new Size(580, 108);

            var retryBtn = new Button();
            retryBtn.Text = "Retry Initialization";
            retryBtn.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            retryBtn.BackColor = Color.FromArgb(15, 118, 110);
            retryBtn.ForeColor = Color.White;
            retryBtn.FlatStyle = FlatStyle.Flat;
            retryBtn.Size = new Size(165, 34);
            retryBtn.Location = new Point(24, 210);
            retryBtn.Click += delegate {
                _startupErrorPanel.Visible = false;
                SetupWebView();
            };

            card.Controls.Add(title);
            card.Controls.Add(_startupStepLabel);
            card.Controls.Add(_startupDetailLabel);
            card.Controls.Add(retryBtn);
            _startupErrorPanel.Controls.Add(card);
            this.Controls.Add(_startupErrorPanel);
        }

        private void ShowStartupError(string failedStep, string details)
        {
            if (this.IsDisposed) return;
            Action act = delegate {
                _startupStepLabel.Text = "Failed step: " + failedStep;
                _startupDetailLabel.Text = details + "\n\nCheck WebView2 Runtime availability, folder permissions under LocalAppData, or packaged UI assets under the install directory.";
                _startupErrorPanel.Visible = true;
                _startupErrorPanel.BringToFront();
            };
            if (this.InvokeRequired) this.BeginInvoke(act);
            else act();
        }

        private async void SetupWebView()
        {
            string step = "Validating packaged UI assets";
            try
            {
                if (string.IsNullOrEmpty(_uiDir) || !Directory.Exists(_uiDir))
                {
                    throw new DirectoryNotFoundException("Packaged UI directory not found: " + (_uiDir ?? "(empty)"));
                }
                string[] requiredAssets = new string[] {
                    "index.html",
                    Path.Combine("js", "nativeBridge.js"),
                    Path.Combine("js", "bridgeScope.js"),
                    Path.Combine("js", "dashboard.js")
                };
                for (int i = 0; i < requiredAssets.Length; i++)
                {
                    string assetPath = Path.Combine(_uiDir, requiredAssets[i]);
                    if (!File.Exists(assetPath))
                    {
                        throw new FileNotFoundException("Required packaged UI asset is missing: " + requiredAssets[i], assetPath);
                    }
                }

                step = "Preparing user WebView2 profile directory";
                Directory.CreateDirectory(_userDataDir);
                string probePath = Path.Combine(_userDataDir, ".write_probe");
                File.WriteAllText(probePath, "ok");
                File.Delete(probePath);

                step = "Initializing Microsoft Edge WebView2 Runtime";
                if (_webView == null)
                {
                    _webView = new WebView2();
                    _webView.Dock = DockStyle.Fill;
                    this.Controls.Add(_webView);
                }

                CoreWebView2Environment env = await CoreWebView2Environment.CreateAsync(null, _userDataDir);
                await _webView.EnsureCoreWebView2Async(env);

                CoreWebView2 core = _webView.CoreWebView2;
                core.Settings.IsScriptEnabled = true;
                core.Settings.AreHostObjectsAllowed = false;
                core.Settings.IsWebMessageEnabled = true;
                core.Settings.AreDevToolsEnabled = false;
                core.Settings.IsStatusBarEnabled = false;

                step = "Mapping virtual host and navigating to dashboard";
                core.SetVirtualHostNameToFolderMapping(
                    VirtualHostName,
                    _uiDir,
                    CoreWebView2HostResourceAccessKind.DenyCors
                );

                core.NavigationStarting += delegate(object sender, CoreWebView2NavigationStartingEventArgs e)
                {
                    string uri = e.Uri ?? "";
                    if (!uri.StartsWith(VirtualOriginPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        e.Cancel = true;
                    }
                };

                core.NewWindowRequested += delegate(object sender, CoreWebView2NewWindowRequestedEventArgs e)
                {
                    e.Handled = true;
                };

                core.NavigationCompleted += delegate(object sender, CoreWebView2NavigationCompletedEventArgs e)
                {
                    if (!e.IsSuccess)
                    {
                        ShowStartupError("Loading packaged dashboard (index.html)", "WebView2 navigation failed with status: " + e.WebErrorStatus);
                    }
                    else
                    {
                        if (_startupErrorPanel != null) _startupErrorPanel.Visible = false;
                        PostCurrentPipeStatus();
                    }
                };

                core.WebMessageReceived += OnWebViewMessage;
                core.Navigate(VirtualOriginPrefix + "index.html");
            }
            catch (Exception ex)
            {
                ShowStartupError(step, ex.Message);
            }
        }

        private void OnWebViewMessage(object sender, CoreWebView2WebMessageReceivedEventArgs e)
        {
            string source = e.Source ?? "";
            if (!source.StartsWith(VirtualOriginPrefix, StringComparison.OrdinalIgnoreCase))
            {
                return; // Reject untrusted origin
            }

            Dictionary<string, object> msg;
            try
            {
                msg = _json.Deserialize<Dictionary<string, object>>(e.WebMessageAsJson);
                if (msg == null) return;
            }
            catch
            {
                return;
            }

            string op = msg.ContainsKey("op") && msg["op"] != null ? msg["op"].ToString() : "";
            object reqId = msg.ContainsKey("request_id") ? msg["request_id"] : null;

            if (op == "auth.logout")
            {
                _activeSessionToken = "";
                _companionReportedActive = false;
            }
            else if (msg.ContainsKey("session_token") && msg["session_token"] != null)
            {
                string tok = msg["session_token"].ToString();
                if (!string.IsNullOrEmpty(tok) && tok != _activeSessionToken)
                {
                    _activeSessionToken = tok;
                    _companionReportedActive = false;
                }
                if (_pipeConnected && !string.IsNullOrEmpty(_activeSessionToken) && !_companionReportedActive)
                {
                    _companionReportedActive = true;
                    SendCompanionState("ACTIVE_COMPANION", "Desktop tray companion active.");
                }
            }

            // Local safe desktop helper actions (no shell execution)
            if (op == "desktop.get_pipe_status")
            {
                var stData = new Dictionary<string, object>();
                stData["connected"] = _pipeConnected;
                stData["app_version"] = "2.0.2";
                stData["ui_bundle"] = "UI-v2-Pipe-Build-2.0.2";
                if (!_pipeConnected && !string.IsNullOrEmpty(_lastPipeError))
                {
                    stData["error"] = _lastPipeError;
                }
                var resp = new Dictionary<string, object>();
                resp["version"] = 2;
                resp["request_id"] = reqId;
                resp["ok"] = true;
                resp["data"] = stData;
                PostToWebView(_json.Serialize(resp));
                return;
            }

            if (op == "desktop.save_report_dialog")
            {
                HandleSaveReportDialog(msg, reqId);
                return;
            }

            if (op == "desktop.show_window")
            {
                ShowAndActivateWindow();
                return;
            }

            // Forward bounded JSON request onto service Named Pipe
            ForwardRpcToPipe(msg, reqId);
        }

        private void HandleSaveReportDialog(Dictionary<string, object> msg, object reqId)
        {
            var p = msg.ContainsKey("params") ? msg["params"] as Dictionary<string, object> : null;
            string filename = p != null && p.ContainsKey("filename") ? p["filename"].ToString() : "cryptoveil_report.json";
            string b64 = p != null && p.ContainsKey("content_base64") ? p["content_base64"].ToString() : "";

            var result = new Dictionary<string, object>();
            result["version"] = 2;
            result["request_id"] = reqId;
            try
            {
                byte[] bytes = Convert.FromBase64String(b64);
                using (var dlg = new SaveFileDialog())
                {
                    dlg.FileName = Path.GetFileName(filename);
                    dlg.Filter = "Report files (*.pdf;*.csv;*.json)|*.pdf;*.csv;*.json|All files (*.*)|*.*";
                    if (dlg.ShowDialog(this) == DialogResult.OK)
                    {
                        File.WriteAllBytes(dlg.FileName, bytes);
                        var d = new Dictionary<string, object>();
                        d["saved"] = true;
                        d["bytes_written"] = bytes.Length;
                        result["ok"] = true;
                        result["data"] = d;
                    }
                    else
                    {
                        var d = new Dictionary<string, object>();
                        d["saved"] = false;
                        d["cancelled"] = true;
                        result["ok"] = true;
                        result["data"] = d;
                    }
                }
            }
            catch (Exception ex)
            {
                var err = new Dictionary<string, object>();
                err["code"] = "save_failed";
                err["message"] = ex.Message;
                result["ok"] = false;
                result["error"] = err;
            }
            PostToWebView(_json.Serialize(result));
        }

        private void ForwardRpcToPipe(Dictionary<string, object> msg, object reqId)
        {
            Task.Run(delegate {
                try
                {
                    if (!WritePipeFrame(msg))
                    {
                        throw new IOException("CryptoVeilAgent service pipe is not connected.");
                    }
                }
                catch (Exception ex)
                {
                    var err = new Dictionary<string, object>();
                    err["code"] = "service_disconnected";
                    err["message"] = ex.Message;
                    var resp = new Dictionary<string, object>();
                    resp["version"] = 2;
                    resp["request_id"] = reqId;
                    resp["ok"] = false;
                    resp["error"] = err;
                    PostToWebView(_json.Serialize(resp));
                }
            });
        }

        private static SafePipeHandle OpenAsyncPipeHandle(string pipeShortName, int busyTimeoutMs)
        {
            const uint GENERIC_READ = 0x80000000;
            const uint GENERIC_WRITE = 0x40000000;
            const uint OPEN_EXISTING = 3;
            const uint FILE_FLAG_OVERLAPPED = 0x40000000;
            const uint SECURITY_SQOS_PRESENT = 0x00100000;
            const uint SECURITY_IDENTIFICATION = 0x00010000;
            IntPtr INVALID = new IntPtr(-1);

            string fullPath = @"\\.\pipe\" + pipeShortName;
            Stopwatch sw = Stopwatch.StartNew();
            while (true)
            {
                IntPtr raw = NativeWin32.CreateFileW(
                    fullPath,
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    IntPtr.Zero,
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    IntPtr.Zero
                );
                if (raw != INVALID && raw != IntPtr.Zero)
                {
                    return new SafePipeHandle(raw, true);
                }
                int err = Marshal.GetLastWin32Error();
                if ((err == 231 || err == 2) && sw.ElapsedMilliseconds < busyTimeoutMs)
                {
                    if (err == 231)
                    {
                        NativeWin32.WaitNamedPipeW(fullPath, 300);
                    }
                    else
                    {
                        Thread.Sleep(50);
                    }
                    continue;
                }
                throw new IOException("Pipe unavailable (Win32 err=" + err + ")");
            }
        }

        private void PostCurrentPipeStatus()
        {
            var statusPayload = new Dictionary<string, object>();
            statusPayload["type"] = "pipe_status";
            statusPayload["connected"] = _pipeConnected;
            statusPayload["app_version"] = "2.0.2";
            statusPayload["ui_bundle"] = "UI-v2-Pipe-Build-2.0.2";
            if (!_pipeConnected && !string.IsNullOrEmpty(_lastPipeError))
            {
                statusPayload["error"] = _lastPipeError;
            }
            PostToWebView(_json.Serialize(statusPayload));
        }

        private void ConnectPipeLoop()
        {
            _pipeCts = new CancellationTokenSource();
            CancellationToken ct = _pipeCts.Token;
            Task.Run(delegate {
                int backoffMs = 300;
                while (!ct.IsCancellationRequested)
                {
                    string pipeError = "";
                    try
                    {
                        SafePipeHandle safeHandle = OpenAsyncPipeHandle(_pipeShortName, 1200);
                        using (var pipe = new NamedPipeClientStream(PipeDirection.InOut, true, true, safeHandle))
                        {
                            lock (_pipeWriteLock)
                            {
                                _pipeStream = pipe;
                            }
                            _pipeConnected = true;
                            _lastPipeError = "";
                            backoffMs = 300;
                            UpdateTrayStatus("Monitoring: Service Connected");
                            PostCurrentPipeStatus();

                            while (!ct.IsCancellationRequested && pipe.IsConnected)
                            {
                                byte[] frame = ReadFramed(pipe, MaxFrameBytes);
                                if (frame == null) break;
                                string jsonStr = Encoding.UTF8.GetString(frame);
                                PostToWebView(jsonStr);
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        pipeError = ex.Message ?? "Named pipe connection unavailable";
                    }
                    finally
                    {
                        lock (_pipeWriteLock)
                        {
                            _pipeStream = null;
                        }
                        _pipeConnected = false;
                        _lastPipeError = pipeError;
                        UpdateTrayStatus("Monitoring: Waiting for Service");
                        PostCurrentPipeStatus();
                    }
                    if (!ct.IsCancellationRequested)
                    {
                        Thread.Sleep(backoffMs);
                        backoffMs = Math.Min(4000, backoffMs * 2);
                    }
                }
            }, ct);
        }

        private bool WritePipeFrame(Dictionary<string, object> payload)
        {
            byte[] data = Encoding.UTF8.GetBytes(_json.Serialize(payload));
            if (data.Length > MaxFrameBytes) return false;
            byte[] len = BitConverter.GetBytes(data.Length);
            lock (_pipeWriteLock)
            {
                if (_pipeStream == null || !_pipeStream.IsConnected) return false;
                _pipeStream.Write(len, 0, 4);
                _pipeStream.Write(data, 0, data.Length);
                _pipeStream.Flush();
                return true;
            }
        }

        private static byte[] ReadFramed(Stream stream, int maxBytes)
        {
            byte[] hdr = ReadExact(stream, 4, true);
            if (hdr == null) return null;
            int len = BitConverter.ToInt32(hdr, 0);
            if (len <= 0 || len > maxBytes) throw new InvalidDataException("Invalid pipe frame length.");
            return ReadExact(stream, len, false);
        }

        private static byte[] ReadExact(Stream stream, int count, bool allowEofAtStart)
        {
            byte[] buf = new byte[count];
            int off = 0;
            while (off < count)
            {
                int n = stream.Read(buf, off, count - off);
                if (n <= 0)
                {
                    if (allowEofAtStart && off == 0) return null;
                    throw new EndOfStreamException();
                }
                off += n;
            }
            return buf;
        }

        private void PostToWebView(string jsonText)
        {
            if (this.IsDisposed) return;
            try
            {
                this.BeginInvoke(new Action(delegate {
                    if (_webView != null && _webView.CoreWebView2 != null)
                    {
                        _webView.CoreWebView2.PostWebMessageAsJson(jsonText);
                    }
                }));
            }
            catch { }
        }

        private void UpdateTrayStatus(string text)
        {
            if (this.IsDisposed) return;
            try
            {
                this.BeginInvoke(new Action(delegate {
                    if (_trayStatusItem != null) _trayStatusItem.Text = text;
                }));
            }
            catch { }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeWin32.AddClipboardFormatListener(this.Handle);
            if (_startInTray)
            {
                this.BeginInvoke(new Action(delegate { this.Hide(); }));
            }
        }

        private void SendCompanionState(string status, string reason)
        {
            if (string.IsNullOrEmpty(_activeSessionToken)) return;
            try
            {
                var p = new Dictionary<string, object>();
                p["status"] = status;
                p["reason"] = reason;
                var req = new Dictionary<string, object>();
                req["version"] = 2;
                req["request_id"] = "cmp-" + DateTime.UtcNow.Ticks;
                req["session_token"] = _activeSessionToken;
                req["op"] = "desktop.companion_state";
                req["params"] = p;
                WritePipeFrame(req);
            }
            catch { }
        }

        private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
        {
            if (e.Mode == PowerModes.Suspend)
            {
                _companionReportedActive = false;
                SendCompanionState("USER_SESSION_UNAVAILABLE", "Windows entering sleep or suspend mode.");
            }
            else if (e.Mode == PowerModes.Resume)
            {
                if (_pipeConnected && !string.IsNullOrEmpty(_activeSessionToken))
                {
                    _companionReportedActive = true;
                    SendCompanionState("ACTIVE_COMPANION", "Windows resumed from sleep.");
                }
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_explicitTrayExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                this.Hide();
                return;
            }
            SendCompanionState("USER_SESSION_UNAVAILABLE", "Tray companion exited by user.");
            try { SystemEvents.PowerModeChanged -= OnPowerModeChanged; } catch { }
            try { NativeWin32.RemoveClipboardFormatListener(this.Handle); } catch { }
            if (_pipeCts != null) _pipeCts.Cancel();
            if (_trayIcon != null) _trayIcon.Visible = false;
            base.OnFormClosing(e);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == NativeWin32.WM_CLIPBOARDUPDATE)
            {
                HandleClipboardChangeSafe();
            }
            base.WndProc(ref m);
        }

        private void HandleClipboardChangeSafe()
        {
            try
            {
                uint seq = NativeWin32.GetClipboardSequenceNumber();
                if (seq == _lastClipboardSeq) return;
                _lastClipboardSeq = seq;

                if (!Clipboard.ContainsText()) return;
                string txt = Clipboard.GetText();
                if (string.IsNullOrEmpty(txt)) return;

                string hashHex;
                using (var sha = SHA256.Create())
                {
                    byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(txt));
                    var sb = new StringBuilder(64);
                    for (int i = 0; i < h.Length; i++) sb.Append(h[i].ToString("x2"));
                    hashHex = sb.ToString();
                }
                int len = txt.Length;
                txt = null; // discard immediately — never store clipboard content

                if (hashHex == _lastClipboardHash) return;
                DateTime now = DateTime.UtcNow;
                double deltaMs = (now - _lastClipboardChangeUtc).TotalMilliseconds;
                bool swapped = (_lastClipboardHash != null) && deltaMs < 250.0;
                string prev = _lastClipboardHash;
                _lastClipboardHash = hashHex;
                _lastClipboardChangeUtc = now;

                if (string.IsNullOrEmpty(_activeSessionToken)) return;

                var p = new Dictionary<string, object>();
                p["content_hash"] = hashHex;
                p["content_length"] = len;
                p["previous_hash"] = prev;
                p["delta_ms"] = Math.Round(deltaMs, 2);
                p["was_swapped"] = swapped;

                var req = new Dictionary<string, object>();
                req["version"] = 2;
                req["request_id"] = "clip-" + seq;
                req["session_token"] = _activeSessionToken;
                req["op"] = "clipboard.submit_hash";
                req["params"] = p;
                ForwardRpcToPipe(req, req["request_id"]);
            }
            catch { }
        }

        private void StartWakeListener()
        {
            Task.Run(delegate {
                while (!this.IsDisposed)
                {
                    _wakeEvent.WaitOne();
                    ShowAndActivateWindow();
                }
            });
        }

        private void ShowAndActivateWindow()
        {
            if (this.IsDisposed) return;
            try
            {
                this.BeginInvoke(new Action(delegate {
                    if (!this.Visible) this.Show();
                    if (this.WindowState == FormWindowState.Minimized) this.WindowState = FormWindowState.Normal;
                    this.Activate();
                    NativeWin32.SetForegroundWindow(this.Handle);
                }));
            }
            catch { }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            int sessionId = Process.GetCurrentProcess().SessionId;
            bool createdNew;
            string mutexName = "Local\\CryptoVeilDesktop_" + sessionId;
            string wakeName = "Local\\CryptoVeilDesktopWake_" + sessionId;

            using (var wakeEvt = new EventWaitHandle(false, EventResetMode.AutoReset, wakeName))
            using (var mutex = new Mutex(true, mutexName, out createdNew))
            {
                if (!createdNew)
                {
                    wakeEvt.Set();
                    return 0;
                }

                try { NativeWin32.SetProcessDPIAware(); } catch { }
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                string baseDir = AppDomain.CurrentDomain.BaseDirectory;
                string uiDir = Environment.GetEnvironmentVariable("CRYPTOVEIL_UI_DIR");
                if (string.IsNullOrEmpty(uiDir))
                {
                    string c1 = Path.Combine(baseDir, "ui");
                    string c2 = Path.Combine(baseDir, "dashboard");
                    string c3 = Path.GetFullPath(Path.Combine(baseDir, @"..\..\dashboard"));
                    uiDir = Directory.Exists(c1) ? c1 : (Directory.Exists(c2) ? c2 : c3);
                }

                string localApp = Environment.GetEnvironmentVariable("LOCALAPPDATA") ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                string userDataDir = Path.Combine(localApp, "CryptoVeil", "WebView2Profile");

                string fullPipe = Environment.GetEnvironmentVariable("CRYPTOVEIL_PIPE_NAME") ?? @"\\.\pipe\CryptoVeilAgentV2";
                string pipeShort = fullPipe.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase)
                    ? fullPipe.Substring(9)
                    : fullPipe;

                bool startInTray = Array.Exists(args, delegate(string a) { return string.Equals(a, "--tray", StringComparison.OrdinalIgnoreCase); });

                Application.Run(new MainDesktopForm(uiDir, userDataDir, pipeShort, wakeEvt, startInTray));
                return 0;
            }
        }
    }
}
