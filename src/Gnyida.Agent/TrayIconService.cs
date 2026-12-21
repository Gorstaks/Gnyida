using System;
using System.Diagnostics;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Text.Json;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Hosting;
using Gnyida.Core;

namespace Gnyida.Agent
{
    public class TrayIconService : IHostedService, IDisposable
    {
        // Native show/restore for Settings when the form HWND exists but is not WS_VISIBLE
        // (classic side-effect of Application.Run main form being WindowState=Minimized).
        private const int SwRestore = 9;
        private const int SwShow = 5;

        [DllImport("user32.dll")]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll")]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern bool BringWindowToTop(IntPtr hWnd);

        private readonly QuarantineManager _quarantine;
        private readonly string[] _eventLogPaths;
        private NotifyIcon? _notifyIcon;
        private ContextMenuStrip? _contextMenu;
        private Thread? _uiThread;
        private readonly CancellationTokenSource _cts = new();
        private readonly string _version;
        private (string RuleName, string ProcessName, double Confidence, string Evidence, int ProcessId)? _pendingDetection;
        private AgentDashboardForm? _settingsForm;

        private readonly GFocusSnapshot _focus;
        private GFocusForm? _focusForm;

        public TrayIconService(QuarantineManager quarantine, GFocusSnapshot focus, JsonlEventLogger? eventLogger = null)
        {
            _focus = focus;
            _quarantine = quarantine ?? new QuarantineManager();
            _version = LoadVersion();
            var serviceLog = Path.Combine(ProgramDataRoot, "events.jsonl");
            _eventLogPaths = eventLogger == null || string.Equals(serviceLog, eventLogger.LogFilePath, StringComparison.OrdinalIgnoreCase)
                ? new[] { serviceLog } : new[] { serviceLog, eventLogger.LogFilePath };
        }

        private static string LoadVersion()
        {
            var exeDir = AppContext.BaseDirectory;
            var versionFile = Path.Combine(exeDir, "version.txt");
            if (File.Exists(versionFile))
            {
                var text = File.ReadAllText(versionFile).Trim();
                if (!string.IsNullOrEmpty(text)) return text;
            }

            return typeof(TrayIconService).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        }

        public Task StartAsync(CancellationToken cancellationToken)
        {
            _uiThread = new Thread(RunUiThread);
            _uiThread.SetApartmentState(ApartmentState.STA);
            _uiThread.Start();
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken)
        {
            _cts.Cancel();
            if (_notifyIcon != null)
            {
                _notifyIcon.Visible = false;
                _notifyIcon.Dispose();
            }
            Application.Exit();
            return Task.CompletedTask;
        }

        private void RunUiThread()
        {
            _contextMenu = new ContextMenuStrip();
            var openItem = new ToolStripMenuItem(UiText.T("Settings"), null, OnOpenDashboard)
            {
                Font = new System.Drawing.Font(System.Drawing.SystemFonts.MenuFont!, System.Drawing.FontStyle.Bold)
            };
            _contextMenu.Items.Add(openItem);
            _contextMenu.Items.Add("GFocus", null, (_, _) =>
            {
                if (_focusForm == null || _focusForm.IsDisposed)
                    _focusForm = new GFocusForm(_focus);
                _focusForm.Show();
                if (_focusForm.WindowState == FormWindowState.Minimized)
                    _focusForm.WindowState = FormWindowState.Normal;
                _focusForm.Activate();
            });
            _contextMenu.Items.Add(new ToolStripSeparator());
            _contextMenu.Items.Add(UiText.T("Open Quarantine Folder"), null, OnOpenQuarantine);
            _contextMenu.Items.Add(UiText.T("Open Event Log"), null, OnOpenEventLog);
            _contextMenu.Items.Add(UiText.T("Open Data Folder"), null, OnOpenDataFolder);
            // No Exit Agent - service owns lifetime; tray exit was a soft self-stop that confused users.
            // No Report to Police on tray - filing stays under Settings -> Report to Police.

            System.Drawing.Icon? appIcon = null;
            try
            {
                var icoPath = Path.Combine(AppContext.BaseDirectory, "Gnyida.ico");
                if (File.Exists(icoPath))
                {
                    appIcon = new System.Drawing.Icon(icoPath);
                }
                else
                {
                    appIcon = System.Drawing.Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                }
            }
            catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.RunUiThread()"); }

            _notifyIcon = new NotifyIcon
            {
                Icon = appIcon ?? System.Drawing.SystemIcons.Shield,
                ContextMenuStrip = _contextMenu,
                Text = TrimTip($"Gnyida v{_version} - {UiText.T("Protection Active")}"),
                Visible = true
            };

            _notifyIcon.DoubleClick += OnOpenDashboard;

            var watchThread = new Thread(() => WatchLogFileSync(_cts.Token))
            {
                IsBackground = true,
                Name = "GnyidaLogWatcher"
            };
            watchThread.Start();

            Application.Run(new HiddenForm(_notifyIcon));
        }

        private class HiddenForm : Form
        {
            private readonly NotifyIcon _notifyIcon;
            private readonly int _taskbarCreatedMsg;

            [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
            private static extern int RegisterWindowMessage(string lpString);

            public HiddenForm(NotifyIcon notifyIcon)
            {
                _notifyIcon = notifyIcon;
                _taskbarCreatedMsg = RegisterWindowMessage("TaskbarCreated");

                // Do NOT use WindowState=Minimized for the Application.Run main form.
                // A minimized main form can leave modeless Settings windows in a
                // "handle exists but WS_VISIBLE off" ghost state (Settings appears
                // not to open after tray click / shell recovery).
                ShowInTaskbar = false;
                FormBorderStyle = FormBorderStyle.FixedToolWindow;
                StartPosition = FormStartPosition.Manual;
                Location = new System.Drawing.Point(-10000, -10000);
                Size = new System.Drawing.Size(1, 1);
                Opacity = 0;
                ShowIcon = false;
                Text = "Gnyida Agent";

                _ = this.Handle;
            }

            protected override void WndProc(ref Message m)
            {
                if (m.Msg == _taskbarCreatedMsg)
                {
                    try
                    {
                        _notifyIcon.Visible = false;
                        _notifyIcon.Visible = true;
                    }
                    catch (Exception ex) { BestEffort.Debug(ex, "HiddenForm.WndProc()"); }
                }
                base.WndProc(ref m);
            }
        }

        private void OnOpenDashboard(object? sender, EventArgs e)
        {
            ShowDashboard();
        }

        private void ShowDashboard()
        {
            if (_settingsForm == null || _settingsForm.IsDisposed)
            {
                _settingsForm = new AgentDashboardForm(_version, WebDashboardService.DashboardLaunchUrl);
                _settingsForm.FormClosed += (_, _) => _settingsForm = null;
            }

            if (_settingsForm.WindowState == FormWindowState.Minimized)
                _settingsForm.WindowState = FormWindowState.Normal;

            _settingsForm.Show();
            try
            {
                ShowWindow(_settingsForm.Handle, SwRestore);
                ShowWindow(_settingsForm.Handle, SwShow);
                BringWindowToTop(_settingsForm.Handle);
                SetForegroundWindow(_settingsForm.Handle);
            }
            catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.ShowDashboard()"); }
            _settingsForm.Activate();
            _settingsForm.BringToFront();
        }

        // NotifyIcon.Text throws above 63 characters (translations are often longer than English).
        private static string TrimTip(string tip) => tip.Length > 63 ? tip.Substring(0, 63) : tip;

        private static string ProgramDataRoot =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Gnyida");

        private void OnOpenQuarantine(object? sender, EventArgs e)
        {
            try
            {
                var qDir = Path.Combine(ProgramDataRoot, "Quarantine");
                if (!Directory.Exists(qDir))
                {
                    MessageBox.Show(
                        UiText.T("Quarantine folder does not exist yet. It is created by the Gnyida service when the first file is quarantined."),
                        "Gnyida", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }

                // net48: ProcessStartInfo.ArgumentList is not available
                AgentDashboardForm.OpenFolder(qDir);
            }
            catch (Exception ex)
            {
                MessageBox.Show($"{UiText.T("Failed to open quarantine:")} {ex.Message}");
            }
        }

        private void OnOpenEventLog(object? sender, EventArgs e)
        {
            try
            {
                var logFile = Path.Combine(ProgramDataRoot, "events.jsonl");
                if (File.Exists(logFile))
                {
                    // net48: ProcessStartInfo.ArgumentList is not available
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = System.IO.Path.Combine(Environment.SystemDirectory, "notepad.exe"),
                        UseShellExecute = true,
                        Arguments = "\"" + logFile + "\""
                    });
                }
                else
                {
                    MessageBox.Show(UiText.T("Event log not found yet."), "Gnyida",
                        MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show($"{UiText.T("Failed to open event log:")} {ex.Message}");
            }
        }

        private void OnOpenDataFolder(object? sender, EventArgs e)
        {
            AgentDashboardForm.OpenFolder(ProgramDataRoot);
        }

        public void Dispose()
        {
            try { _settingsForm?.Dispose(); } catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.Dispose()"); }
            _settingsForm = null;
            _notifyIcon?.Dispose();
            _contextMenu?.Dispose();
            _focusForm?.Dispose();
            _cts.Dispose();
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Synchronous log watcher on a dedicated background thread.
        /// Never touches the STA message pump.
        /// </summary>
        private void WatchLogFileSync(CancellationToken cancellationToken)
        {
            var offsets = new System.Collections.Generic.Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var path in _eventLogPaths)
            {
                try { offsets[path] = File.Exists(path) ? new FileInfo(path).Length : 0; }
                catch (IOException) { offsets[path] = 0; }
                catch (UnauthorizedAccessException) { offsets[path] = 0; }
            }

            var shownCache = new System.Collections.Generic.Dictionary<string, DateTime>();

            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    var now = DateTime.UtcNow;
                    var keysToRemove = new System.Collections.Generic.List<string>();
                    foreach (var kvp in shownCache)
                    {
                        if (now - kvp.Value > TimeSpan.FromSeconds(30))
                            keysToRemove.Add(kvp.Key);
                    }
                    foreach (var k in keysToRemove)
                        shownCache.Remove(k);

                    foreach (var logFile in _eventLogPaths)
                    {
                        long lastOffset = offsets[logFile];
                        if (File.Exists(logFile))
                        {
                            using var fs = new FileStream(logFile, FileMode.Open, FileAccess.Read,
                                FileShare.ReadWrite | FileShare.Delete);
                            if (fs.Length < lastOffset)
                                lastOffset = 0;

                            if (fs.Length > lastOffset)
                            {
                                fs.Seek(lastOffset, SeekOrigin.Begin);
                                using var reader = new StreamReader(fs, System.Text.Encoding.UTF8, false, 4096, true);
                                string? line;
                                while ((line = reader.ReadLine()) != null)
                                {
                                    if (line.Contains("\"type\":\"detection\"", StringComparison.OrdinalIgnoreCase))
                                    {
                                        try
                                        {
                                            using var doc = JsonDocument.Parse(line);
                                            var data = doc.RootElement.GetProperty("data");
                                            var ruleName = data.GetProperty("RuleName").GetString() ?? "Threat Detected";
                                            var processName = data.GetProperty("ProcessName").GetString() ?? "unknown";
                                            var confidence = data.GetProperty("Confidence").GetDouble();
                                            var evidence = data.GetProperty("Evidence").GetString() ?? "";

                                            int tierVal = 1;
                                            if (data.TryGetProperty("Tier", out var tierProp))
                                                tierVal = tierProp.GetInt32();

                                            if (tierVal == 0)
                                                _pendingDetection = (ruleName, processName, confidence, evidence, data.GetProperty("ProcessId").GetInt32());
                                        }
                                        catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.WatchLogFileSync()"); }
                                    }
                                    else if (line.Contains("\"type\":\"response\"", StringComparison.OrdinalIgnoreCase))
                                    {
                                        try
                                        {
                                            using var doc = JsonDocument.Parse(line);
                                            var data = doc.RootElement.GetProperty("data");
                                            var actionTaken = data.GetProperty("ActionTaken").GetString() ?? "";

                                            bool verified = data.TryGetProperty("Execution", out var execution) &&
                                                execution.ValueKind == JsonValueKind.Object &&
                                                execution.TryGetProperty("VerifiesRequestedAction", out var verifiedFlag) &&
                                                verifiedFlag.ValueKind == JsonValueKind.True;
                                            if (_pendingDetection.HasValue && verified &&
                                                data.GetProperty("ProcessId").GetInt32() == _pendingDetection.Value.ProcessId &&
                                                (actionTaken == "KILL" || actionTaken == "QUARANTINE_AND_KILL" ||
                                                 actionTaken == "NETWORK_ISOLATE" || actionTaken == "REMOVE_CERT_AND_KILL_ADDER"))
                                            {
                                                var (ruleName, processName, confidence, evidence, _) = _pendingDetection.Value;

                                                var cacheKey = $"{ruleName}:{processName}";
                                                if (shownCache.TryGetValue(cacheKey, out var lastShown))
                                                {
                                                    if (DateTime.UtcNow - lastShown < TimeSpan.FromSeconds(30))
                                                    {
                                                        _pendingDetection = null;
                                                        continue;
                                                    }
                                                }
                                                shownCache[cacheKey] = DateTime.UtcNow;

                                                try
                                                {
                                                    if (_notifyIcon != null)
                                                    {
                                                        // The rule name stays English: it is evidence and matches the logs.
                                                        _notifyIcon.Text = TrimTip($"Gnyida v{_version} - {UiText.T("last:")} {ruleName}");
                                                    }
                                                }
                                                catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.WatchLogFileSync()"); }
                                            }
                                            _pendingDetection = null;
                                        }
                                        catch { _pendingDetection = null; }
                                    }
                                }
                                offsets[logFile] = fs.Position;
                            }
                        }
                    }
                }
                catch (Exception ex) { BestEffort.Debug(ex, "TrayIconService.WatchLogFileSync()"); }

                if (cancellationToken.WaitHandle.WaitOne(1000)) break;
            }
        }
    }
}
