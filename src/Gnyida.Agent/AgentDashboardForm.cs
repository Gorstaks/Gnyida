using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Gnyida.Agent
{
    /// <summary>
    /// Thin shell form hosting an embedded browser that displays the Gnyida web dashboard
    /// served by <see cref="WebDashboardService"/> on localhost.
    ///
    /// The page needs the Edge/Chromium WebView2 control. Until 3.8 a host without the WebView2 Runtime fell back to
    /// the WinForms WebBrowser (IE11 emulation); the redesigned page uses CSS the IE engine can't render, so that host
    /// now gets a native panel that says what to install, instead of a broken window (graceful degradation, NFR-2).
    /// WebView2 ships with current Windows 10 and 11.
    ///
    /// v3.2.7: WebView2 types are isolated in <see cref="WebView2Host"/> so the CLR never
    /// JIT-compiles WebView2 method bodies when the assemblies are absent. Previously a
    /// TypeLoadException during JIT of TryStartWebView2() would escape the try/catch and crash
    /// the STA thread before the tray icon appeared.
    ///
    /// No async/await is used on the Agent STA thread (NFR-6): WebView2 initialization is driven
    /// via the CoreWebView2InitializationCompleted event, not awaited.
    /// </summary>
    public sealed class AgentDashboardForm : Form
    {
        private readonly string _launchUrl;
        private readonly string _version;
        private readonly System.Threading.CancellationTokenSource _webView2InstallCts = new();

        public AgentDashboardForm(string version, string launchUrl)
        {
            _launchUrl = launchUrl;
            _version = version;

            Text = "Gnyida";
            StartPosition = FormStartPosition.CenterScreen;
            // Logical 1200x780 (minimum 980x640) scaled to the real display DPI, but capped to a
            // sane share of the work area. Control.DeviceDpi reports 96 without the .NET
            // PerMonitorV2 app.config opt-in even though this process is system DPI aware, which
            // made the window open at raw pixel size on scaled displays since 4.2.7.
            float scale = Math.Max(1f, DisplayDpi() / 96f);
            var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1080);
            int maxWidth = (int)(area.Width * 0.7), maxHeight = (int)(area.Height * 0.85);
            Size Fit(int width, int height) => new Size(
                Math.Min((int)(width * scale), maxWidth), Math.Min((int)(height * scale), maxHeight));
            MinimumSize = Fit(980, 640);
            Size = Fit(1200, 780);
            BackColor = Color.FromArgb(0x0D, 0x11, 0x17);
            ShowInTaskbar = true;
            FormBorderStyle = FormBorderStyle.Sizable;
            MaximizeBox = true;
            MinimizeBox = true;

            try
            {
                var icoPath = Path.Combine(AppContext.BaseDirectory, "Gnyida.ico");
                if (File.Exists(icoPath))
                    Icon = new Icon(icoPath);
                else
                    Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch (Exception ex) { /* icon optional */ Gnyida.Core.BestEffort.Debug(ex, "AgentDashboardForm.AgentDashboardForm"); }

            Load += OnFormLoad;
        }

        /// <summary>The system display DPI from GDI. Reliable in a system-DPI-aware process,
        /// unlike Control.DeviceDpi before the .NET PerMonitorV2 opt-in (see the sizing note).</summary>
        private static int DisplayDpi()
        {
            IntPtr dc = GetDC(IntPtr.Zero);
            try { return GetDeviceCaps(dc, 88 /* LOGPIXELSX */); }
            finally { ReleaseDC(IntPtr.Zero, dc); }
        }

        [DllImport("user32.dll")] private static extern IntPtr GetDC(IntPtr hwnd);
        [DllImport("user32.dll")] private static extern int ReleaseDC(IntPtr hwnd, IntPtr hdc);
        [DllImport("gdi32.dll")] private static extern int GetDeviceCaps(IntPtr hdc, int index);

        private void OnFormLoad(object? sender, EventArgs e)
        {
            // v3.2.7: WebView2Host is a separately-compiled helper class. Calling it through a
            // method boundary means the CLR only JIT-compiles WebView2 method bodies if the
            // assemblies actually load. A TypeLoadException / BadImageFormatException raised here
            // is caught and degrades cleanly to the legacy browser — previously the exception
            // escaped the try/catch in TryStartWebView2 because it fired during JIT of that very
            // method, before execution reached the try block.
            bool webViewStarted = false;
            try
            {
                webViewStarted = WebView2Host.TryStart(this, _launchUrl, _version, OnFallbackRequested);
            }
            catch (Exception ex) when (IsWebView2AssemblyException(ex))
            {
                // WebView2 managed assemblies or native loader are absent. Degrade immediately.
                ReportWebView2Unavailable("assembly load failed: " + ex.GetBaseException().Message);
                MarkLegacyMode();
            }

            if (!webViewStarted)
                ShowWebView2Required();
        }

        // Called by WebView2Host on the STA thread when WebView2 init fails at runtime.
        private void OnFallbackRequested(string reason)
        {
            if (_fellBack) return;
            _fellBack = true;
            ReportWebView2Unavailable(reason);
            MarkLegacyMode();
            ShowWebView2Required();
        }

        private bool _fellBack;

        /// <summary>
        /// Returns true for exceptions that indicate the WebView2 managed assemblies or native
        /// loader could not be found or loaded — distinct from runtime-absent errors which
        /// ProbeWebView2Runtime inside WebView2Host handles separately.
        /// </summary>
        private static bool IsWebView2AssemblyException(Exception ex)
        {
            for (var e = ex; e != null; e = e.InnerException)
            {
                if (e is System.IO.FileNotFoundException ||
                    e is System.IO.FileLoadException ||
                    e is BadImageFormatException ||
                    e is TypeLoadException)
                    return true;
            }
            return false;
        }

        /// <summary>
        /// Records that WebView2 is unavailable, so the window shows the install notice instead of the page.
        /// Written to agent_runtime.log (not agent_crash.log — this is a status notice, not a crash).
        /// </summary>
        private void ReportWebView2Unavailable(string reason)
        {
            try
            {
                var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
                var logPath = Path.Combine(programData, "Gnyida", "agent_runtime.log");
                var msg = $"[{DateTime.UtcNow:o}] [Info] WebView2 unavailable: {reason}. " +
                          "Settings window shows the install notice. " +
                          "Install the Microsoft Edge WebView2 Runtime (Evergreen) to use it." +
                          Environment.NewLine;
                File.AppendAllText(logPath, msg);
                System.Diagnostics.Trace.TraceWarning(
                    "Gnyida: WebView2 unavailable ({0}); settings window needs the WebView2 Runtime.", reason);
            }
            catch (Exception ex) { /* logging is best-effort */ Gnyida.Core.BestEffort.Debug(ex, "AgentDashboardForm.ReportWebView2Unavailable"); }
        }

        private void MarkLegacyMode()
        {
            try { Text = "Gnyida"; }
            catch (Exception ex) { /* cosmetic */ Gnyida.Core.BestEffort.Debug(ex, "AgentDashboardForm.MarkLegacyMode"); }
        }

        /// <summary>
        /// Shown when WebView2 can't start. Plain WinForms, so it works on any Windows. It deliberately offers no
        /// "open in your browser" link: the launch URL carries the session token, which would end up in browser history.
        /// </summary>
        private void ShowWebView2Required()
        {
            SuspendLayout();
            Controls.Clear();
            var panel = new TableLayoutPanel
            {
                Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5, Padding = new Padding(48),
                BackColor = Color.FromArgb(0x11, 0x13, 0x18),
            };
            var title = new Label
            {
                Text = "This window needs Microsoft Edge WebView2", AutoSize = true, ForeColor = Color.FromArgb(0xEE, 0xF0, 0xF4),
                Font = new Font("Segoe UI", 16f, FontStyle.Bold), Margin = new Padding(0, 0, 0, 10),
            };
            var body = new Label
            {
                Text = "Gnyida shows its settings with WebView2, a free Microsoft component that comes with Windows 10 and 11. " +
                       "It isn't installed or working on this PC. Gnyida keeps protecting the PC either way; only this window is affected." +
                       Environment.NewLine + Environment.NewLine +
                       "Gnyida can install it for you. It downloads from Microsoft and installs only for your account, so no administrator approval is needed.",
                AutoSize = true, MaximumSize = new Size(620, 0), ForeColor = Color.FromArgb(0xA3, 0xA9, 0xB6),
                Font = new Font("Segoe UI", 10.5f), Margin = new Padding(0, 0, 0, 22),
            };
            var install = new Button
            {
                Text = "Install WebView2", AutoSize = true, FlatStyle = FlatStyle.Flat, Padding = new Padding(14, 6, 14, 6),
                BackColor = Color.FromArgb(0x5B, 0x9D, 0xFF), ForeColor = Color.White, Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            };
            install.FlatAppearance.BorderSize = 0;
            var progress = new Label
            {
                Text = "", AutoSize = true, MaximumSize = new Size(620, 0), ForeColor = Color.FromArgb(0xA3, 0xA9, 0xB6),
                Font = new Font("Segoe UI", 10f), Margin = new Padding(0, 14, 0, 0),
            };
            install.Click += (s, e) => InstallWebView2(install, progress);
            var close = new Button
            {
                Text = "Close", AutoSize = true, FlatStyle = FlatStyle.Flat, Padding = new Padding(14, 6, 14, 6), Margin = new Padding(0, 10, 0, 0),
                BackColor = Color.FromArgb(0x22, 0x26, 0x30), ForeColor = Color.FromArgb(0xEE, 0xF0, 0xF4), Font = new Font("Segoe UI", 10f),
            };
            close.FlatAppearance.BorderSize = 0;
            close.Click += (s, e) => Close();
            panel.Controls.Add(title, 0, 0);
            panel.Controls.Add(body, 0, 1);
            panel.Controls.Add(install, 0, 2);
            panel.Controls.Add(close, 0, 3);
            panel.Controls.Add(progress, 0, 4);
            Controls.Add(panel);
            ResumeLayout();
        }

        /// <summary>
        /// Installs WebView2 on a background thread (no async/await on the Agent STA thread, NFR-6), then tries to open
        /// the page again on the UI thread.
        /// </summary>
        private void InstallWebView2(Button install, Label progress)
        {
            install.Enabled = false;
            progress.Text = "Downloading WebView2 from Microsoft and installing it. This can take a minute...";
            System.Threading.Tasks.Task.Run(() => WebView2Installer.DownloadAndInstall(_webView2InstallCts.Token)).ContinueWith(t =>
            {
                var outcome = t.Status == System.Threading.Tasks.TaskStatus.RanToCompletion ? t.Result : WebView2Installer.Outcome.InstallerFailed;
                try { BeginInvoke(new Action(() => AfterWebView2Install(outcome, install, progress))); }
                catch (InvalidOperationException ex) { /* window closed while installing */ Gnyida.Core.BestEffort.Debug(ex, "AgentDashboardForm.InstallWebView2"); }
            }, System.Threading.Tasks.TaskScheduler.Default);
        }

        private void AfterWebView2Install(WebView2Installer.Outcome outcome, Button install, Label progress)
        {
            if (IsDisposed) return;
            if (outcome == WebView2Installer.Outcome.Installed)
            {
                Controls.Clear();
                _fellBack = false;
                bool started = false;
                try { started = WebView2Host.TryStart(this, _launchUrl, _version, OnFallbackRequested); }
                catch (Exception ex) when (IsWebView2AssemblyException(ex)) { started = false; }
                if (!started)
                {
                    ShowWebView2Required();
                    MessageBox.Show(this, "WebView2 is installed. Close this window and open Gnyida again from the tray icon.",
                        "Gnyida", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                return;
            }
            install.Enabled = true;
            progress.Text = outcome switch
            {
                WebView2Installer.Outcome.DownloadFailed => "The download didn't work. Check your internet connection and try again.",
                WebView2Installer.Outcome.NotSignedByMicrosoft => "The downloaded file wasn't signed by Microsoft, so Gnyida didn't run it. Try again later.",
                WebView2Installer.Outcome.FileInUse => "WebView2 setup could not access a file after three attempts (0x80070020). Close other installers and try again.",
                WebView2Installer.Outcome.TimedOut => "The installer is taking unusually long. It may still finish; reopen Gnyida in a few minutes.",
                _ => "The installer didn't finish. You can also get WebView2 from microsoft.com/edge/webview2.",
            };
        }

        /// <summary>
        /// Opens the specified folder in Explorer. Used by TrayIconService context menu.
        /// </summary>
        internal static void OpenFolder(string path)
        {
            try
            {
                if (!Directory.Exists(path))
                {
                    MessageBox.Show(
                        $"Folder does not exist yet:\n{path}",
                        "Gnyida", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return;
                }
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo
                {
                    FileName = path,
                    UseShellExecute = true,
                    Verb = "open"
                });
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    $"Could not open folder:\n{path}\n\n{ex.Message}",
                    "Gnyida", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        /// <summary>Cancels any in-flight WebView2 install so its waits end promptly with the window.</summary>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _webView2InstallCts.Cancel();
                _webView2InstallCts.Dispose();
            }
            base.Dispose(disposing);
        }

    }
}
