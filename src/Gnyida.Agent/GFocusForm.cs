using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Gnyida.Core;

namespace Gnyida.Agent;

internal sealed class GFocusForm : Form
{
    private readonly CancellationTokenSource _stop = new();
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 2000 };
    private readonly ListView _list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
    private readonly Label _status = new() { Dock = DockStyle.Top, Height = 32 };
    private readonly CheckBox _browser = new() { Dock = DockStyle.Top, Height = 32, Text = UiText.T("Browsers only") };
    private readonly string _pref = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Gnyida", "gfocus-browsers.txt");
    private readonly GFocusSnapshot _snapshot;

    internal GFocusForm(GFocusSnapshot snapshot)
    {
        _snapshot = snapshot;
        Text = "GFocus · " + UiText.T("Established TCP connections");
        Width = 760;
        Height = 480;
        Padding = new Padding(12);
        _list.Columns.Add(UiText.T("Application"), 200);
        _list.Columns.Add("PID", 80);
        _list.Columns.Add(UiText.T("Remote endpoint"), 310);
        _list.Columns.Add(UiText.T("Focus"), 100);
        var enforce = new Button { Dock = DockStyle.Bottom, Height = 38,
            Text = UiText.T("Start experimental restrictions (administrator)") };
        var tool = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "GFocus", "Gnyida.GFocus.exe");
        enforce.Enabled = File.Exists(tool);
        enforce.Click += (_, _) =>
        {
            try
            {
                using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(tool)
                    { UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(tool) });
            }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "GFocus"); }
        };
        Controls.AddRange(new Control[] { _list, _browser, _status, enforce });
        try { _browser.Checked = File.Exists(_pref) && File.ReadAllText(_pref) == "1"; }
        catch (Exception ex) { BestEffort.Debug(ex, "GFocus preferences"); }
        _browser.CheckedChanged += (_, _) =>
        {
            _list.Items.Clear();
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_pref)!);
                File.WriteAllText(_pref, _browser.Checked ? "1" : "0");
            }
            catch (Exception ex) { BestEffort.Debug(ex, "GFocus preferences"); }
        };
        _timer.Tick += RefreshRows;
        Shown += RefreshRows;
    }

    private async void RefreshRows(object? sender, EventArgs e)
    {
        _timer.Stop();
        var token = _stop.Token;
        bool filter = _browser.Checked;
        try
        {
            var data = await Task.Run(() => _snapshot.Read(filter, token), token);
            if (token.IsCancellationRequested || filter != _browser.Checked) return;
            _status.Text = UiText.T("Foreground") + " · " + data.Focus + "      TCP · " + data.Rows.Count;
            int top = _list.TopItem?.Index ?? 0;
            _list.BeginUpdate();
            try
            {
                _list.Items.Clear();
                foreach (var row in data.Rows.OrderByDescending(r => r.Focused).ThenBy(r => r.App).ThenBy(r => r.Remote))
                    _list.Items.Add(new ListViewItem(new[] { row.App, row.Pid.ToString(), row.Remote,
                        row.Focused ? UiText.T("Active") : "" }));
                if (top < _list.Items.Count) _list.TopItem = _list.Items[top];
            }
            finally { _list.EndUpdate(); }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            BestEffort.Debug(ex, "GFocus refresh");
            if (!token.IsCancellationRequested)
            {
                _list.Items.Clear();
                _status.Text = UiText.T("Connection data unavailable");
            }
        }
        finally { if (!token.IsCancellationRequested) _timer.Start(); }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_stop.IsCancellationRequested)
        {
            _stop.Cancel();
            _timer.Dispose();
            _stop.Dispose();
        }
        base.Dispose(disposing);
    }
}
