using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Gnyida.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Agent;

/// <summary>
/// GFocus sensor for this desktop session. No window or tray item. Reports three facts to the service:
/// a window gained focus or stayed exposed on screen for three seconds (admit), a click followed by browser
/// navigation (link), and a click on a media control (media). The service re-reads every claimed
/// process and owns all network filters, so a missing or stopped sensor only means nothing is admitted.
/// </summary>
internal sealed class GFocusSensor : BackgroundService
{
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [StructLayout(LayoutKind.Sequential)] private struct Msg { public IntPtr Window; public uint Message; public IntPtr W, L; public uint Time; public int X, Y; }
    [DllImport("user32.dll")] private static extern int GetMessage(out Msg msg, IntPtr window, uint min, uint max);
    [DllImport("user32.dll")] private static extern bool TranslateMessage(ref Msg msg);
    [DllImport("user32.dll")] private static extern IntPtr DispatchMessage(ref Msg msg);
    [DllImport("user32.dll", SetLastError = true)] private static extern bool PostThreadMessage(uint thread, uint msg, IntPtr w, IntPtr l);
    [DllImport("kernel32.dll")] private static extern uint GetCurrentThreadId();

    private delegate bool WindowCallback(IntPtr hwnd, IntPtr state);
    [DllImport("user32.dll")] private static extern bool EnumWindows(WindowCallback callback, IntPtr state);

    private const int MaxInFlight = 4;
    private static readonly TimeSpan Resend = TimeSpan.FromSeconds(10);
    private readonly ProcessAncestryCache _ancestry;
    private readonly ILogger<GFocusSensor> _logger;
    private int _inFlight;

    public GFocusSensor(ProcessAncestryCache ancestry, ILogger<GFocusSensor> logger)
    {
        _ancestry = ancestry;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken token)
    {
        using var self = Process.GetCurrentProcess();
        if (self.SessionId == 0) return;
        int ownPid = self.Id;

        // WinEvent hooks are delivered through the message queue of the thread that installed them.
        var ready = new TaskCompletionSource<(GFocusForegroundEvents Events, uint Thread)>(TaskCreationOptions.RunContinuationsAsynchronously);
        var pump = new Thread(() =>
        {
            GFocusForegroundEvents? events = null;
            try
            {
                events = new GFocusForegroundEvents();
                ready.TrySetResult((events, GetCurrentThreadId()));
                while (GetMessage(out var msg, IntPtr.Zero, 0, 0) > 0)
                {
                    TranslateMessage(ref msg);
                    DispatchMessage(ref msg);
                }
            }
            catch (Exception ex) { ready.TrySetException(ex); }
            finally { events?.Dispose(); }
        }) { IsBackground = true, Name = "GFocus foreground events" };
        pump.SetApartmentState(ApartmentState.STA);
        pump.Start();

        (GFocusForegroundEvents Events, uint Thread) hook;
        try { hook = await ready.Task.ConfigureAwait(false); }
        catch (Exception ex)
        {
            _logger.LogError(ex, "[GFocus] Foreground events unavailable; no window can be admitted in this session");
            return;
        }

        try
        {
            using var links = new GFocusBrowserLinks();
            var clock = Stopwatch.StartNew();
            var samples = new Dictionary<IntPtr, GFocusDwell>();
            var sent = new Dictionary<(int, long, string), TimeSpan>();
            while (!token.IsCancellationRequested)
            {
                try
                {
                    var windows = new List<IntPtr>();
                    if (!EnumWindows((hwnd, _) => { windows.Add(hwnd); return true; }, IntPtr.Zero))
                        throw new InvalidOperationException("Window enumeration failed");
                    var next = new Dictionary<IntPtr, GFocusDwell>();
                    var active = new Dictionary<(int, long, string), TimeSpan>();
                    foreach (var hwnd in windows)
                    {
                        if (!GFocusVisibility.Exposed(hwnd)) continue;
                        GetWindowThreadProcessId(hwnd, out int owner);
                        if (owner <= 0 || owner == ownPid) continue;
                        var identity = _ancestry.ReadCurrentIdentity(owner);
                        if (identity == null) continue;
                        if (GFocusVisibility.IsSystemFrame(identity.ImagePath))
                        {
                            if (!GFocusVisibility.Exposed(hwnd, owner, out int content) || content == ownPid) continue;
                            owner = content;
                            identity = _ancestry.ReadCurrentIdentity(owner);
                            if (identity == null || GFocusVisibility.IsSystemFrame(identity.ImagePath)) continue;
                        }
                        var now = clock.Elapsed;
                        if (!samples.TryGetValue(hwnd, out var dwell)) dwell = new GFocusDwell();
                        next[hwnd] = dwell;
                        if (!dwell.Ready(hwnd, owner, identity.CreationTicks, identity.ImagePath, 0, true, now, foreground: hwnd == GetForegroundWindow())) continue;
                        var key = (owner, identity.CreationTicks, identity.ImagePath);
                        if (active.ContainsKey(key)) continue;
                        if (sent.TryGetValue(key, out var last) && now - last < Resend)
                            active[key] = last;
                        else if (Send(GFocusReportKind.Admit, owner, identity.CreationTicks, identity.ImagePath))
                            active[key] = now;
                    }
                    samples = next;
                    sent = active;

                    // Clicks still require a stable foreground window.
                    long epoch = hook.Events.Epoch;
                    var window = GetForegroundWindow();
                    GetWindowThreadProcessId(window, out int pid);
                    var app = pid > 0 && pid != ownPid ? _ancestry.ReadCurrentIdentity(pid) : null;
                    bool exposed = app != null && GFocusVisibility.Exposed(window)
                        && GetForegroundWindow() == window && epoch == hook.Events.Epoch;
                    int link = links.Take();
                    if (exposed && link == pid) Send(GFocusReportKind.Link, pid, app!.CreationTicks, app.ImagePath);
                    int media = links.TakeMedia();
                    if (exposed && media == pid) Send(GFocusReportKind.Media, pid, app!.CreationTicks, app.ImagePath);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    samples.Clear();
                    _logger.LogDebug(ex, "[GFocus] Visibility sample failed");
                }
                await links.WaitAsync(token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        finally
        {
            const uint Quit = 0x0012;
            if (!PostThreadMessage(hook.Thread, Quit, IntPtr.Zero, IntPtr.Zero))
                _logger.LogDebug("[GFocus] Could not stop the foreground event thread ({Error})", Marshal.GetLastWin32Error());
        }
    }

    // Fire and forget with a small cap, so a slow service never stalls the three-second dwell sampling.
    private bool Send(GFocusReportKind kind, int pid, long born, string image)
    {
        if (Interlocked.Increment(ref _inFlight) > MaxInFlight)
        {
            Interlocked.Decrement(ref _inFlight);
            return false;
        }
        var body = JsonSerializer.Serialize(new GFocusReportBody { Kind = kind, Pid = pid, Born = born, Image = image });
        _ = Task.Run(async () =>
        {
            try
            {
                if (await ServiceAgentIpcClient.RequestAsync("gfocus", body, 2000).ConfigureAwait(false) == null)
                    _logger.LogDebug("[GFocus] Service did not accept a {Kind} report", kind);
            }
            finally { Interlocked.Decrement(ref _inFlight); }
        });
        return true;
    }
}
