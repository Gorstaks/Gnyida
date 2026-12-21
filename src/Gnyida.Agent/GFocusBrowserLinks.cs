using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Automation;

namespace Gnyida.Agent;

// Automation can block on another application. Keep it off the filter refresh thread.
internal sealed class GFocusBrowserLinks : IDisposable
{
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("user32.dll")] private static extern short GetAsyncKeyState(int virtualKey);
    [DllImport("user32.dll")] private static extern bool GetCursorPos(out System.Drawing.Point point);
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(System.Drawing.Point point);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window, uint flags);
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly CancellationTokenSource _stop = new();
    private readonly Gnyida.Core.GFocusNavigation _navigation = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private int _pid;
    private (int Pid, IntPtr Window, TimeSpan When) _media;
    private readonly object _gate = new();

    internal GFocusBrowserLinks()
    {
        var token = _stop.Token;
        _ = Task.Run(() => ObserveAsync(token), token);
    }

    private async Task ObserveAsync(CancellationToken token)
    {
        IntPtr previous = IntPtr.Zero;
        AutomationElement? bar = null;
        bool pressed = false;
        int previousPid = 0;
        bool browser = false;
        TimeSpan nextSearch = TimeSpan.Zero;
        while (!token.IsCancellationRequested)
        {
            try
            {
                var window = GetForegroundWindow();
                GetWindowThreadProcessId(window, out int pid);
                bool down = (GetAsyncKeyState(1) & 0x8000) != 0;
                bool clicked = down && !pressed && window == previous && pid == previousPid;
                pressed = down;
                if (window != previous || previousPid != pid)
                {
                    _navigation.Observe(IntPtr.Zero, null, false, _clock.Elapsed);
                    previous = window;
                    previousPid = pid;
                    bar = null;
                    browser = false;
                    if (pid > 0)
                    {
                        using var process = Process.GetProcessById(pid);
                        browser = Gnyida.Core.GFocusNavigation.IsBrowser(process.ProcessName);
                    }
                }
                if (pid > 0 && window != IntPtr.Zero)
                {
                    var sampled = _clock.Elapsed;
                    if (clicked && MediaUnderPointer(window) && GetForegroundWindow() == window && !token.IsCancellationRequested)
                    {
                        lock (_gate) _media = (pid, window, sampled);
                        if (_wake.CurrentCount == 0) _wake.Release();
                    }
                    if (browser && (bar != null || _clock.Elapsed >= nextSearch))
                    {
                        nextSearch = _clock.Elapsed + TimeSpan.FromSeconds(1);
                        bar ??= FindAddressBar(window);
                        if (bar != null)
                        {
                            var state = bar.Current;
                            if (!state.IsOffscreen && !state.IsPassword && state.ProcessId == pid &&
                                !state.BoundingRectangle.IsEmpty && state.BoundingRectangle.Width > 0 &&
                                !state.HasKeyboardFocus && bar.TryGetCurrentPattern(ValuePattern.Pattern, out var value))
                            {
                                string address = ((ValuePattern)value).Current.Value;
                                if (GetForegroundWindow() == window && !token.IsCancellationRequested &&
                                    _navigation.Observe(window, address, clicked, _clock.Elapsed))
                                {
                                    Interlocked.Exchange(ref _pid, pid);
                                    if (_wake.CurrentCount == 0) _wake.Release();
                                }
                            }
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine(ex.GetType().Name);
                bar = null;
            }
            await Task.Delay(35, token).ConfigureAwait(false);
        }
    }

    internal static AutomationElement? FindAddressBar(IntPtr window)
    {
        var root = AutomationElement.FromHandle(window);
        var edit = root.FindFirst(TreeScope.Descendants, new AndCondition(
            new PropertyCondition(AutomationElement.ControlTypeProperty, ControlType.Edit),
            new OrCondition(new PropertyCondition(AutomationElement.ClassNameProperty, "OmniboxViewViews"),
                new PropertyCondition(AutomationElement.AutomationIdProperty, "urlbar-input"),
                new PropertyCondition(AutomationElement.AutomationIdProperty, "addressEditBox"))));
        if (edit == null) return null;
        bool toolbar = false;
        var parent = edit;
        for (int i = 0; i < 16; i++)
        {
            parent = TreeWalker.ControlViewWalker.GetParent(parent);
            if (parent == null || parent.Current.ControlType == ControlType.Document) return null;
            if (parent.Current.ControlType == ControlType.ToolBar) toolbar = true;
            if (Automation.Compare(parent, root)) return toolbar ? edit : null;
        }
        return null;
    }

    private static bool MediaUnderPointer(IntPtr window)
    {
        if (!GetCursorPos(out var point) || GetAncestor(WindowFromPoint(point), 2) != window) return false;
        var element = AutomationElement.FromPoint(new System.Windows.Point(point.X, point.Y));
        for (int i = 0; i < 6 && element != null; i++)
        {
            var state = element.Current;
            if (state.IsOffscreen || !state.IsEnabled || state.ControlType == ControlType.Document ||
                !state.BoundingRectangle.Contains(point.X, point.Y)) return false;
            bool button = state.ControlType == ControlType.Button;
            if (Gnyida.Core.GFocusMedia.IsMediaControl(state.ControlType == ControlType.Image,
                button, button ? state.Name : null, state.BoundingRectangle.Width, state.BoundingRectangle.Height))
                return true;
            element = TreeWalker.ControlViewWalker.GetParent(element);
        }
        return false;
    }

    internal int TakeMedia()
    {
        lock (_gate)
        {
            var sample = _media;
            _media = default;
            return sample.Window == GetForegroundWindow() && _clock.Elapsed - sample.When < TimeSpan.FromSeconds(1)
                ? sample.Pid : 0;
        }
    }
    internal int Take() => Interlocked.Exchange(ref _pid, 0);
    internal Task WaitAsync(CancellationToken token) => _wake.WaitAsync(750, token);

    public void Dispose()
    {
        _stop.Cancel();
        _stop.Dispose();
        _wake.Dispose();
    }
}
