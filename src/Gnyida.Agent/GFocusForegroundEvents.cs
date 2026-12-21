using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace Gnyida.Agent;

// Counts foreground changes. Create and dispose on a thread that pumps messages.
// No injection, title collection or input recording.
internal sealed class GFocusForegroundEvents : IDisposable
{
    private delegate void Callback(IntPtr hook, uint type, IntPtr hwnd, int obj, int child, uint thread, uint time);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SetWinEventHook(uint first, uint last, IntPtr module, Callback callback, uint process, uint thread, uint flags);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool UnhookWinEvent(IntPtr hook);

    private readonly Callback _callback;
    private readonly IntPtr _hook;
    private long _epoch;
    internal long Epoch => Interlocked.Read(ref _epoch);

    internal GFocusForegroundEvents()
    {
        const uint Foreground = 3;
        _callback = (_, _, _, _, _, _, _) => Interlocked.Increment(ref _epoch);
        _hook = SetWinEventHook(Foreground, Foreground, IntPtr.Zero, _callback, 0, 0, 0);
        if (_hook == IntPtr.Zero) throw new Win32Exception();
    }

    public void Dispose()
    {
        if (!UnhookWinEvent(_hook)) Debug.WriteLine(new Win32Exception().Message);
        GC.KeepAlive(_callback);
    }
}
