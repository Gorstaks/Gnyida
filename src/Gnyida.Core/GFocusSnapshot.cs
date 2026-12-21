using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;

namespace Gnyida.Core;

/// <summary>Interactive session context only. Never feeds policy or response engines.</summary>
public sealed class GFocusSnapshot
{
    [DllImport("user32.dll")]
    private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);

    public static bool IsBrowser(string name) =>
        name.ToLowerInvariant() is "chrome" or "firefox" or "msedge" or "brave" or "opera"
            or "vivaldi" or "librewolf" or "waterfox" or "chromium" or "gbrowser" or "msedgewebview2";

    internal static bool Include(ConnectionRow row, int session, int ownerSession, string name, bool browsersOnly) =>
        row.Protocol == "TCP" && row.IsEstablished && row.Pid > 0 && session == ownerSession
        && (!browsersOnly || IsBrowser(name));

    public (string Focus, List<(string App, int Pid, string Remote, bool Focused)> Rows) Read(
        bool browsersOnly, CancellationToken token)
    {
        GetWindowThreadProcessId(GetForegroundWindow(), out int focus);
        using var self = Process.GetCurrentProcess();
        int session = self.SessionId;
        var owners = new Dictionary<int, (string Name, int Session)>();
        (string Name, int Session) Owner(int pid)
        {
            if (owners.TryGetValue(pid, out var cached)) return cached;
            try
            {
                using var process = Process.GetProcessById(pid);
                return owners[pid] = (process.ProcessName, process.SessionId);
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                Debug.WriteLine(ex.Message);
                return owners[pid] = ("", -1);
            }
        }

        var rows = new List<(string App, int Pid, string Remote, bool Focused)>();
        var active = focus > 0 ? Owner(focus) : ("", -1);
        bool read = NativeConnectionTable.Enumerate(false, row =>
        {
            if (token.IsCancellationRequested) return false;
            if (!row.IsEstablished || row.Pid <= 0) return true;
            var owner = Owner(row.Pid);
            if (Include(row, session, owner.Session, owner.Name, browsersOnly))
                rows.Add((owner.Name, row.Pid, row.RemoteAddress + ":" + row.RemotePort, row.Pid == focus));
            return true;
        });
        token.ThrowIfCancellationRequested();
        if (!read) throw new InvalidOperationException("TCP table unavailable");
        return (active.Item2 == session ? active.Item1 + " (" + focus + ")" : "—", rows);
    }
}
