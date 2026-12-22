using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Gnyida.Core;

public enum GFocusReportKind { Admit, Link, Media }

/// <summary>Body of the signed <c>gfocus</c> IPC request sent by the Agent sensor.</summary>
public sealed class GFocusReportBody
{
    public GFocusReportKind Kind { get; set; }
    public int Pid { get; set; }
    public long Born { get; set; }
    public string Image { get; set; } = "";
}

/// <summary>A sensor report bound to the interactive session of the verified Agent that sent it.</summary>
internal readonly struct GFocusReport
{
    internal GFocusReport(GFocusReportKind kind, int session, int pid, long born, string image)
    {
        Kind = kind; Session = session; Pid = pid; Born = born; Image = image;
    }
    internal GFocusReportKind Kind { get; }
    internal int Session { get; }
    internal int Pid { get; }
    internal long Born { get; }
    internal string Image { get; }
}

/// <summary>
/// Service-side GFocus policy for every interactive session. Foreground, navigation and media facts
/// come from the Agent in that session; the guard re-reads each claimed process before acting on it.
/// Session 0 processes are never admitted. Learned permits are bound to image path and logon SID.
/// </summary>
internal sealed class GFocusGuard
{
    [DllImport("kernel32.dll")] private static extern bool ProcessIdToSessionId(int pid, out int session);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr data, int length, out int needed);

    private readonly ProcessAncestryCache _ancestry;
    private readonly SignerTrustService _signers;
    private readonly FocusLearning _window = new();
    private readonly GFocusTraffic _traffic;
    private readonly GFocusMedia _media;
    private readonly GFocusFilters _filters;
    private readonly Dictionary<(int Pid, long Born), string?> _sids = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private (string Image, string Sid, IPAddress Ip, ushort Port, byte Protocol)[] _pinned =
        Array.Empty<(string, string, IPAddress, ushort, byte)>();
    private HashSet<(string Image, string Sid)>? _previous;
    private HashSet<(string Image, string Sid)> _playback = new();

    internal GFocusGuard(ProcessAncestryCache ancestry, SignerTrustService signers, GFocusTraffic traffic,
        GFocusMedia media, GFocusFilters filters)
    {
        _ancestry = ancestry;
        _signers = signers;
        _traffic = traffic;
        _media = media;
        _filters = filters;
    }

    internal static string LogonSid(IntPtr token)
    {
        const int TokenLogonSid = 28;
        GetTokenInformation(token, TokenLogonSid, IntPtr.Zero, 0, out int size);
        if (size <= 0) throw new System.ComponentModel.Win32Exception();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetTokenInformation(token, TokenLogonSid, buffer, size, out _))
                throw new System.ComponentModel.Win32Exception();
            if (Marshal.ReadInt32(buffer) != 1) throw new InvalidOperationException("Expected one logon SID.");
            var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buffer, IntPtr.Size));
            if (!sid.IsWellKnown(WellKnownSidType.LogonIdsSid)) throw new InvalidOperationException("Invalid logon SID.");
            return sid.Value;
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private string? ProcessLogonSid(int pid, long born)
    {
        if (_sids.TryGetValue((pid, born), out var cached)) return cached;
        string? sid = null;
        var process = NativeResolver.OpenProcess(0x1000, false, pid);
        if (process != IntPtr.Zero)
        {
            try
            {
                if (OpenProcessToken(process, 0x0008, out var token))
                {
                    try { sid = LogonSid(token); }
                    catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
                    {
                        Debug.WriteLine("GFocus logon SID: " + ex.Message);
                    }
                    finally { CloseHandle(token); }
                }
            }
            finally { CloseHandle(process); }
        }
        if (sid != null) _sids[(pid, born)] = sid;
        return sid;
    }

    internal static bool VerifiedHelper(string parent, string child, string? publisher, string? childPublisher) =>
        !string.IsNullOrWhiteSpace(publisher) && string.Equals(publisher, childPublisher, StringComparison.Ordinal)
        && string.Equals(Path.GetDirectoryName(parent), Path.GetDirectoryName(child), StringComparison.OrdinalIgnoreCase);

    // Work in birth order so a network utility can inherit through a browser broker.
    // Every edge must be live, strictly older on the parent side and in the same logon.
    internal static Dictionary<int, ProcessAncestryCache.Identity> Owners(
        IReadOnlyDictionary<int, (ProcessAncestryCache.Identity App, int Session, string Sid)> apps,
        Func<ProcessAncestryCache.Identity, bool> active,
        Func<string, string?> signer, Func<string, bool> microsoftSigned)
    {
        var owners = new Dictionary<int, ProcessAncestryCache.Identity>();
        foreach (var entry in apps.Values.OrderBy(e => e.App.CreationTicks))
        {
            var app = entry.App;
            if (!apps.TryGetValue(app.ParentPid, out var p) || p.App.CreationTicks >= app.CreationTicks
                || p.Session != entry.Session || p.Sid != entry.Sid) continue;
            var parent = p.App;
            bool direct = active(parent);
            if (!direct && !owners.ContainsKey(parent.Pid)) continue;
            bool same = string.Equals(parent.ImagePath, app.ImagePath, StringComparison.OrdinalIgnoreCase);
            if (!same)
            {
                if (!direct) continue;
                if (string.Equals(Path.GetFileName(app.ImagePath), "msedgewebview2.exe", StringComparison.OrdinalIgnoreCase))
                {
                    if (!microsoftSigned(app.ImagePath)) continue;
                }
                else if (!VerifiedHelper(parent.ImagePath, app.ImagePath, signer(parent.ImagePath), signer(app.ImagePath)))
                    continue;
            }
            owners[app.Pid] = direct ? parent : owners[parent.Pid];
        }
        return owners;
    }

    private (ProcessAncestryCache.Identity App, int Session, string Sid)? Interactive(int pid)
    {
        if (pid <= 4 || !ProcessIdToSessionId(pid, out int session) || session == 0) return null;
        var app = _ancestry.ReadCurrentIdentity(pid);
        if (app == null || app.CreationTicks <= 0 || string.IsNullOrEmpty(app.ImagePath)
            || app.ImagePath.Length < 3 || app.ImagePath[1] != ':' || app.ImagePath[2] != '\\') return null;
        var sid = ProcessLogonSid(pid, app.CreationTicks);
        return sid == null ? null : (app, session, sid);
    }

    /// <summary>Never throws. On any failure learned permits are dropped; the persistent allowlist remains.</summary>
    internal string[] Refresh(IReadOnlyList<GFocusReport> reports)
    {
        try { return RefreshCore(reports); }
        catch (Exception ex)
        {
            try { _filters.Replace(Array.Empty<FocusRule>()); }
            catch (Exception inner)
            {
                // The persistent baseline still blocks; only learned permits are lost.
                Debug.WriteLine("GFocus fallback: " + inner.Message);
            }
            _previous = null;
            return new[] { "Only loopback and the allowlist eligible · " + ex.Message };
        }
    }

    private string[] RefreshCore(IReadOnlyList<GFocusReport> reports)
    {
        if (!_traffic.Active) throw new InvalidOperationException("Network tracing unavailable");
        var apps = new Dictionary<int, (ProcessAncestryCache.Identity App, int Session, string Sid)>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                var entry = Interactive(process.Id);
                if (entry != null) apps[process.Id] = entry.Value;
            }
        }
        var now = _clock.Elapsed;
        var utc = DateTime.UtcNow;
        bool Alive(int id, long born, string path) =>
            apps.TryGetValue(id, out var a) && a.App.CreationTicks == born && a.App.ImagePath == path;
        _window.Prune(Alive);
        _media.Prune(Alive, now - TimeSpan.FromSeconds(3));
        foreach (var key in _sids.Keys.Where(k => !apps.TryGetValue(k.Pid, out var a) || a.App.CreationTicks != k.Born).ToArray())
            _sids.Remove(key);

        foreach (var report in reports)
        {
            // The claimed process must still be the same process, in the reporting Agent's session.
            if (!apps.TryGetValue(report.Pid, out var target) || target.Session != report.Session
                || target.App.CreationTicks != report.Born
                || !string.Equals(target.App.ImagePath, report.Image, StringComparison.Ordinal)) continue;
            var app = target.App;
            bool known = _window.Seen(app.Pid, app.CreationTicks, app.ImagePath);
            switch (report.Kind)
            {
                case GFocusReportKind.Admit:
                case GFocusReportKind.Link when known && GFocusNavigation.IsBrowser(app.Name):
                    _window.See(app.Pid, app.CreationTicks, app.ImagePath, now);
                    break;
                case GFocusReportKind.Media when known:
                    _media.Click(_window, app.Pid, app.CreationTicks, app.ImagePath, now);
                    break;
            }
        }

        bool OwnPlayback(ProcessAncestryCache.Identity a, TimeSpan at) =>
            _media.Learning(a.Pid, a.CreationTicks, a.ImagePath, at)
            && _window.Seen(a.Pid, a.CreationTicks, a.ImagePath);
        var parents = Owners(apps, parent =>
            _window.Eligible(parent.Pid, parent.CreationTicks, parent.ImagePath, now)
            || _window.Eligible(parent.Pid, parent.CreationTicks, parent.ImagePath, now - TimeSpan.FromSeconds(3))
            || OwnPlayback(parent, now) || OwnPlayback(parent, now - TimeSpan.FromSeconds(3)),
            _signers.GetSignerName, _signers.IsMicrosoftSigned);
        bool Learning(ProcessAncestryCache.Identity a, TimeSpan at) =>
            _window.Eligible(a.Pid, a.CreationTicks, a.ImagePath, at)
            || (parents.TryGetValue(a.Pid, out var p) && _window.Eligible(p.Pid, p.CreationTicks, p.ImagePath, at));
        bool Playback(ProcessAncestryCache.Identity a, TimeSpan at) =>
            OwnPlayback(a, at) || (parents.TryGetValue(a.Pid, out var p) && OwnPlayback(p, at));

        for (int i = 0; i < 8192 && _traffic.Pending.TryDequeue(out var e); i++)
        {
            if (!apps.TryGetValue(e.Pid, out var entry) || e.At.Ticks < entry.App.CreationTicks || e.At > utc) continue;
            var a = entry.App;
            var at = now - (utc - e.At);
            if (Learning(a, at) || (e.Port == 443 && Playback(a, at)))
                _window.Remember(a.Pid, a.CreationTicks, a.ImagePath, e.Ip, e.Port, e.Protocol);
        }

        var decisionTime = _clock.Elapsed;
        var allowed = new HashSet<(string Image, string Sid)>(apps.Values
            .Where(e => Learning(e.App, decisionTime)).Select(e => (e.App.ImagePath, e.Sid)));
        var playback = new HashSet<(string Image, string Sid)>(apps.Values
            .Where(e => Playback(e.App, decisionTime)).Select(e => (e.App.ImagePath, e.Sid)));
        var pinned = _window.Pins
            .Select(k => apps.TryGetValue(k.Pid, out var e) ? (k.Image, e.Sid, k.Ip, k.Port, k.Protocol) : default)
            .Where(k => k.Image != null && !allowed.Contains((k.Image, k.Sid))).Distinct().ToArray();
        if (_previous == null || !_previous.SetEquals(allowed)
            || !_pinned.SequenceEqual(pinned) || !_playback.SetEquals(playback))
        {
            var rules = new List<FocusRule>();
            foreach (var (image, sid) in playback) rules.AddRange(GFocusMedia.Playback(image, sid));
            foreach (var (image, sid) in allowed)
            foreach (var v6 in new[] { false, true })
                rules.Add(new FocusRule { V6 = v6, Image = image, Sid = sid });
            foreach (var pin in pinned)
                rules.Add(new FocusRule { V6 = pin.Ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
                    Image = pin.Image, Sid = pin.Sid, Protocol = pin.Protocol, Peer = pin.Ip, Remote = pin.Port });
            _filters.Replace(rules);
            _previous = allowed;
            _playback = playback;
            _pinned = pinned;
        }
        return allowed.Select(s => "Learning · " + s.Image).Concat(playback.Select(s => "Media · 443 · " + s.Image))
            .Concat(pinned.Select(p => $"{p.Image} · {(p.Protocol == 6 ? "TCP" : "UDP")} {p.Ip} port {p.Port}")).ToArray();
    }
}
