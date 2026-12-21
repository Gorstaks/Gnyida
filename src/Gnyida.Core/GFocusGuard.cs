using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace Gnyida.Core;


/// <summary>Owned by the interactive opt-in guard. No service IPC or stored exemptions.</summary>
public sealed class GFocusGuard : IDisposable
{
    [DllImport("user32.dll")] private static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("kernel32.dll")] private static extern bool ProcessIdToSessionId(int pid, out int session);

    private readonly ProcessAncestryCache _ancestry;
    private readonly SignerTrustService _signers;
    private readonly FocusLearning _window = new();
    private readonly GFocusTraffic _traffic;
    private readonly GFocusDiscordMedia _media;
    private readonly Func<long> _foregroundEpoch;
    private readonly GFocusDwell _dwell = new();
    private (string Image, IPAddress Ip, ushort Port, byte Protocol)[] _pinned =
        Array.Empty<(string, IPAddress, ushort, byte)>();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly int _session, _self;
    private readonly string _sid;
    private readonly GFocusFilters _filters;
    private HashSet<string>? _previous;
    private HashSet<string> _playback = new(StringComparer.OrdinalIgnoreCase);
    private IPAddress[] _dns = Array.Empty<IPAddress>();

    public GFocusGuard(ProcessAncestryCache ancestry, SignerTrustService signers, GFocusTraffic traffic, GFocusDiscordMedia media, Func<long> foregroundEpoch)
    {
        _media = media;
        _foregroundEpoch = foregroundEpoch;
        _traffic = traffic;
        _ancestry = ancestry;
        _signers = signers;
        using var self = Process.GetCurrentProcess();
        _session = self.SessionId;
        _self = self.Id;
        using var user = WindowsIdentity.GetCurrent();
        _sid = LogonSid(user.Token);
        if (_session == 0) throw new InvalidOperationException("Interactive session required.");
        _filters = new GFocusFilters();
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr data, int length, out int needed);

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

    internal static bool VerifiedHelper(string parent, string child, string? publisher, string? childPublisher) =>
        !string.IsNullOrWhiteSpace(publisher) && string.Equals(publisher, childPublisher, StringComparison.Ordinal)
        && string.Equals(Path.GetDirectoryName(parent), Path.GetDirectoryName(child), StringComparison.OrdinalIgnoreCase);

    private ProcessAncestryCache.Identity? Local(int pid)
    {
        if (pid <= 0 || pid == _self || !ProcessIdToSessionId(pid, out int session) || session != _session) return null;
        var app = _ancestry.ReadCurrentIdentity(pid);
        if (app == null || app.CreationTicks <= 0 || string.IsNullOrEmpty(app.ImagePath)
            || app.ImagePath.Length < 3 || app.ImagePath[1] != ':' || app.ImagePath[2] != '\\') return null;
        return app;
    }

    public string[] Refresh(int clickedBrowser, int mediaPid)
    {
        try { return RefreshCore(clickedBrowser, mediaPid); }
        catch (Exception ex)
        {
            // Never leave an old all-destinations window installed on a failed refresh.
            _dwell.Reset();
            _filters.Replace(GFocusPolicy.Baseline(_dns));
            _previous = null;
            return new[] { "Only DHCP and configured DNS eligible · " + ex.Message };
        }
    }

    private string[] RefreshCore(int clickedBrowser, int mediaPid)
    {
        if (!_traffic.Active) throw new InvalidOperationException("Network tracing unavailable");
        long epoch = _foregroundEpoch();
        var foreground = GetForegroundWindow();
        GetWindowThreadProcessId(foreground, out int pid);
        bool visible = GFocusVisibility.Exposed(foreground);
        var apps = new Dictionary<int, ProcessAncestryCache.Identity>();
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                var app = Local(process.Id);
                if (app != null) apps[app.Pid] = app;
            }
        }
        var now = _clock.Elapsed;
        var utc = DateTime.UtcNow;
        _window.Prune((id, born, path) => apps.TryGetValue(id, out var a) && a.CreationTicks == born && a.ImagePath == path);
        bool exposed = visible && GetForegroundWindow() == foreground && epoch == _foregroundEpoch();
        if (exposed && apps.TryGetValue(pid, out var current))
        {
            bool ready = _dwell.Ready(foreground, pid, current.CreationTicks, current.ImagePath, epoch, true, now);
            bool known = _window.Seen(pid, current.CreationTicks, current.ImagePath);
            if (ready || known)
                _window.See(pid, current.CreationTicks, current.ImagePath, now,
                    known && clickedBrowser == pid && GFocusSnapshot.IsBrowser(current.Name));
        }
        else _dwell.Reset();

        var discord = apps.Values.Where(a => string.Equals(a.Name, "Discord", StringComparison.OrdinalIgnoreCase)
            && _window.Seen(a.Pid, a.CreationTicks, a.ImagePath)).Select(a => a.ImagePath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Where(path => GFocusDiscordMedia.Matches(path, _signers.GetSignerName(path))).ToArray();
        if (mediaPid == pid && exposed && apps.TryGetValue(pid, out var player)
            && discord.Contains(player.ImagePath, StringComparer.OrdinalIgnoreCase))
            _media.Click(pid, player.CreationTicks, player.ImagePath, now);
        bool Playback(ProcessAncestryCache.Identity a, TimeSpan at) =>
            _media.Learning(a.Pid, a.CreationTicks, a.ImagePath, at)
            && discord.Contains(a.ImagePath, StringComparer.OrdinalIgnoreCase);
        var parents = new Dictionary<int, ProcessAncestryCache.Identity>();
        foreach (var app in apps.Values)
        {
            if (!apps.TryGetValue(app.ParentPid, out var parent) || parent.CreationTicks >= app.CreationTicks) continue;
            if (!_window.Eligible(parent.Pid, parent.CreationTicks, parent.ImagePath, now)
                && !_window.Eligible(parent.Pid, parent.CreationTicks, parent.ImagePath, now - TimeSpan.FromSeconds(3))) continue;
            if (string.Equals(parent.ImagePath, app.ImagePath, StringComparison.OrdinalIgnoreCase)
                || VerifiedHelper(parent.ImagePath, app.ImagePath, _signers.GetSignerName(parent.ImagePath),
                    _signers.GetSignerName(app.ImagePath))) parents[app.Pid] = parent;
        }
        bool Learning(ProcessAncestryCache.Identity a, TimeSpan at) =>
            _window.Eligible(a.Pid, a.CreationTicks, a.ImagePath, at)
            || (parents.TryGetValue(a.Pid, out var p) && _window.Eligible(p.Pid, p.CreationTicks, p.ImagePath, at));

        for (int i = 0; i < 8192 && _traffic.Pending.TryDequeue(out var e); i++)
        {
            if (!apps.TryGetValue(e.Pid, out var a) || e.At.Ticks < a.CreationTicks || e.At > utc) continue;
            var at = now - (utc - e.At);
            if (Learning(a, at) || (e.Port == 443 && (Playback(a, at)
                || (apps.TryGetValue(a.ParentPid, out var root) && a.CreationTicks > root.CreationTicks
                    && string.Equals(a.ImagePath, root.ImagePath, StringComparison.OrdinalIgnoreCase) && Playback(root, at)))))
                _window.Remember(a.Pid, a.CreationTicks, a.ImagePath, e.Ip, e.Port, e.Protocol);
        }
        var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var decisionTime = _clock.Elapsed;
        foreach (var a in apps.Values)
            if (Learning(a, decisionTime)) allowed.Add(a.ImagePath);
        var dns = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up)
            .SelectMany(n => n.GetIPProperties().DnsAddresses.Cast<IPAddress>()).Distinct().ToArray();
        var playback = new HashSet<string>(apps.Values.Where(a => Playback(a, decisionTime))
            .Select(a => a.ImagePath), StringComparer.OrdinalIgnoreCase);
        var pinned = _window.Pins.Select(k => (k.Image, k.Ip, k.Port, k.Protocol))
            .Where(k => !allowed.Contains(k.Image)).Distinct().ToArray();
        if (_previous == null || !_previous.SetEquals(allowed) || !_dns.SequenceEqual(dns)
            || !_pinned.SequenceEqual(pinned) || !_playback.SetEquals(playback))
        {
            var rules = GFocusPolicy.Baseline(dns).ToList();
            foreach (var path in playback) rules.AddRange(GFocusDiscordMedia.Playback(path, _sid));
            foreach (var path in allowed)
            foreach (var v6 in new[] { false, true })
                rules.Add(new FocusRule { V6 = v6, Image = path, Sid = _sid });
            foreach (var pin in pinned)
                rules.Add(new FocusRule { V6 = pin.Ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
                    Image = pin.Image, Sid = _sid, Protocol = pin.Protocol, Peer = pin.Ip, Remote = pin.Port });
            _filters.Replace(rules);
            _previous = allowed;
            _playback = playback;
            _dns = dns;
            _pinned = pinned;
        }
        return allowed.Select(s => "Learning · " + s).Concat(playback.Select(s => "Media · 443 · " + s)).Concat(pinned.Select(p =>
            $"{p.Image} · {(p.Protocol == 6 ? "TCP" : "UDP")} {p.Ip} port {p.Port}")).ToArray();
    }

    public void Dispose() => _filters.Dispose();
}
