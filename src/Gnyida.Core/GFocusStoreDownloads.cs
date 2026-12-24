using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace Gnyida.Core;

// Temporary outbound permits only. Never feed these peers into the general learning cache.
internal sealed class GFocusStoreDownloads
{
    internal const string Family = "Microsoft.WindowsStore_8wekyb3d8bbwe";
    internal const string DeliverySid = "S-1-5-80-3055155277-3816794035-3994065555-2874236192-2193176987";
    internal const string Catalog = "displaycatalog.mp.microsoft.com";
    /// <summary>
    /// Full path of the only wsreset.exe that may activate Store install permits. A fresh Store install
    /// (wsreset -i) has no Store window, so the running installer itself is the activity signal. The path is
    /// anchored to System32, which standard users cannot write to; a same-named file anywhere else is a drop.
    /// Any user can launch the real one, but without elevation it exits immediately, and the permits it opens
    /// expire with the process plus the normal permit tail - the same exposure a visible Store window creates.
    /// </summary>
    internal static readonly string WsresetPath = Path.Combine(Environment.SystemDirectory, "wsreset.exe");
    private readonly Func<string, Task<IPAddress[]>> _resolve;
    private Task<IPAddress[]>? _pending;
    private TimeSpan _started, _next, _expires;
    private IPAddress[] _peers = Array.Empty<IPAddress>();
    private string _key = "";

    internal GFocusStoreDownloads(Func<string, Task<IPAddress[]>> resolve) => _resolve = resolve;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int GetPackageFamilyName(IntPtr process, ref uint length, StringBuilder family);
    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern bool CloseHandle(IntPtr handle);

    internal static bool IsStore(int pid, string path)
    {
        if (!string.Equals(Path.GetFileName(path), "WinStore.App.exe", StringComparison.OrdinalIgnoreCase)) return false;
        var handle = NativeResolver.OpenProcess(0x1000, false, pid);
        if (handle == IntPtr.Zero) return false;
        try
        {
            uint length = 128;
            var family = new StringBuilder((int)length);
            return GetPackageFamilyName(handle, ref length, family) == 0 &&
                string.Equals(family.ToString(), Family, StringComparison.OrdinalIgnoreCase);
        }
        finally { CloseHandle(handle); }
    }

    /// <summary>True only for the System32 wsreset.exe; a same-named binary anywhere else never qualifies.</summary>
    internal static bool IsWsreset(string path) =>
        string.Equals(path, WsresetPath, StringComparison.OrdinalIgnoreCase);

    private static bool PublicPeer(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return (b[0] & 0xe0) == 0x20 && ip.ScopeId == 0 && !(b[0] == 0x20 && b[1] == 2);
        return b[0] != 0 && b[0] != 10 && b[0] != 127 && b[0] < 224 &&
            !(b[0] == 169 && b[1] == 254) && !(b[0] == 172 && b[1] >= 16 && b[1] <= 31) &&
            !(b[0] == 192 && b[1] == 168) && !(b[0] == 100 && b[1] >= 64 && b[1] <= 127) &&
            !(b[0] == 198 && (b[1] == 18 || b[1] == 19));
    }

    // Called on the guard loop. A DNS lookup must never block revocation of any permit.
    internal bool Update(bool enabled, IEnumerable<string> logons, TimeSpan now)
    {
        var users = enabled ? logons.Where(s => s.StartsWith("S-1-5-5-", StringComparison.Ordinal))
            .Distinct().OrderBy(s => s, StringComparer.Ordinal).Take(8).ToArray() : Array.Empty<string>();
        if (users.Length == 0)
        {
            _peers = Array.Empty<IPAddress>();
            _next = TimeSpan.Zero;
            _started = TimeSpan.MinValue;
        }
        if (_pending != null && _pending.IsCompleted)
        {
            if (_pending.Status == TaskStatus.RanToCompletion && users.Length > 0 &&
                _started >= TimeSpan.Zero && now - _started < TimeSpan.FromSeconds(15))
            {
                _peers = _pending.Result.Where(PublicPeer).Distinct().Take(16).ToArray();
                _expires = now + TimeSpan.FromSeconds(60);
            }
            else if (_pending.IsFaulted) _ = _pending.Exception;
            _pending = null;
        }
        if (now >= _expires) _peers = Array.Empty<IPAddress>();
        if (users.Length > 0 && _pending == null && now >= _next)
        {
            _next = now + TimeSpan.FromSeconds(30);
            _started = now;
            try { _pending = _resolve(Catalog); }
            catch (SocketException) { _pending = null; }
        }
        string key = string.Join("|", users) + ":" + string.Join(",", _peers.Select(ip => ip.ToString()));
        if (_key == key) return false;
        _key = key;
        Rules = Build(users, _peers).ToArray();
        return true;
    }

    internal IReadOnlyList<FocusRule> Rules { get; private set; } = Array.Empty<FocusRule>();

    private static IEnumerable<FocusRule> Build(string[] users, IPAddress[] peers)
    {
        if (users.Length == 0) yield break;
        string host = Path.Combine(Environment.SystemDirectory, "svchost.exe");
        // InstallService can make the catalog request impersonating the interactive caller.
        foreach (var sid in users)
        foreach (var peer in peers)
            yield return new FocusRule { Image = host, Sid = sid, Peer = peer, Protocol = 6, Remote = 443,
                V6 = peer.AddressFamily == AddressFamily.InterNetworkV6 };
        // DoSvc handles CDN payloads and cloud metadata. No peer sharing or inbound access.
        foreach (bool v6 in new[] { false, true })
        foreach (ushort port in new ushort[] { 80, 443 })
            yield return new FocusRule { Image = host, Sid = DeliverySid, V6 = v6, Protocol = 6, Remote = port };
    }
}
