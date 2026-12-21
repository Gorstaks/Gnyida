using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core;

internal sealed class FocusLearning
{
    internal readonly HashSet<(int Pid, long Born, string Image, IPAddress Ip, ushort Port, byte Protocol)> Pins = new();
    private readonly Dictionary<(int Pid, long Born, string Path), (TimeSpan Start, TimeSpan End)> _windows = new();

    internal void See(int pid, long born, string path, TimeSpan now, bool link = false)
    {
        if (pid <= 0 || born <= 0 || string.IsNullOrWhiteSpace(path)) return;
        var key = (pid, born, path);
        if (_windows.TryGetValue(key, out var previous))
        {
            if (!link) return;
            _windows[key] = (now < previous.End ? previous.Start : now, now + TimeSpan.FromSeconds(30));
        }
        else _windows[key] = (now, now + TimeSpan.FromSeconds(30));
    }

    internal bool Seen(int pid, long born, string path) => _windows.ContainsKey((pid, born, path));

    internal bool Eligible(int pid, long born, string path, TimeSpan now) =>
        _windows.TryGetValue((pid, born, path), out var w) && now >= w.Start && now < w.End;

    internal void Prune(Func<int, long, string, bool> alive)
    {
        foreach (var k in _windows.Keys.Where(k => !alive(k.Pid, k.Born, k.Path)).ToArray()) _windows.Remove(k);
        Pins.RemoveWhere(k => !alive(k.Pid, k.Born, k.Image));
    }

    internal void Remember(int pid, long born, string image, IPAddress address, ushort port, byte protocol)
    {
        if (Pins.Count >= 2048 || port == 0 || protocol is not (6 or 17) ||
            address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return;
        Pins.Add((pid, born, image, address, port, protocol));
    }
}

public sealed class GFocusTraffic : IDisposable
{
    private readonly UnifiedEtwSession _trace;
    internal readonly ConcurrentQueue<(int Pid, IPAddress Ip, ushort Port, byte Protocol, DateTime At)> Pending = new();

    public GFocusTraffic(ILogger<UnifiedEtwSession> logger)
    {
        _trace = new UnifiedEtwSession(logger, true);
        _trace.RegisterHandler(UnifiedEtwSession.Providers.KernelNetwork, Collect);
    }

    public Task StartAsync(CancellationToken token) => _trace.StartAsync(token);
    public bool Active => _trace.IsProviderActive(UnifiedEtwSession.Providers.KernelNetwork);

    internal static bool Decode(EtwRawEvent e, out (int Pid, IPAddress Ip, ushort Port, byte Protocol, DateTime At) item)
    {
        item = default;
        if (e.EventId is not (12 or 28 or 42 or 58) || e.UserData == IntPtr.Zero || e.Version != 0) return false;
        int length = e.EventId is 28 or 58 ? 16 : 4;
        int offset = 8 + 2 * length;
        if (e.UserDataLength < offset + 2) return false;
        int pid = Marshal.ReadInt32(e.UserData);
        if (pid <= 4) return false;
        var bytes = new byte[length];
        Marshal.Copy(e.UserData + 8, bytes, 0, length);
        ushort port = (ushort)((Marshal.ReadByte(e.UserData, offset) << 8) | Marshal.ReadByte(e.UserData, offset + 1));
        item = (pid, new IPAddress(bytes), port, (byte)(e.EventId is 12 or 28 ? 6 : 17), e.Timestamp);
        return port != 0;
    }

    private void Collect(EtwRawEvent e)
    {
        if (Pending.Count < 8192 && Decode(e, out var item)) Pending.Enqueue(item);
    }
    public void Dispose() => _trace.Dispose();
}
