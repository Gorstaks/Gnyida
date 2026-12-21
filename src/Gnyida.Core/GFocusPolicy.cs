using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Gnyida.Core;

internal sealed class FocusRule
{
    internal bool Inbound, V6, Block;
    internal byte Protocol;
    internal ushort Local, Remote;
    internal IPAddress? Peer;
    internal string? Image, Sid;
}

internal static class GFocusPolicy
{
    internal static IEnumerable<FocusRule> Baseline(IEnumerable<IPAddress> servers)
    {
        foreach (bool v6 in new[] { false, true })
        foreach (bool inbound in new[] { false, true })
        {
            yield return new FocusRule { Inbound = inbound, V6 = v6, Block = true };
            yield return new FocusRule
            {
                Inbound = inbound, V6 = v6, Protocol = 17,
                Local = (ushort)(v6 ? 546 : 68), Remote = (ushort)(v6 ? 547 : 67)
            };
        }

        foreach (var ip in servers.Distinct())
        {
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) continue;
            foreach (byte protocol in new byte[] { 6, 17 })
                yield return new FocusRule { V6 = ip.AddressFamily == AddressFamily.InterNetworkV6,
                    Peer = ip, Protocol = protocol, Remote = 53 };
        }
    }
}
