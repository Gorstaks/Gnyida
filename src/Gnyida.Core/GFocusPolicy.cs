using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace Gnyida.Core;

internal sealed class FocusRule
{
    internal bool Inbound, V6, Block, Loopback;
    internal byte Protocol;
    internal ushort Local, Remote;
    internal IPAddress? Peer;
    internal string? Image, Sid;
}

internal static class GFocusPolicy
{
    /// <summary>Router solicitation/advertisement, neighbor solicitation/advertisement, redirect.</summary>
    internal const string NeighborDiscoveryIcmpTypes = "133:*,134:*,135:*,136:*,137:*";

    /// <summary>
    /// Persistent WFP filters, in force at boot, while the service is stopped and after a crash:
    /// block every inbound and outbound authorization, except loopback and the allowlist.
    /// </summary>
    internal static List<FocusRule> Persistent(GFocusAllowed allowed, IEnumerable<string> gnyidaImages, IEnumerable<IPAddress> dnsServers)
    {
        var rules = new List<FocusRule>();
        foreach (bool v6 in new[] { false, true })
        foreach (bool inbound in new[] { false, true })
        {
            rules.Add(new FocusRule { Inbound = inbound, V6 = v6, Block = true });
            // Traffic that never leaves this PC, such as the dashboard on localhost.
            rules.Add(new FocusRule { Inbound = inbound, V6 = v6, Loopback = true });
            if (allowed.Dhcp)
                rules.Add(new FocusRule
                {
                    Inbound = inbound, V6 = v6, Protocol = 17,
                    Local = (ushort)(v6 ? 546 : 68), Remote = (ushort)(v6 ? 547 : 67)
                });
        }
        if (allowed.Dns) rules.AddRange(Dns(dnsServers));
        if (allowed.Ncsi)
        {
            // NCSI runs outside the visible user's session. Require both the system
            // image and a service SID in the ALE token, never svchost alone.
            var host = System.IO.Path.Combine(Environment.SystemDirectory, "svchost.exe");
            foreach (var sid in new[]
            {
                "S-1-5-80-3141615172-2057878085-1754447212-2405740020-3916490453", // NlaSvc
                "S-1-5-80-3635958274-2059881490-2225992882-984577281-633327304"   // netprofm
            })
            foreach (bool v6 in new[] { false, true })
                rules.Add(new FocusRule { Image = host, Sid = sid, V6 = v6, Protocol = 6, Remote = 80 });
        }
        if (allowed.Ipv6)
            foreach (bool inbound in new[] { false, true })
            foreach (ushort type in new ushort[] { 133, 134, 135, 136, 137 })
                // For ICMP, WFP carries the message type in the local port condition (FWPM_CONDITION_ICMP_TYPE).
                rules.Add(new FocusRule { Inbound = inbound, V6 = true, Protocol = 58, Local = type });
        // The WFP app ID is the full path, so a same-named copy elsewhere is not allowed.
        var images = (allowed.Gnyida ? gnyidaImages : Enumerable.Empty<string>()).Concat(allowed.Images)
            .Distinct(StringComparer.OrdinalIgnoreCase);
        foreach (var image in images)
        foreach (bool v6 in new[] { false, true })
        foreach (bool inbound in new[] { false, true })
            rules.Add(new FocusRule { Inbound = inbound, V6 = v6, Image = image });
        return rules;
    }

    /// <summary>Outbound port 53 to the given DNS servers only.</summary>
    internal static IEnumerable<FocusRule> Dns(IEnumerable<IPAddress> servers)
    {
        foreach (var ip in servers.Distinct())
        {
            if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) continue;
            foreach (byte protocol in new byte[] { 6, 17 })
                yield return new FocusRule { V6 = ip.AddressFamily == AddressFamily.InterNetworkV6,
                    Peer = ip, Protocol = protocol, Remote = 53 };
        }
    }
}
