// NetworkIntegrity - userland coverage for UDP, ICMP, WFP net-event subscription,
// non-TCP/UDP IP protocols, and VoIP signaling/RTP-like binds.
// No kernel driver, no WinDivert, no raw sniffer, no audit-policy mutation.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Pure functions for UDP / ICMP / WFP / VoIP classification.
    /// InternalsVisibleTo Gnyida.Tests - no live sockets, no elevation.
    /// </summary>
    internal static class UserlandProtocolHeuristics
    {
        internal const byte ProtoIcmp = 1;
        internal const byte ProtoIgmp = 2;
        internal const byte ProtoIpv4Encap = 4;
        internal const byte ProtoTcp = 6;
        internal const byte ProtoUdp = 17;
        internal const byte ProtoIpv6Encap = 41;
        internal const byte ProtoGre = 47;
        internal const byte ProtoEsp = 50;
        internal const byte ProtoAh = 51;
        internal const byte ProtoIcmpV6 = 58;
        internal const byte ProtoOspf = 89;
        internal const byte ProtoPim = 103;
        internal const byte ProtoVrrp = 112;
        internal const byte ProtoL2tp = 115;
        internal const byte ProtoSctp = 132;

        internal static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
        {
            "cmd", "powershell", "pwsh", "powershell_ise",
            "mshta", "wscript", "cscript", "rundll32", "regsvr32",
            "bash", "sh", "wmic", "bitsadmin", "certutil",
            "python", "pythonw", "py", "node", "cmd.exe",
            "msiexec", "installutil", "regasm", "regsvcs", "odbcconf",
            "cmstp", "hh", "wsl", "wslhost", "forfiles", "msdt",
            "pcalua", "presentationhost", "mavinject", "ieexec",
            "xwizard", "dnscmd", "diskshadow", "expand", "ftp", "tftp",
        };

        internal static readonly HashSet<string> KnownCommsProcesses = new(StringComparer.OrdinalIgnoreCase)
        {
            "discord", "discordptb", "discordcanary", "discorddevelopment",
            "teams", "ms-teams", "msteams", "ms-teamsupdate",
            "zoom", "cpthost", "zcrashreport",
            "skype", "lync", "communicator",
            "slack", "slack-update",
            "whatsapp", "telegram", "telegram-desktop",
            "signal", "element", "wire", "viber",
            "linphone", "microsip", "3cx", "zoiper", "bria",
            "xlite", "eyebeam", "phoner", "jitsi", "ringcentral",
            "webex", "atmgr", "ciscocollabhost",
            "chrome", "msedge", "msedgewebview2", "firefox",
            "brave", "opera", "vivaldi", "chromium",
            "steam", "steamwebhelper", "steamservice",
            "epicgameslauncher", "epicwebhelper",
            "obs64", "obs32", "obs", "streamlabs obs", "streamlabs",
            "spotify",
        };

        internal static readonly HashSet<string> VpnOrIkeProcesses = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost", "ikeext", "rasman", "rasmans",
            "wireguard", "openvpn", "openvpn-gui", "openvpnserv",
            "tailscale", "tailscaled", "zerotier-one",
            "nordvpn", "nordvpn-service", "expressvpn", "surfshark",
            "protonvpn", "protonvpnservice",
            "warp-svc", "cloudflarewarp", "warp",
            "rasphone", "vpnui", "panmservice", "globalprotect",
        };

        internal static readonly HashSet<int> ClassicMalwareUdpPorts = new()
        {
            69,    // TFTP
            111,   // RPCBind
            161,   // SNMP
            162,   // SNMP trap
            514,   // syslog
            1434,  // SQL Slammer
            4444,  // Meterpreter
            6667,  // IRC
            12345, // NetBus
            31337, // BackOrifice
        };

        internal static readonly HashSet<int> AmbientUdpPorts = new()
        {
            53, 67, 68, 123, 137, 138, 1900, 5353, 5355, 5683,
        };

        public static string NormalizeProcessName(string? name)
        {
            if (string.IsNullOrWhiteSpace(name)) return "";
            var n = name!.Trim();
            if (n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                n = n.Substring(0, n.Length - 4);
            return n;
        }

        public static bool IsScriptHost(string? processName)
        {
            var n = NormalizeProcessName(processName);
            return n.Length > 0 && ScriptHosts.Contains(n);
        }

        public static bool IsKnownCommsProcess(string? processName)
        {
            var n = NormalizeProcessName(processName);
            return n.Length > 0 && KnownCommsProcesses.Contains(n);
        }

        public static bool IsVpnOrIkeProcess(string? processName)
        {
            var n = NormalizeProcessName(processName);
            return n.Length > 0 && VpnOrIkeProcesses.Contains(n);
        }

        /// <summary>
        /// Install trees for the real comms/browser/Steam/OBS apps. Name-only
        /// is not identity - discord.exe in Temp is the attack.
        /// </summary>
        internal static readonly string[] CommsInstallPathFragments =
        {
            @"\appdata\local\discord\",
            @"\appdata\local\discordptb\",
            @"\appdata\local\discordcanary\",
            @"\appdata\local\discorddevelopment\",
            @"\appdata\roaming\discord\",
            @"\program files\google\chrome\",
            @"\program files (x86)\google\chrome\",
            @"\appdata\local\google\chrome\",
            @"\program files\mozilla firefox\",
            @"\program files (x86)\mozilla firefox\",
            @"\appdata\local\microsoft\edge\",
            @"\program files (x86)\microsoft\edge\",
            @"\program files\microsoft\edge\",
            @"\appdata\local\bravesoftware\",
            @"\program files\brave\",
            @"\appdata\local\vivaldi\",
            @"\appdata\local\opera software\",
            @"\program files\steam\",
            @"\program files (x86)\steam\",
            @"\steamapps\common\",
            @"\appdata\roaming\telegram desktop\",
            @"\appdata\roaming\zoom\",
            @"\program files\zoom\",
            @"\appdata\roaming\slack\",
            @"\appdata\local\slack\",
            @"\appdata\local\microsoft\teams\",
            @"\appdata\local\microsoft\teamsmeetingaddin\",
            @"\windowsapps\",
            @"\program files\obs-studio\",
            @"\appdata\local\programs\obs-studio\",
            @"\appdata\roaming\spotify\",
            @"\program files\windowsapps\",
            @"\appdata\local\programs\signal\",
            @"\appdata\roaming\whatsapp\",
        };

        internal static readonly string[] VpnInstallPathFragments =
        {
            @"\program files\tailscale\",
            @"\program files\wireguard\",
            @"\program files\openvpn\",
            // Standalone GVPN unpacks its signed OpenVPN client here (admin-only location).
            @"\program files\gvpn\openvpn\",
            @"\program files\nordvpn\",
            @"\program files\expressvpn\",
            @"\program files\surfshark\",
            @"\program files\protonvpn\",
            @"\program files\cloudflare\",
            @"\program files\zerotier\",
            @"\program files\palo alto networks\",
            @"\globalprotect\",
        };

        internal static readonly HashSet<string> WindowsVpnServiceNames = new(StringComparer.OrdinalIgnoreCase)
        {
            "svchost", "ikeext", "rasman", "rasmans", "rasphone",
        };

        /// <summary>
        /// Real Discord/Chrome/Steam - name AND install path (or live Authenticode).
        /// Missing path, Temp/Downloads, or unsigned plant in a stolen folder: not a civilian.
        /// </summary>
        public static bool IsKnownCommsIdentity(string? processName, string? imagePath)
            => IsVerifiedInstallIdentity(processName, imagePath, KnownCommsProcesses, CommsInstallPathFragments);

        /// <summary>
        /// Real Tailscale/WireGuard/IKE - not tailscale.exe in Temp, not fake svchost.
        /// </summary>
        public static bool IsVpnOrIkeIdentity(string? processName, string? imagePath)
        {
            var n = NormalizeProcessName(processName);
            if (n.Length == 0 || !VpnOrIkeProcesses.Contains(n))
                return false;
            if (WindowsVpnServiceNames.Contains(n))
                return SecurityValidation.IsWindowsSystemImage(imagePath);
            return IsVerifiedInstallIdentity(processName, imagePath, VpnOrIkeProcesses, VpnInstallPathFragments);
        }

        public static bool IsVerifiedInstallIdentity(
            string? processName,
            string? imagePath,
            HashSet<string> names,
            string[] pathFragments)
        {
            var n = NormalizeProcessName(processName);
            if (n.Length == 0 || !names.Contains(n))
                return false;
            if (string.IsNullOrEmpty(imagePath))
                return false;
            if (IsSuspiciousPath(imagePath))
                return false;

            var lower = imagePath!.ToLowerInvariant();
            bool pathOk = false;
            foreach (var f in pathFragments)
            {
                if (lower.Contains(f))
                {
                    pathOk = true;
                    break;
                }
            }

            bool exists = false;
            try { exists = System.IO.File.Exists(imagePath); } catch (Exception ex) { BestEffort.Debug(ex, "UserlandProtocolHeuristics.IsVerifiedInstallIdentity"); }

            if (!pathOk)
            {
                if (!exists) return false;
                try { return SecurityValidation.VerifyAuthenticodeSignature(imagePath); }
                catch { return false; }
            }

            // Path looks civilian. If the file is on disk, it must still be signed -
            // unsigned plant in AppData\Local\Discord is the costume.
            if (!exists)
                return true;
            try { return SecurityValidation.VerifyAuthenticodeSignature(imagePath); }
            catch { return false; }
        }

        public static bool IsSuspiciousPath(string? path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            var lower = path!.ToLowerInvariant();
            return lower.Contains(@"\temp\") ||
                   lower.Contains(@"\downloads\") ||
                   lower.Contains(@"\appdata\local\temp");
        }

        public static bool IsSipPort(int port) =>
            port == 5060 || port == 5061 || port == 5062 || port == 5070;

        public static bool IsStunTurnPort(int port) =>
            port == 3478 || port == 3479 || port == 3480 || port == 3481 ||
            port == 5349 || port == 19302 || port == 19305 ||
            (port >= 3478 && port <= 3497);

        public static bool IsH323Port(int port) => port == 1719 || port == 1720;

        public static bool IsIaxPort(int port) => port == 4569;

        public static bool IsMgcpPort(int port) => port == 2427 || port == 2727;

        public static bool IsVoipSignalingPort(int port) =>
            IsSipPort(port) || IsStunTurnPort(port) || IsH323Port(port) ||
            IsIaxPort(port) || IsMgcpPort(port);

        /// <summary>
        /// Even ports in the classic RTP even/RTCP-odd band. Too broad to alert on
        /// alone - combine with process identity.
        /// </summary>
        public static bool IsClassicRtpPort(int port) =>
            port >= 16384 && port <= 32767 && (port % 2 == 0);

        public static string VoipPortLabel(int port)
        {
            if (IsSipPort(port)) return "SIP";
            if (IsStunTurnPort(port)) return "STUN/TURN";
            if (IsH323Port(port)) return "H.323";
            if (IsIaxPort(port)) return "IAX";
            if (IsMgcpPort(port)) return "MGCP";
            if (IsClassicRtpPort(port)) return "RTP-like";
            return "VoIP";
        }

        public static string IpProtocolName(byte proto) => proto switch
        {
            0 => "HOPOPT",
            ProtoIcmp => "ICMP",
            ProtoIgmp => "IGMP",
            ProtoIpv4Encap => "IPv4-encap",
            ProtoTcp => "TCP",
            ProtoUdp => "UDP",
            ProtoIpv6Encap => "IPv6-encap",
            ProtoGre => "GRE",
            ProtoEsp => "ESP",
            ProtoAh => "AH",
            ProtoIcmpV6 => "ICMPv6",
            ProtoOspf => "OSPF",
            ProtoPim => "PIM",
            ProtoVrrp => "VRRP",
            ProtoL2tp => "L2TP",
            ProtoSctp => "SCTP",
            _ => $"IP-proto-{proto}",
        };

        /// <summary>
        /// Protocols NetworkMonitor (TCP) and UdpFlowMonitor (UDP) do not cover.
        /// ICMP is covered by IcmpAnomalyMonitor but WFP still attributes a PID.
        /// </summary>
        public static bool IsNonTcpUdpProtocol(byte proto) =>
            proto != ProtoTcp && proto != ProtoUdp && proto != 0;

        public static bool IsUnusualIpProtocol(byte proto) =>
            proto == ProtoGre || proto == ProtoEsp || proto == ProtoAh ||
            proto == ProtoIpv4Encap || proto == ProtoIpv6Encap ||
            proto == ProtoSctp || proto == ProtoL2tp || proto == ProtoOspf ||
            proto == ProtoPim || proto == ProtoVrrp || proto == ProtoIgmp;

        public static bool IsAmbientUdp(int port, string? processName)
        {
            if (!AmbientUdpPorts.Contains(port)) return false;
            var n = NormalizeProcessName(processName);
            return n.Length == 0 ||
                   n.Equals("svchost", StringComparison.OrdinalIgnoreCase) ||
                   n.Equals("dashost", StringComparison.OrdinalIgnoreCase) ||
                   n.Equals("system", StringComparison.OrdinalIgnoreCase) ||
                   n.Equals("dnscache", StringComparison.OrdinalIgnoreCase);
        }

        public static bool ShouldSkipWorkSurface(string? processName, string? imagePath)
        {
            if (IsKnownCommsIdentity(processName, imagePath)) return true;
            if (IsVpnOrIkeIdentity(processName, imagePath)) return true;
            if (AlwaysOnPolicies.IsProtectedGamePath(imagePath)) return true;
            if (InstallerHeuristics.IsDirectXOrRuntimeRedist(processName, imagePath)) return true;
            if (InstallerHeuristics.IsBenignPortableWorkContext(processName, imagePath)) return true;
            return false;
        }

        public enum UdpVerdictKind
        {
            None,
            LolbinDatagram,
            SuspiciousPath,
            ClassicMalwarePort,
            SocketExplosion,
        }

        public static UdpVerdictKind ClassifyUdpBind(
            string? processName, string? imagePath, int localPort, int socketCountForPid)
        {
            if (ShouldSkipWorkSurface(processName, imagePath))
                return UdpVerdictKind.None;
            if (IsAmbientUdp(localPort, processName))
                return UdpVerdictKind.None;

            if (ClassicMalwareUdpPorts.Contains(localPort))
                return UdpVerdictKind.ClassicMalwarePort;

            if (IsScriptHost(processName) && localPort != 53)
                return UdpVerdictKind.LolbinDatagram;

            if (IsSuspiciousPath(imagePath) && localPort != 53)
                return UdpVerdictKind.SuspiciousPath;

            if (socketCountForPid >= 64 && !IsVpnOrIkeProcess(processName))
                return UdpVerdictKind.SocketExplosion;

            return UdpVerdictKind.None;
        }

        public enum IcmpVerdictKind
        {
            None,
            EchoFlood,
            RedirectInbound,
            UnreachableStorm,
        }

        public static IcmpVerdictKind ClassifyIcmpDelta(
            uint echoPerSec, uint inboundRedirects, uint unreachPerSec, bool baselineReady)
        {
            if (!baselineReady) return IcmpVerdictKind.None;
            if (inboundRedirects > 0) return IcmpVerdictKind.RedirectInbound;
            if (echoPerSec >= 50) return IcmpVerdictKind.EchoFlood;
            if (unreachPerSec >= 80) return IcmpVerdictKind.UnreachableStorm;
            return IcmpVerdictKind.None;
        }

        public enum WfpVerdictKind
        {
            None,
            UnusualIpProtocol,
            IPsecKernelDrop,
            ClassifyDrop,
        }

        public const int WfpTypeIkeMmFailure = 0;
        public const int WfpTypeIkeQmFailure = 1;
        public const int WfpTypeIkeEmFailure = 2;
        public const int WfpTypeClassifyDrop = 3;
        public const int WfpTypeIpsecKernelDrop = 4;
        public const int WfpTypeIpsecDospDrop = 5;
        public const int WfpTypeClassifyAllow = 6;
        public const int WfpTypeCapabilityDrop = 7;

        public static WfpVerdictKind ClassifyWfpEvent(
            byte ipProtocol, int eventType, string? processName, string? imagePath)
        {
            if (ShouldSkipWorkSurface(processName, imagePath))
                return WfpVerdictKind.None;

            if (eventType == WfpTypeIpsecKernelDrop || eventType == WfpTypeIpsecDospDrop)
                return WfpVerdictKind.IPsecKernelDrop;

            if (IsUnusualIpProtocol(ipProtocol))
            {
                if ((ipProtocol == ProtoEsp || ipProtocol == ProtoAh || ipProtocol == ProtoGre) &&
                    IsVpnOrIkeIdentity(processName, imagePath))
                    return WfpVerdictKind.None;
                return WfpVerdictKind.UnusualIpProtocol;
            }

            if (eventType == WfpTypeClassifyDrop || eventType == WfpTypeCapabilityDrop)
                return WfpVerdictKind.ClassifyDrop;

            return WfpVerdictKind.None;
        }

        public enum VoipVerdictKind
        {
            None,
            SipUnexpected,
            StunUnexpected,
            HiddenRtpBinds,
        }

        public static VoipVerdictKind ClassifyVoip(
            string? processName, string? imagePath, int port, int rtpLikeBindCount, bool signalingPort)
        {
            if (ShouldSkipWorkSurface(processName, imagePath))
                return VoipVerdictKind.None;

            var n = NormalizeProcessName(processName);
            if (n.Equals("svchost", StringComparison.OrdinalIgnoreCase) &&
                SecurityValidation.IsWindowsSystemImage(imagePath))
                return VoipVerdictKind.None;

            if (signalingPort && IsSipPort(port))
                return VoipVerdictKind.SipUnexpected;
            if (signalingPort && (IsStunTurnPort(port) || IsH323Port(port) || IsIaxPort(port) || IsMgcpPort(port)))
                return VoipVerdictKind.StunUnexpected;

            if (!signalingPort && rtpLikeBindCount >= 2 &&
                (IsScriptHost(processName) || IsSuspiciousPath(imagePath)))
                return VoipVerdictKind.HiddenRtpBinds;

            return VoipVerdictKind.None;
        }

        public static double ConfidenceFor(UdpVerdictKind k) => k switch
        {
            UdpVerdictKind.LolbinDatagram => 0.62,
            UdpVerdictKind.ClassicMalwarePort => 0.58,
            UdpVerdictKind.SuspiciousPath => 0.42,
            UdpVerdictKind.SocketExplosion => 0.50,
            _ => 0,
        };

        public static double ConfidenceFor(IcmpVerdictKind k) => k switch
        {
            IcmpVerdictKind.RedirectInbound => 0.78,
            IcmpVerdictKind.EchoFlood => 0.55,
            IcmpVerdictKind.UnreachableStorm => 0.52,
            _ => 0,
        };

        public static double ConfidenceFor(WfpVerdictKind k) => k switch
        {
            WfpVerdictKind.UnusualIpProtocol => 0.70,
            WfpVerdictKind.IPsecKernelDrop => 0.60,
            WfpVerdictKind.ClassifyDrop => 0.40,
            _ => 0,
        };

        public static double ConfidenceFor(VoipVerdictKind k, bool scriptHost) => k switch
        {
            VoipVerdictKind.SipUnexpected => scriptHost ? 0.78 : 0.62,
            VoipVerdictKind.StunUnexpected => scriptHost ? 0.70 : 0.55,
            VoipVerdictKind.HiddenRtpBinds => scriptHost ? 0.72 : 0.58,
            _ => 0,
        };

        /// <summary>
        /// Names used by userspace WireGuard / magicsock / DERP overlays.
        /// Enrichment only - never a President's-law kill. Official
        /// <c>tailscale</c>/<c>wireguard</c> NICs are skipped via <see cref="IsVpnOrIkeProcess"/>.
        /// </summary>
        internal static readonly HashSet<string> CovertMeshProcessNames = IndicatorCatalog.Set("mesh.processNames");

        public static bool LooksLikeCovertMeshName(string? processName)
        {
            var n = NormalizeProcessName(processName);
            if (n.Length == 0) return false;
            if (CovertMeshProcessNames.Contains(n)) return true;
            foreach (var stem in CovertMeshProcessNames)
            {
                if (stem.Length >= 6 && n.IndexOf(stem, StringComparison.OrdinalIgnoreCase) >= 0)
                    return true;
            }
            return false;
        }

        /// <summary>
        /// DERP / tailcat / magicsock bootstrap hosts. Official Tailscale
        /// clients still talk here - those PIDs are skipped separately.
        /// </summary>
        public static bool IsCovertMeshDomain(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            // The host as the client reaches it: IDNA-mapped, no trailing dot, no invisible characters.
            var h = HostNormalizer.Normalize(host);
            if (h.Length == 0) return false;

            if (h == "tailcat.dev" || h.EndsWith(".tailcat.dev", StringComparison.Ordinal))
                return true;
            if (h == "derp.tailscale.com" || h.EndsWith(".derp.tailscale.com", StringComparison.Ordinal))
                return true;
            if (h.StartsWith("derp", StringComparison.Ordinal) &&
                (h.EndsWith(".tailscale.com", StringComparison.Ordinal) ||
                 h.EndsWith(".tailscale.io", StringComparison.Ordinal)))
                return true;
            if (h.IndexOf("derpmap", StringComparison.Ordinal) >= 0)
                return true;
            return false;
        }

        public enum CovertMeshKind
        {
            None,
            NamedTool,
            DerpRelay,
            StunHolePunch,
            UserWritableOverlay,
        }

        /// <summary>
        /// Userspace mesh C2 shape (tailcat and anything like it):
        /// UDP overlay + (DERP HTTPS / STUN hole-punch / user-writable path),
        /// and not an installed VPN NIC, browser, game, or comms app.
        /// </summary>
        public static CovertMeshKind ClassifyCovertMesh(
            string? processName,
            string? imagePath,
            int nonAmbientUdpBinds,
            bool hasStunPort,
            bool hasHttps,
            bool meshDnsRecently)
        {
            if (ShouldSkipWorkSurface(processName, imagePath))
                return CovertMeshKind.None;
            if (BulkTransferNoise.IsBulkTransferProcessName(processName))
                return CovertMeshKind.None;

            var n = NormalizeProcessName(processName);
            if ((n.Equals("svchost", StringComparison.OrdinalIgnoreCase) ||
                 n.Equals("system", StringComparison.OrdinalIgnoreCase) ||
                 n.Equals("lsass", StringComparison.OrdinalIgnoreCase)) &&
                SecurityValidation.IsWindowsSystemImage(imagePath))
                return CovertMeshKind.None;

            if (LooksLikeCovertMeshName(processName))
                return CovertMeshKind.NamedTool;

            if (nonAmbientUdpBinds <= 0)
                return CovertMeshKind.None;

            // Host-wide DERP DNS is not enough - require this PID also has HTTPS (DERP)
            // or is already in a staging path / script host.
            if (meshDnsRecently && (hasHttps || IsSuspiciousPath(imagePath) || IsScriptHost(processName)))
                return CovertMeshKind.DerpRelay;

            if (hasStunPort && (hasHttps || IsSuspiciousPath(imagePath) || IsScriptHost(processName)))
                return CovertMeshKind.StunHolePunch;

            if (IsSuspiciousPath(imagePath) && hasHttps)
                return CovertMeshKind.UserWritableOverlay;

            if (IsScriptHost(processName) && hasHttps)
                return CovertMeshKind.UserWritableOverlay;

            return CovertMeshKind.None;
        }

        public static double ConfidenceFor(CovertMeshKind k) => k switch
        {
            CovertMeshKind.NamedTool => 0.90,
            CovertMeshKind.DerpRelay => 0.88,
            CovertMeshKind.UserWritableOverlay => 0.88,
            CovertMeshKind.StunHolePunch => 0.86,
            _ => 0,
        };

        /// <summary>
        /// Purpose-built HTTP callback sinks. A browser visiting these is skipped
        /// via <see cref="ShouldSkipWorkSurface"/>; a script host is a stealer.
        /// </summary>
        internal static readonly string[] DedicatedWebhookSinkHosts = IndicatorCatalog.List("webhook.dedicatedSinkHosts");

        /// <summary>
        /// Comms platforms stealers abuse as anonymous POST sinks.
        /// Official Discord/Telegram/Slack apps are skipped by name.
        /// </summary>
        internal static readonly string[] CommsExfilHosts = IndicatorCatalog.List("webhook.commsExfilHosts");

        /// <summary>
        /// Path / URL fragments visible in command lines and PowerShell 4104.
        /// HTTPS on the wire never shows these without TLS intercept.
        /// </summary>
        internal static readonly string[] WebhookUrlFragments = IndicatorCatalog.List("webhook.urlFragments");

        public static string NormalizeHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host)) return "";
            var h = HostNormalizer.Normalize(host);
            if (h.StartsWith("www.", StringComparison.Ordinal))
                h = h.Substring(4);
            return h;
        }

        public static bool HostMatches(string host, string suffix)
        {
            if (string.IsNullOrEmpty(host) || string.IsNullOrEmpty(suffix)) return false;
            return host.Equals(suffix, StringComparison.Ordinal) ||
                   host.EndsWith("." + suffix, StringComparison.Ordinal);
        }

        public static bool IsDedicatedWebhookSink(string? host)
        {
            var h = NormalizeHost(host);
            if (h.Length == 0) return false;
            foreach (var s in DedicatedWebhookSinkHosts)
            {
                if (HostMatches(h, s)) return true;
            }
            return false;
        }

        public static bool IsCommsExfilHost(string? host)
        {
            var h = NormalizeHost(host);
            if (h.Length == 0) return false;
            foreach (var s in CommsExfilHosts)
            {
                if (h.Equals(s, StringComparison.Ordinal)) return true;
            }
            return false;
        }

        public static bool ContainsWebhookUrl(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return false;
            // Same mapping the client applies, so "webhook<U+3002>site" or "web<soft hyphen>hook.site" still matches.
            var t = HostNormalizer.NormalizeText(text);
            foreach (var f in WebhookUrlFragments)
            {
                if (t.IndexOf(f, StringComparison.Ordinal) >= 0)
                    return true;
            }
            foreach (var s in DedicatedWebhookSinkHosts)
            {
                if (t.IndexOf(s, StringComparison.Ordinal) >= 0)
                    return true;
            }
            return false;
        }

        internal const string CommsUnstagedRuleName = "Comms Platform Upload from Unverified Process";
        internal const string CommsUnstagedMarker = "CommsPlatformUnstaged";

        public enum WebhookKind
        {
            None,
            DedicatedSink,
            CommsPlatformAbuse,
            /// <summary>Tier2 observe-only: comms-platform DNS + HTTPS from an unverified process outside a script host / Temp / Downloads.</summary>
            CommsPlatformUnstaged,
            UrlInContent,
        }

        /// <summary>
        /// Stealers POST to Discord/Telegram/Slack webhooks or disposable
        /// callback hosts. No TLS intercept - host identity + process context.
        /// Browsers and the official comms apps are skipped.
        /// </summary>
        public static WebhookKind ClassifyWebhook(
            string? processName,
            string? imagePath,
            bool hasHttps,
            bool dedicatedDnsRecently,
            bool commsDnsRecently,
            bool urlInContent)
        {
            // Identity skip (real Discord/Chrome/games). URL-in-content still
            // wins for curl/IWR in Downloads - those are not comms identity.
            if (IsKnownCommsIdentity(processName, imagePath) ||
                IsVpnOrIkeIdentity(processName, imagePath) ||
                AlwaysOnPolicies.IsProtectedGamePath(imagePath) ||
                InstallerHeuristics.IsDirectXOrRuntimeRedist(processName, imagePath))
                return WebhookKind.None;

            var n = NormalizeProcessName(processName);
            if ((n.Equals("svchost", StringComparison.OrdinalIgnoreCase) ||
                 n.Equals("system", StringComparison.OrdinalIgnoreCase) ||
                 n.Equals("lsass", StringComparison.OrdinalIgnoreCase)) &&
                SecurityValidation.IsWindowsSystemImage(imagePath))
                return WebhookKind.None;

            // URL on the command line / script wins even for portable Downloads tools (curl IWR).
            if (urlInContent)
                return WebhookKind.UrlInContent;

            if (ShouldSkipWorkSurface(processName, imagePath))
                return WebhookKind.None;

            bool staging = IsScriptHost(processName) || IsSuspiciousPath(imagePath);

            if (dedicatedDnsRecently && (hasHttps || staging))
                return WebhookKind.DedicatedSink;

            if (commsDnsRecently && staging && hasHttps)
                return WebhookKind.CommsPlatformAbuse;

            // Ren'Py-style stealers run as <GameName>.exe from any folder the victim unpacked them to.
            // Not kill-grade alone (unsigned apps do talk to Discord); it only seeds the credential-harvest chain.
            if (commsDnsRecently && hasHttps)
                return WebhookKind.CommsPlatformUnstaged;

            return WebhookKind.None;
        }

        public static double ConfidenceFor(WebhookKind k) => k switch
        {
            WebhookKind.UrlInContent => 0.90,
            WebhookKind.DedicatedSink => 0.88,
            WebhookKind.CommsPlatformAbuse => 0.86,
            WebhookKind.CommsPlatformUnstaged => 0.60,
            _ => 0,
        };
    }
}
