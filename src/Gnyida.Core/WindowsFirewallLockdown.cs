using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;

namespace Gnyida.Core
{
    /// <summary>
    /// GFocus owns Windows Firewall rules. Every pass deletes every local rule, inbound and outbound,
    /// except Gnyida's own block rules (name starts with "Gnyida" and the action is Block) and the
    /// inbound allow rules the GFocus allowlist needs. Rules added by installers, games or Windows
    /// features are removed on the next pass, so the only way to add an exception is the allowlist.
    /// Uninstall resets Windows Firewall to the Windows defaults.
    /// Group Policy rules are not in the local store and cannot be removed here.
    /// </summary>
    public sealed class WindowsFirewallLockdown
    {
        internal const string Group = "Gnyida GFocus";
        private const int Inbound = 1, Allow = 1, Block = 0, AllProfiles = 7, Udp = 17, IcmpV6 = 58, AnyProtocol = 256;

        internal static string ShortHash(string path)
        {
            using var sha = System.Security.Cryptography.SHA256.Create();
            var bytes = sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(path.ToUpperInvariant()));
            return BitConverter.ToString(bytes, 0, 8).Replace("-", "");
        }

        internal sealed class OwnedRule
        {
            internal string Name = "";
            internal int Protocol;
            internal string Program = "";
            internal string LocalPorts = "", RemotePorts = "", IcmpTypes = "";
        }

        /// <summary>Inbound allow rules Windows Firewall needs for the allowlist keywords.</summary>
        internal static IReadOnlyList<OwnedRule> Desired(GFocusAllowed allowed)
        {
            var rules = new List<OwnedRule>();
            if (allowed.Dhcp)
            {
                rules.Add(new OwnedRule { Name = "Gnyida-GFocus-DHCPv4-In", Protocol = Udp, LocalPorts = "68", RemotePorts = "67" });
                rules.Add(new OwnedRule { Name = "Gnyida-GFocus-DHCPv6-In", Protocol = Udp, LocalPorts = "546", RemotePorts = "547" });
            }
            if (allowed.Ipv6)
                rules.Add(new OwnedRule { Name = "Gnyida-GFocus-ICMPv6-In", Protocol = IcmpV6, IcmpTypes = GFocusPolicy.NeighborDiscoveryIcmpTypes });
            // Windows Firewall blocks inbound by default; an allowlisted program needs its own inbound rule.
            foreach (var image in allowed.Images)
                rules.Add(new OwnedRule { Name = "Gnyida-GFocus-App-" + ShortHash(image), Protocol = AnyProtocol, Program = image });
            return rules;
        }

        /// <summary>Gnyida's protective block rules survive; every other rule outside the owned set is deleted.</summary>
        internal static bool KeepForeign(string name, int action) =>
            name.StartsWith("Gnyida", StringComparison.Ordinal) && action == Block
            && !name.StartsWith("Gnyida-GFocus-", StringComparison.Ordinal);

        /// <summary>Returns the number of rules deleted. Throws if Windows Firewall cannot be managed.</summary>
        internal int Apply(GFocusAllowed allowed)
        {
            var desired = Desired(allowed).ToDictionary(r => r.Name, StringComparer.Ordinal);
            object? policyObject = null, rulesObject = null;
            try
            {
                policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!);
                dynamic policy = policyObject!;
                rulesObject = policy.Rules;
                dynamic rules = rulesObject!;

                // Inventory first; removing while enumerating the COM collection is unreliable.
                var remove = new Dictionary<string, int>(StringComparer.Ordinal);
                var keepNames = new HashSet<string>(StringComparer.Ordinal);
                var owned = new Dictionary<string, int>(StringComparer.Ordinal);
                foreach (dynamic entry in rules)
                {
                    try
                    {
                        string name = (string)entry.Name ?? "";
                        if (desired.TryGetValue(name, out var spec))
                        {
                            owned.TryGetValue(name, out int count);
                            owned[name] = count + 1;
                            if (count == 0 && Matches(entry, spec)) { keepNames.Add(name); continue; }
                        }
                        else if (KeepForeign(name, (int)entry.Action)) { keepNames.Add(name); continue; }
                        remove.TryGetValue(name, out int n);
                        remove[name] = n + 1;
                    }
                    finally { Release(entry); }
                }

                if (remove.Count == 0 && desired.Keys.All(keepNames.Contains)) return 0;
                int before = (int)rules.Count;
                foreach (var pair in remove)
                {
                    // A name shared with a kept rule could remove the kept one instead; recreate below.
                    int times = pair.Value + (keepNames.Remove(pair.Key) ? 1 : 0);
                    for (int i = 0; i < times; i++)
                    {
                        try { rules.Remove(pair.Key); }
                        catch (COMException) { break; }
                    }
                }
                // Store app and some Windows component rules live outside the local store: Remove succeeds
                // without deleting them. Disable what is left instead, so they still grant nothing.
                foreach (dynamic entry in rules)
                {
                    try
                    {
                        string name = (string)entry.Name ?? "";
                        if (!remove.ContainsKey(name) || !(bool)entry.Enabled) continue;
                        try { entry.Enabled = false; }
                        catch (COMException) { /* Read-only store (Group Policy, MDM): the GFocus block overrides it. */ }
                        catch (UnauthorizedAccessException) { /* Same: not writable from the local store. */ }
                    }
                    finally { Release(entry); }
                }
                foreach (var spec in desired.Values)
                {
                    if (keepNames.Contains(spec.Name)) continue;
                    Add(rules, spec);
                }
                // Report only rules that are really gone, not attempts.
                return Math.Max(0, before - (int)rules.Count + desired.Values.Count(s => !keepNames.Contains(s.Name)));
            }
            finally
            {
                Release(rulesObject);
                Release(policyObject);
            }
        }

        private static void Add(dynamic rules, OwnedRule spec)
        {
            object? ruleObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule", true)!);
            try
            {
                dynamic native = ruleObject!;
                native.Name = spec.Name;
                native.Description = "GFocus allowlist exception. Edit the allowlist in the Gnyida dashboard.";
                native.Grouping = Group;
                native.Protocol = spec.Protocol;
                if (spec.Protocol == Udp)
                {
                    native.LocalPorts = spec.LocalPorts;
                    native.RemotePorts = spec.RemotePorts;
                }
                else if (spec.Protocol == IcmpV6) native.IcmpTypesAndCodes = spec.IcmpTypes;
                if (spec.Program.Length > 0) native.ApplicationName = spec.Program;
                native.Direction = Inbound;
                native.Profiles = AllProfiles;
                native.Action = Allow;
                native.InterfaceTypes = "All";
                native.Enabled = true;
                rules.Add(native);
            }
            finally { Release(ruleObject); }
        }

        private static bool Matches(dynamic native, OwnedRule spec)
        {
            bool ports = spec.Protocol == Udp
                ? Clean((object)native.LocalPorts) == spec.LocalPorts && Clean((object)native.RemotePorts) == spec.RemotePorts
                : spec.Protocol != IcmpV6 || string.Equals(Clean((object)native.IcmpTypesAndCodes), spec.IcmpTypes, StringComparison.OrdinalIgnoreCase);
            return (bool)native.Enabled && (int)native.Action == Allow && (int)native.Direction == Inbound
                && (int)native.Profiles == AllProfiles && (int)native.Protocol == spec.Protocol && ports
                && string.Equals((string)native.Grouping, Group, StringComparison.Ordinal)
                && string.Equals((string)native.ApplicationName ?? "", spec.Program, StringComparison.OrdinalIgnoreCase)
                && string.IsNullOrEmpty((string)native.ServiceName)
                && Clean((object)native.RemoteAddresses) == "*" && Clean((object)native.LocalAddresses) == "*"
                && string.Equals((string)native.InterfaceTypes, "All", StringComparison.OrdinalIgnoreCase);
        }

        private static string Clean(object? value) => (value as string ?? "").Replace(" ", "");

        /// <summary>Uninstall: Windows' own default firewall policy and rules.</summary>
        public static void RestoreWindowsDefaults()
        {
            object? policyObject = null;
            try
            {
                policyObject = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2", true)!);
                dynamic policy = policyObject!;
                policy.RestoreLocalFirewallDefaults();
            }
            finally { Release(policyObject); }
        }

        private static void Release(object? value)
        {
            if (value != null && Marshal.IsComObject(value)) Marshal.ReleaseComObject(value);
        }
    }
}
