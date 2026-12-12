using System;
using System.Collections.Generic;
using System.Linq;

namespace Gnyida.Core
{
    internal static class ProtectionPosture
    {
        internal const string CredentialScope = "Credential Guard protects selected virtualization-isolated Windows authentication secrets, especially domain credentials. It does not protect local-account secrets or the local SAM database, personal Microsoft-account secrets, browser cookies, or session tokens. Gnyida's separate LSASS and behavior protections do not depend on Credential Guard.";
        internal const string CredentialGuard = "Credential Guard runtime";
        internal const string MemoryIntegrity = "Memory Integrity runtime";
        internal const string LsassProtection = "LSASS process protection runtime";

        internal static IReadOnlyList<HardeningAuditCheck> DeviceGuard(object? vbs, object? configured, object? running)
            => new[]
            {
                WindowsSecurityAuditSource.EvaluateRuntime("Virtualization-based security", vbs),
                Feature(CredentialGuard, 1, vbs, configured, running),
                Feature(MemoryIntegrity, 2, vbs, configured, running)
            };

        private static bool TryServices(object? value, out uint[] services)
        {
            services = value as uint[] ?? Array.Empty<uint>();
            return value?.GetType() == typeof(uint[]) && services.Length <= 32 && services.All(s => s <= 7) &&
                !(services.Contains(0U) && services.Length > 1);
        }

        private static HardeningAuditCheck Feature(string name, uint service, object? vbs, object? configured, object? running)
        {
            var check = new HardeningAuditCheck { Name = name };
            if (vbs is not uint state || state > 2 || !TryServices(running, out var active))
            {
                check.Detail = "Windows runtime status is missing or unsupported; configuration alone cannot prove this protection is running." +
                    (name == CredentialGuard ? " " + CredentialScope : "");
                return check;
            }
            bool runningFeature = active.Contains(service);
            check.Observed = "VBS=" + state + "; running services=" + string.Join(",", active);
            if (runningFeature && state != 2)
            { check.Detail = "Windows returned inconsistent runtime protection states; enforcement is unknown." + (name == CredentialGuard ? " " + CredentialScope : ""); return check; }
            bool configuredFeature = TryServices(configured, out var wanted) && wanted.Contains(service);
            if (name == CredentialGuard && !runningFeature)
            {
                check.State = "ContextDependent";
                check.Detail = (configuredFeature ? "Configured but not reported running. " : "Not reported running. ") + CredentialScope;
                return check;
            }
            check.State = runningFeature ? "ObservedActive" : configuredFeature ? "ConfiguredNotRunning" : "NeedsReview";
            check.Detail = runningFeature
                ? "Windows reports this protection running now. This snapshot does not prove resistance to every credential or driver attack."
                : configuredFeature
                    ? "Configured, but Windows does not report it running. Restart, policy, firmware or hardware requirements may apply; a pending reboot is not independently verified."
                    : "Windows does not report this protection running. This is a protection gap, not evidence of infection.";
            if (name == CredentialGuard) check.Detail += " " + CredentialScope;
            return check;
        }

        internal const string DriverBlocklistName = "Vulnerable driver blocklist enforcement";

        /// <summary>
        /// Windows enforces the Microsoft vulnerable driver blocklist when Memory Integrity, Smart App Control or
        /// S mode is active (KB5020779); the CI\Config registry value alone does not prove enforcement. S mode is
        /// not read here, so "not enforced" is reported as NeedsReview, not as a confirmed gap.
        /// </summary>
        internal static HardeningAuditCheck DriverBlocklist(uint? configured, string? memoryIntegrityState, uint? smartAppControlState)
        {
            bool hvci = memoryIntegrityState == "ObservedActive";
            bool sac = smartAppControlState == 1;
            var check = new HardeningAuditCheck
            {
                Name = DriverBlocklistName,
                Observed = "VulnerableDriverBlocklistEnable=" + (configured?.ToString() ?? "absent") +
                           "; MemoryIntegrity=" + (memoryIntegrityState ?? "unknown") +
                           "; SmartAppControl=" + (smartAppControlState?.ToString() ?? "absent"),
            };
            if (configured == 0)
            { check.State = "NeedsReview"; check.Detail = "The blocklist is turned off in CI\\Config. Known-vulnerable drivers (BYOVD) can load."; }
            else if (hvci || sac)
            { check.State = "ObservedActive"; check.Detail = "Enforced by " + (hvci ? "Memory Integrity" : "Smart App Control") + ". The list covers known drivers only, not new ones."; }
            else if (memoryIntegrityState == null || memoryIntegrityState == "Unknown")
            { check.State = "Unknown"; check.Detail = "Memory Integrity runtime state is unknown, so blocklist enforcement cannot be established. Gnyida's DriverLoadMonitor still reports known-vulnerable drivers after they load."; }
            else
            { check.State = "NeedsReview"; check.Detail = "Configured, but neither Memory Integrity nor Smart App Control is running, so Windows may not enforce it (S mode not checked). Gnyida's DriverLoadMonitor reports known-vulnerable drivers after they load; it cannot block the load."; }
            return check;
        }

        internal static HardeningAuditCheck Lsass(uint? level) => new()
        {
            Name = LsassProtection,
            State = !level.HasValue ? "Unknown" : level.Value <= 8 ? "ObservedActive" :
                level.Value == 0xfffffffe ? "NeedsReview" : "Unknown",
            Observed = level.HasValue ? "Protection level 0x" + level.Value.ToString("X8") : "Unavailable",
            Detail = !level.HasValue ? "The verified system LSASS process protection could not be queried." :
                level.Value <= 8 ? "Windows reports process protection on the verified system LSASS handle. This does not establish Credential Guard or protect against all kernel compromise." :
                level.Value == 0xfffffffe ? "Windows reports no LSASS process protection. Registry configuration alone does not establish enforcement." :
                "Windows returned an unrecognized protection level; enforcement is unknown."
        };
    }
}
