using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using Microsoft.Win32;

namespace Gnyida.PolicyHost
{
    internal static class EmergencyDirectory
    {
        public static int Open()
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\GnyidaOwnerEgress")
                ?? throw new InvalidOperationException("Apply a filtered mode first.");
            var state = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(
                key.GetValue("Snapshot") as string ?? "{}");
            if (!state.TryGetValue("SitePolicy", out var version) || !Equals(version, 1) ||
                !(state["Prefix"] is string prefix) || prefix != key.GetValue("Activated") as string)
                throw new InvalidOperationException("Reapply a filtered mode to enable site lists.");
            using var reader = new StreamReader(typeof(EmergencyDirectory).Assembly
                .GetManifestResourceStream("Gnyida.PolicyHost.EmergencySites.txt"));
            var sites = EmergencyGateway.Catalog((string)state["InternetMode"],
                reader.ReadToEnd().Split(new[] {'\r','\n'}, StringSplitOptions.RemoveEmptyEntries)
                    .Select(entry => entry.Split(' ')[2]));
            return EmergencyGateway.Run(sites, () => prefix == key.GetValue("Activated") as string);
        }
    }
}
