using System;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>
    /// Human-readable Windows version for reports. Environment.OSVersion is useless here: without a
    /// supportedOS manifest entry Windows reports every release from 8 onward as "Windows NT 6.2.9200.0".
    /// The registry CurrentVersion key carries the real build and update revision (UBR).
    /// </summary>
    public static class OsVersionInfo
    {
        public static string Describe()
        {
            try
            {
                using var cv = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                if (cv == null) return Environment.OSVersion.ToString();

                var product = cv.GetValue("ProductName") as string ?? "Windows";
                var display = cv.GetValue("DisplayVersion") as string ?? cv.GetValue("ReleaseId") as string ?? "";
                var buildStr = cv.GetValue("CurrentBuild") as string ?? cv.GetValue("CurrentBuildNumber") as string ?? "";
                var ubrObj = cv.GetValue("UBR");
                var ubr = ubrObj is int i ? i : 0;

                return Format(product, display, buildStr, ubr);
            }
            catch (Exception ex)
            {
                BestEffort.Debug(ex, "OsVersionInfo.Describe()");
                return Environment.OSVersion.ToString();
            }
        }

        /// <summary>
        /// Pure formatter. Windows 11 still writes "Windows 10" into ProductName, so the build number
        /// (22000 and later is Windows 11) decides the major name.
        /// </summary>
        internal static string Format(string productName, string displayVersion, string build, int ubr)
        {
            var product = string.IsNullOrWhiteSpace(productName) ? "Windows" : productName.Trim();
            if (int.TryParse(build, out var b) && b >= 22000 &&
                product.StartsWith("Windows 10", StringComparison.OrdinalIgnoreCase))
                product = "Windows 11" + product.Substring("Windows 10".Length);

            var parts = product;
            if (!string.IsNullOrWhiteSpace(displayVersion)) parts += " " + displayVersion.Trim();
            if (!string.IsNullOrWhiteSpace(build))
                parts += ubr > 0 ? $" (build {build}.{ubr})" : $" (build {build})";
            return parts;
        }
    }
}
