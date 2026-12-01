using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Gnyida.Core
{
    /// <summary>
    /// Exact-content exceptions to the sideload-name plant rule (dbghelp/version/winmm/...).
    ///
    /// Some legitimate tools ship a genuine Microsoft DLL under a hijack name next to their own
    /// executable. Kaspersky Virus Removal Tool (KVRT) extracts itself into %TEMP%\{GUID}\ with
    /// dbghelp.dll 6.12.0002.633 from Debugging Tools for Windows; quarantining it breaks the scan
    /// engine ("database error").
    ///
    /// Trust is anchored on content the attacker cannot choose, never on a name or folder:
    ///   1. The file name and its SHA-256 must match a built-in entry exactly.
    ///   2. The file must carry a valid Microsoft signature (embedded or catalog).
    ///   3. No companion module that a genuine dbghelp loads from its own folder (symsrv.dll,
    ///      srcsrv.dll) may sit beside it unless that companion is also Microsoft-signed.
    /// The file is opened deny-write for the whole check so it cannot be swapped mid-verification.
    /// An attacker gains nothing from this list: the only file it admits is that exact Microsoft build.
    /// The list is compiled in (immutable); a new tool build needs a new entry and a release.
    /// </summary>
    public static class ApprovedBundledModules
    {
        private const long MaxApprovedSize = 16L * 1024 * 1024;

        // File name -> approved SHA-256 values (upper-case hex).
        private static readonly Dictionary<string, string[]> ApprovedHashes = new(StringComparer.OrdinalIgnoreCase)
        {
            ["dbghelp.dll"] = new[]
            {
                // dbghelp.dll 6.12.0002.633 (Debugging Tools for Windows, Microsoft-signed), bundled by
                // Kaspersky Virus Removal Tool. Verified from six vault copies quarantined 2026-11-28/29.
                "C06430B8CB025BE506BE50A756488E1BCC3827C4F45158D93E4E3EEB98CE1E4F",
            },
        };

        // Modules a genuine dbghelp loads from its own directory before System32.
        private static readonly string[] DbghelpCompanions = { "symsrv.dll", "srcsrv.dll" };

        /// <summary>True when the file name has at least one approved content entry.</summary>
        public static bool HasApprovedName(string? pathOrName)
        {
            if (string.IsNullOrEmpty(pathOrName)) return false;
            try { return ApprovedHashes.ContainsKey(Path.GetFileName(pathOrName)); }
            catch (ArgumentException) { return false; }
        }

        /// <summary>Pure lookup: does this name + SHA-256 pair appear in the built-in list.</summary>
        public static bool IsApprovedHash(string fileName, string sha256Hex)
        {
            if (string.IsNullOrEmpty(fileName) || string.IsNullOrEmpty(sha256Hex)) return false;
            if (!ApprovedHashes.TryGetValue(fileName, out var hashes)) return false;
            foreach (var h in hashes)
                if (string.Equals(h, sha256Hex, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>
        /// Full verification of a file on disk. Fails closed on any error, including a file that is
        /// still open for writing.
        /// </summary>
        public static bool IsApproved(string? path, Func<string, bool>? isMicrosoftSigned = null)
        {
            if (string.IsNullOrEmpty(path) || !HasApprovedName(path)) return false;
            var file = path!;
            isMicrosoftSigned ??= p => WindowsServicingTrust.IsMicrosoftSigned(p);
            try
            {
                // FileShare.Read: nobody may write or replace the file while we hash and verify it.
                using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (fs.Length <= 0 || fs.Length > MaxApprovedSize) return false;

                string hex;
                using (var sha = SHA256.Create())
                    hex = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");

                if (!IsApprovedHash(Path.GetFileName(file), hex)) return false;
                if (!isMicrosoftSigned(file)) return false;

                if (string.Equals(Path.GetFileName(file), "dbghelp.dll", StringComparison.OrdinalIgnoreCase))
                {
                    var dir = Path.GetDirectoryName(file) ?? "";
                    foreach (var companion in DbghelpCompanions)
                    {
                        var c = Path.Combine(dir, companion);
                        if (File.Exists(c) && !isMicrosoftSigned(c)) return false;
                    }
                }
                return true;
            }
            catch (Exception ex)
            {
                BestEffort.Debug(ex, "ApprovedBundledModules.IsApproved()");
                return false;
            }
        }

        /// <summary>
        /// Waits until no process holds the file open for writing (a self-extractor may still be
        /// writing it when the Created event fires), up to <paramref name="timeout"/>.
        /// Returns false on timeout or when the file disappears.
        /// </summary>
        public static async Task<bool> WaitForWriterToFinishAsync(string path, TimeSpan timeout, CancellationToken ct = default)
        {
            var deadline = DateTime.UtcNow + timeout;
            while (true)
            {
                ct.ThrowIfCancellationRequested();
                if (!File.Exists(path)) return false;
                try
                {
                    using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) { }
                    return true;
                }
                catch (IOException) { /* still open for writing */ }
                catch (UnauthorizedAccessException) { return false; }

                if (DateTime.UtcNow >= deadline) return false;
                await Task.Delay(100, ct).ConfigureAwait(false);
            }
        }
    }
}
