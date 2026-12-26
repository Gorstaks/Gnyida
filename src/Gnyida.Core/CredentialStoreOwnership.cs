using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Gnyida.Core
{
    /// <summary>Who read a credential/session store, relative to the application that owns it.</summary>
    internal enum CredentialStoreOwnership
    {
        /// <summary>The store has no known owner, or the reader's image could not be resolved.</summary>
        Unknown,
        /// <summary>The owning browser, from a location the owner installs to.</summary>
        Owner,
        /// <summary>Any other process, including an owner-named image outside the owner's install location.</summary>
        Foreign,
    }

    /// <summary>
    /// Credential Store Guard: maps a browser credential/session store path to the browser that owns it and
    /// decides whether a reading image is that owner. Pure logic; the caller supplies the image path and a
    /// signature check.
    /// <para>
    /// A file name never proves ownership on its own. The owner is accepted from Program Files (admin-only)
    /// without a signature check, or from the browser's per-user install folder (user-writable) only with a
    /// valid signature. "chrome.exe" in Temp or Downloads is Foreign even when signed.
    /// </para>
    /// </summary>
    internal static class CredentialStoreOwners
    {
        internal sealed class StoreOwner
        {
            public StoreOwner(string name, string storeMarker, string[] images, string[] perUserInstallMarkers)
            {
                Name = name; StoreMarker = storeMarker; Images = images; PerUserInstallMarkers = perUserInstallMarkers;
            }

            /// <summary>Display name, e.g. "Chrome".</summary>
            public string Name { get; }
            /// <summary>Lower-case, backslash-delimited fragment identifying the owner's profile data.</summary>
            public string StoreMarker { get; }
            /// <summary>Lower-case image file names of the owner.</summary>
            public string[] Images { get; }
            /// <summary>Lower-case per-user install folder fragments (user-writable, so a signature is required).</summary>
            public string[] PerUserInstallMarkers { get; }
        }

        // Order matters: the first marker found in the path wins. WebView2 profile data (EBWebView) can sit
        // inside any app folder, so it is checked after the browsers' own User Data roots.
        private static readonly StoreOwner[] Owners =
        {
            new("Chrome", @"\google\chrome\user data\", new[] { "chrome.exe" },
                new[] { @"\appdata\local\google\chrome\application\" }),
            new("Edge", @"\microsoft\edge\user data\", new[] { "msedge.exe" },
                Array.Empty<string>()),
            new("Brave", @"\bravesoftware\brave-browser\user data\", new[] { "brave.exe" },
                new[] { @"\appdata\local\bravesoftware\brave-browser\application\" }),
            new("Vivaldi", @"\vivaldi\user data\", new[] { "vivaldi.exe" },
                new[] { @"\appdata\local\vivaldi\application\" }),
            new("Opera", @"\opera software\opera stable\", new[] { "opera.exe" },
                new[] { @"\appdata\local\programs\opera\" }),
            new("Firefox", @"\mozilla\firefox\profiles\", new[] { "firefox.exe" },
                new[] { @"\appdata\local\mozilla firefox\" }),
            new("WebView2", @"\ebwebview\", new[] { "msedgewebview2.exe" },
                Array.Empty<string>()),
        };

        /// <summary>The owner of the store at <paramref name="storePath"/>, or null when it has no browser owner.</summary>
        internal static StoreOwner? FindOwner(string? storePath)
        {
            if (string.IsNullOrWhiteSpace(storePath)) return null;
            var lower = storePath!.Replace('/', '\\').ToLowerInvariant();
            return Owners.FirstOrDefault(o => lower.IndexOf(o.StoreMarker, StringComparison.Ordinal) >= 0);
        }

        /// <summary>Classifies the reader of a store owned by <paramref name="owner"/>.</summary>
        /// <param name="imagePath">Full image path of the reading process, or null when unavailable.</param>
        /// <param name="isSigned">Authenticode check, called only for per-user install locations.</param>
        /// <param name="trustedRoots">Admin-only install roots (Program Files, Program Files (x86)).</param>
        internal static CredentialStoreOwnership Classify(
            StoreOwner owner, string? imagePath, Func<string, bool> isSigned, IEnumerable<string> trustedRoots)
        {
            if (owner == null) throw new ArgumentNullException(nameof(owner));
            var full = NormalizeImagePath(imagePath);
            if (full == null) return CredentialStoreOwnership.Unknown;

            var lower = full.ToLowerInvariant();
            var name = Path.GetFileName(lower);
            if (!owner.Images.Contains(name, StringComparer.Ordinal)) return CredentialStoreOwnership.Foreign;

            if (trustedRoots.Any(root => IsUnder(lower, root))) return CredentialStoreOwnership.Owner;

            if (owner.PerUserInstallMarkers.Any(m => lower.IndexOf(m, StringComparison.Ordinal) >= 0))
            {
                bool signed;
                try { signed = isSigned(full); }
                catch (Exception ex) { BestEffort.Debug(ex, "CredentialStoreOwners.Classify.isSigned"); signed = false; }
                return signed ? CredentialStoreOwnership.Owner : CredentialStoreOwnership.Foreign;
            }

            return CredentialStoreOwnership.Foreign;
        }

        /// <summary>Program Files roots of this machine (empty entries removed).</summary>
        internal static string[] MachineTrustedRoots() =>
            new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            }.Where(r => !string.IsNullOrWhiteSpace(r)).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();

        /// <summary>Full path without a \\?\ or \??\ prefix, or null when the path is empty or malformed.</summary>
        private static string? NormalizeImagePath(string? imagePath)
        {
            if (string.IsNullOrWhiteSpace(imagePath)) return null;
            var raw = imagePath!.Trim().Trim('"');
            if (raw.StartsWith(@"\\?\", StringComparison.Ordinal) || raw.StartsWith(@"\??\", StringComparison.Ordinal))
                raw = raw.Substring(4);
            try
            {
                if (!Path.IsPathRooted(raw)) return null;
                return Path.GetFullPath(raw);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException ||
                                       ex is System.Security.SecurityException)
            {
                return null;
            }
        }

        /// <summary>Directory-boundary prefix test: "C:\Program FilesEvil\x.exe" is not under "C:\Program Files".</summary>
        private static bool IsUnder(string lowerFullPath, string root)
        {
            if (string.IsNullOrWhiteSpace(root)) return false;
            var prefix = root.TrimEnd('\\').ToLowerInvariant() + "\\";
            return lowerFullPath.StartsWith(prefix, StringComparison.Ordinal);
        }
    }
}
