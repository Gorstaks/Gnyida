// Minifilter Monitor - file-system minifilter drivers (Filter Manager)
//
// A minifilter sees, and can change or block, every file operation on the volumes it attaches to.
// Attackers use them as rootkits (hide files, tamper with reads) and against security products:
// "altitude collision" registers a filter at the altitude a security product uses, so Filter
// Manager refuses to load the product's own filter at the next boot.
//
// Userland only. Two views are compared:
//   * registration: HKLM\SYSTEM\CurrentControlSet\Services\<name>\Instances\<instance>\Altitude
//   * loaded filters: fltlib FilterFindFirst/FilterFindNext (needs administrator; the service runs as SYSTEM)
// Every finding is Tier2 / LogOnly. Unloading a file-system filter from user mode can crash or corrupt
// the volume stack, and the evidence here is configuration, not observed malicious behaviour.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    /// <summary>One registered or loaded minifilter.</summary>
    public sealed class MinifilterEntry
    {
        public string Name { get; set; } = "";
        /// <summary>Altitudes of the registered instances (strings: Filter Manager compares them as decimals).</summary>
        public List<string> Altitudes { get; set; } = new();
        /// <summary>Resolved full path of the driver image, or null when it could not be resolved.</summary>
        public string? ImagePath { get; set; }
        public bool Registered { get; set; }
        public bool Loaded { get; set; }
        public bool ImageExists { get; set; }
        /// <summary>Valid Microsoft (Windows or WHQL/attestation) signature, embedded or catalog.</summary>
        public bool MicrosoftSigned { get; set; }
        /// <summary>Valid Authenticode signature by anyone (only meaningful when not Microsoft-signed).</summary>
        public bool ValidlySigned { get; set; }
    }

    public sealed class MinifilterFinding
    {
        public string FilterName { get; set; } = "";
        public string Kind { get; set; } = "";
        public string Evidence { get; set; } = "";
        public double Confidence { get; set; }
    }

    /// <summary>Pure decision logic for <see cref="MinifilterMonitor"/>; no I/O.</summary>
    public static class MinifilterAssessment
    {
        /// <summary>
        /// Default altitudes of Windows' own minifilters (values Microsoft allocates; identical on every
        /// install of a given Windows build). A different value on an inbox filter means its registration
        /// was edited, the usual way to stage an altitude collision without dropping a new driver.
        /// </summary>
        public static readonly IReadOnlyDictionary<string, string> InboxAltitudes =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["FileInfo"] = "40500",
                ["Wof"] = "40700",
                ["npsvctrig"] = "46000",
                ["luafv"] = "135000",
                ["FileCrypt"] = "141100",
                ["WIMMount"] = "180700",
                ["CldFlt"] = "180451",
                ["wcifs"] = "189900",
                ["storqosflt"] = "244000",
                ["applockerfltr"] = "265000",
                ["WdFilter"] = "328010",
                ["Filetrace"] = "385000",
                ["MsSecFlt"] = "385600",
                ["FsDepends"] = "407000",
                ["bindflt"] = "409800",
            };

        /// <summary>
        /// Resolves a service ImagePath the way the kernel loader does. Empty means the default
        /// %SystemRoot%\System32\drivers\&lt;service&gt;.sys.
        /// </summary>
        public static string? ResolveImagePath(string serviceName, string? imagePath, string systemRoot)
        {
            if (string.IsNullOrWhiteSpace(systemRoot)) return null;
            string root = systemRoot.TrimEnd('\\');
            string p = (imagePath ?? "").Trim().Trim('"');
            if (p.Length == 0)
                return string.IsNullOrWhiteSpace(serviceName) ? null : root + @"\System32\drivers\" + serviceName + ".sys";

            if (p.StartsWith(@"\??\", StringComparison.Ordinal)) p = p.Substring(4);
            if (p.StartsWith(@"\\?\", StringComparison.Ordinal)) p = p.Substring(4);
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) return root + p.Substring(@"\SystemRoot".Length);
            if (p.StartsWith("%SystemRoot%", StringComparison.OrdinalIgnoreCase)) return root + p.Substring("%SystemRoot%".Length);
            if (p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && p[2] == '\\') return p;
            if (p.StartsWith(@"\", StringComparison.Ordinal)) return null; // other NT object paths: not resolvable here
            return root + @"\" + p; // relative paths are relative to %SystemRoot%
        }

        public enum ImageLocation { DriverFolder, DriverStore, ProgramFiles, UserWritable, Other, Unknown }

        public static ImageLocation ClassifyLocation(string? fullPath, string systemRoot)
        {
            if (string.IsNullOrWhiteSpace(fullPath) || string.IsNullOrWhiteSpace(systemRoot)) return ImageLocation.Unknown;
            string p = fullPath!.Replace('/', '\\');
            string root = systemRoot.TrimEnd('\\');
            if (StartsWithDir(p, root + @"\System32\drivers")) return ImageLocation.DriverFolder;
            if (StartsWithDir(p, root + @"\System32\DriverStore\FileRepository")) return ImageLocation.DriverStore;
            if (p.IndexOf(@"\Program Files\", StringComparison.OrdinalIgnoreCase) == 2 ||
                p.IndexOf(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase) == 2)
                return ImageLocation.ProgramFiles;
            if (p.IndexOf(@"\Users\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf(@"\ProgramData\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf(@"\Temp\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                p.IndexOf(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase) >= 0)
                return ImageLocation.UserWritable;
            return ImageLocation.Other;
        }

        private static bool StartsWithDir(string path, string dir) =>
            path.StartsWith(dir + @"\", StringComparison.OrdinalIgnoreCase);

        /// <summary>Normalizes an altitude for comparison ("385000.00" and "385000" are the same altitude).</summary>
        public static string NormalizeAltitude(string? altitude)
        {
            string a = (altitude ?? "").Trim();
            if (a.IndexOf('.') >= 0) a = a.TrimEnd('0').TrimEnd('.');
            return a.TrimStart('0').Length == 0 ? "0" : a.TrimStart('0');
        }

        /// <summary>Configuration findings for the current state. <paramref name="baseline"/> null means first scan.</summary>
        public static List<MinifilterFinding> Assess(IReadOnlyCollection<MinifilterEntry> filters, ISet<string>? baseline, string systemRoot)
        {
            var findings = new List<MinifilterFinding>();

            // Altitude collision: two filters registered at one altitude. Only one of them can load.
            var byAltitude = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            foreach (var f in filters.Where(x => x.Registered))
                foreach (var alt in f.Altitudes.Select(NormalizeAltitude).Distinct(StringComparer.Ordinal))
                {
                    if (!byAltitude.TryGetValue(alt, out var names)) byAltitude[alt] = names = new List<string>();
                    if (!names.Contains(f.Name, StringComparer.OrdinalIgnoreCase)) names.Add(f.Name);
                }
            foreach (var kv in byAltitude.Where(kv => kv.Value.Count > 1))
                foreach (var name in kv.Value)
                    findings.Add(new MinifilterFinding
                    {
                        FilterName = name,
                        Kind = "AltitudeCollision",
                        Confidence = 0.80,
                        Evidence = $"Minifilter '{name}' shares altitude {kv.Key} with {string.Join(", ", kv.Value.Where(n => !n.Equals(name, StringComparison.OrdinalIgnoreCase)))}. " +
                                   "Filter Manager loads only one filter per altitude, so the other is prevented from loading (technique used to stop security products' filters).",
                    });

            foreach (var f in filters)
            {
                if (f.Registered && InboxAltitudes.TryGetValue(f.Name, out var expected) &&
                    f.Altitudes.Count > 0 && f.Altitudes.Any(a => NormalizeAltitude(a) != NormalizeAltitude(expected)))
                    findings.Add(new MinifilterFinding
                    {
                        FilterName = f.Name,
                        Kind = "InboxAltitudeChanged",
                        Confidence = 0.75,
                        Evidence = $"Windows minifilter '{f.Name}' is registered at altitude {string.Join(", ", f.Altitudes)} instead of its default {expected}. " +
                                   "An edited inbox altitude is a way to stage an altitude collision without installing a driver.",
                    });

                if (f.Loaded && !f.Registered)
                    findings.Add(new MinifilterFinding
                    {
                        FilterName = f.Name,
                        Kind = "LoadedWithoutRegistration",
                        Confidence = 0.70,
                        Evidence = $"Minifilter '{f.Name}' is loaded but has no Instances/Altitude registration under its service key. " +
                                   "A filter that removes its own registration after loading hides from registry-based inventories.",
                    });

                if (f.Registered && f.ImagePath != null && !f.ImageExists && f.Loaded)
                    findings.Add(new MinifilterFinding
                    {
                        FilterName = f.Name,
                        Kind = "LoadedImageMissing",
                        Confidence = 0.65,
                        Evidence = $"Minifilter '{f.Name}' is loaded but its image '{f.ImagePath}' does not exist on disk (deleted after load).",
                    });

                if (f.ImageExists && !f.MicrosoftSigned)
                {
                    var location = ClassifyLocation(f.ImagePath, systemRoot);
                    if (!f.ValidlySigned)
                        findings.Add(new MinifilterFinding
                        {
                            FilterName = f.Name,
                            Kind = "UnsignedImage",
                            Confidence = 0.75,
                            Evidence = $"Minifilter '{f.Name}' image '{f.ImagePath}' has no valid signature. 64-bit Windows loads only signed kernel drivers unless test signing or a signing bypass is active.",
                        });
                    else if (location == ImageLocation.UserWritable)
                        findings.Add(new MinifilterFinding
                        {
                            FilterName = f.Name,
                            Kind = "UserWritableImage",
                            Confidence = 0.65,
                            Evidence = $"Minifilter '{f.Name}' loads from a user-writable folder ('{f.ImagePath}'). Drivers are normally installed to System32\\drivers or the DriverStore.",
                        });
                }

                if (baseline != null && !baseline.Contains(f.Name))
                    findings.Add(new MinifilterFinding
                    {
                        FilterName = f.Name,
                        Kind = "NewMinifilter",
                        Confidence = f.MicrosoftSigned ? 0.30 : 0.45,
                        Evidence = $"New minifilter '{f.Name}' appeared (altitude {(f.Altitudes.Count > 0 ? string.Join(", ", f.Altitudes) : "unregistered")}, " +
                                   $"image '{f.ImagePath ?? "unknown"}', {(f.MicrosoftSigned ? "Microsoft-signed" : f.ValidlySigned ? "third-party signed" : "not validly signed")}, {(f.Loaded ? "loaded" : "not loaded yet")}). " +
                                   "Security, backup, VPN and sync software install minifilters; this is an inventory change, not proof of abuse.",
                    });
            }
            return findings;
        }
    }

    /// <summary>
    /// Inventories file-system minifilters every 60 seconds and reports suspicious configuration as Tier2.
    /// See <see cref="MinifilterAssessment"/> for the rules.
    /// </summary>
    public sealed class MinifilterMonitor : BackgroundService
    {
        private readonly DetectionEngine _detectionEngine;
        private readonly ILogger<MinifilterMonitor> _logger;
        private HashSet<string>? _baseline;
        private readonly HashSet<string> _reported = new(StringComparer.OrdinalIgnoreCase);
        private bool _loadedViewWarned;

        public MinifilterMonitor(DetectionEngine detectionEngine, ILogger<MinifilterMonitor> logger)
        {
            _detectionEngine = detectionEngine;
            _logger = logger;
        }

        protected override async Task ExecuteAsync(CancellationToken ct)
        {
            _logger.LogInformation("[MinifilterMonitor] Started - inventorying file-system minifilters");
            while (!ct.IsCancellationRequested)
            {
                try { await ScanAsync(ct); }
                catch (OperationCanceledException) { break; }
                catch (Exception ex) { _logger.LogDebug(ex, "[MinifilterMonitor] Scan failed"); }
                try { await Task.Delay(TimeSpan.FromSeconds(60), ct); }
                catch (OperationCanceledException) { break; }
            }
        }

        private async Task ScanAsync(CancellationToken ct)
        {
            string systemRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var filters = ReadRegistered(systemRoot);
            var loaded = ReadLoaded();
            if (loaded == null)
            {
                if (!_loadedViewWarned) _logger.LogInformation("[MinifilterMonitor] Loaded-filter list unavailable (fltlib needs administrator); registry view only");
                _loadedViewWarned = true;
            }
            else
            {
                foreach (var name in loaded)
                {
                    if (filters.TryGetValue(name, out var e)) e.Loaded = true;
                    else filters[name] = new MinifilterEntry { Name = name, Loaded = true, ImagePath = MinifilterAssessment.ResolveImagePath(name, null, systemRoot) };
                }
            }

            foreach (var e in filters.Values)
            {
                ct.ThrowIfCancellationRequested();
                if (e.ImagePath == null) continue;
                try { e.ImageExists = File.Exists(e.ImagePath); } catch { e.ImageExists = false; }
                if (!e.ImageExists) continue;
                e.MicrosoftSigned = WindowsServicingTrust.IsMicrosoftSigned(e.ImagePath, _logger);
                if (!e.MicrosoftSigned) e.ValidlySigned = SecurityValidation.VerifyAuthenticodeSignature(e.ImagePath, _logger);
            }

            var findings = MinifilterAssessment.Assess(filters.Values.ToList(), _baseline, systemRoot);
            if (_baseline == null)
            {
                _baseline = new HashSet<string>(filters.Keys, StringComparer.OrdinalIgnoreCase);
                _logger.LogInformation("[MinifilterMonitor] Baselined {Count} minifilters ({Loaded} loaded)",
                    filters.Count, filters.Values.Count(f => f.Loaded));
            }
            else
            {
                foreach (var name in filters.Keys) _baseline.Add(name);
            }

            foreach (var f in findings)
            {
                if (!_reported.Add(f.FilterName + "|" + f.Kind)) continue;
                filters.TryGetValue(f.FilterName, out var entry);
                await _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Minifilter: " + f.Kind,
                    Evidence = f.Evidence,
                    Reasoning = "File-system minifilters can hide or alter files and block security products' filters. " +
                                "This is registry and Filter Manager configuration evidence, observed only; Gnyida does not unload kernel filters.",
                    Confidence = f.Confidence,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = "SYSTEM",
                    ProcessId = 0,
                    SignalType = SignalType.SecurityEvasion,
                    Metadata = new Dictionary<string, string>
                    {
                        ["Filter"] = f.FilterName,
                        ["Finding"] = f.Kind,
                        ["Altitudes"] = entry == null ? "" : string.Join(";", entry.Altitudes),
                        ["ImagePath"] = entry?.ImagePath ?? "",
                        ["Loaded"] = (entry?.Loaded ?? false) ? "true" : "false",
                        ["MicrosoftSigned"] = (entry?.MicrosoftSigned ?? false) ? "true" : "false",
                        ["MITRE"] = "T1014 (Rootkit); T1562.001 (Impair Defenses)",
                        ["ObserveOnly"] = "true",
                    }
                });
            }
        }

        private Dictionary<string, MinifilterEntry> ReadRegistered(string systemRoot)
        {
            var result = new Dictionary<string, MinifilterEntry>(StringComparer.OrdinalIgnoreCase);
            using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services == null) return result;
            foreach (var name in services.GetSubKeyNames())
            {
                try
                {
                    using var svc = services.OpenSubKey(name);
                    using var instances = svc?.OpenSubKey("Instances");
                    if (svc == null || instances == null) continue;
                    var entry = new MinifilterEntry
                    {
                        Name = name,
                        Registered = true,
                        ImagePath = MinifilterAssessment.ResolveImagePath(name, svc.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string, systemRoot),
                    };
                    foreach (var inst in instances.GetSubKeyNames())
                    {
                        using var ik = instances.OpenSubKey(inst);
                        if (ik?.GetValue("Altitude") is string alt && alt.Trim().Length > 0) entry.Altitudes.Add(alt.Trim());
                    }
                    // Instances keys without any altitude are not minifilter registrations (e.g. PEAUTH).
                    if (entry.Altitudes.Count == 0) continue;
                    result[name] = entry;
                }
                catch (Exception ex) { _logger.LogDebug(ex, "[MinifilterMonitor] Reading service {Service} failed", name); }
            }
            return result;
        }

        // ---- fltlib: loaded filters

        private const int FilterFullInformation = 0;
        private const int HrNoMoreItems = unchecked((int)0x80070103);

        [DllImport("fltlib.dll")]
        private static extern int FilterFindFirst(int informationClass, IntPtr buffer, uint bufferSize, out uint bytesReturned, out IntPtr filterFind);
        [DllImport("fltlib.dll")]
        private static extern int FilterFindNext(IntPtr filterFind, int informationClass, IntPtr buffer, uint bufferSize, out uint bytesReturned);
        [DllImport("fltlib.dll")]
        private static extern int FilterFindClose(IntPtr filterFind);

        /// <summary>Names of loaded minifilters, or null when the list cannot be read (not elevated).</summary>
        private List<string>? ReadLoaded()
        {
            const uint size = 4096;
            IntPtr buffer = Marshal.AllocHGlobal((int)size);
            IntPtr find = IntPtr.Zero;
            var names = new List<string>();
            try
            {
                int hr = FilterFindFirst(FilterFullInformation, buffer, size, out _, out find);
                if (hr == HrNoMoreItems) return names;
                if (hr < 0) return null;
                while (true)
                {
                    // FILTER_FULL_INFORMATION: NextEntryOffset(4) FrameID(4) NumberOfInstances(4) FilterNameLength(2, bytes) FilterNameBuffer
                    int nameBytes = Marshal.ReadInt16(buffer, 12) & 0xFFFF;
                    if (nameBytes > 0 && nameBytes < size - 14)
                        names.Add(Marshal.PtrToStringUni(IntPtr.Add(buffer, 14), nameBytes / 2));
                    hr = FilterFindNext(find, FilterFullInformation, buffer, size, out _);
                    if (hr == HrNoMoreItems) break;
                    if (hr < 0) break;
                }
                return names;
            }
            catch (DllNotFoundException) { return null; }
            catch (EntryPointNotFoundException) { return null; }
            finally
            {
                if (find != IntPtr.Zero && find != new IntPtr(-1)) FilterFindClose(find);
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
