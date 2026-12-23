using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Gnyida.Core;

/// <summary>Parsed allowlist. Keywords cover Gnyida's own images, DHCP and the configured DNS servers.</summary>
internal sealed class GFocusAllowed
{
    internal static readonly GFocusAllowed None = new(false, false, false, Array.Empty<string>());
    internal GFocusAllowed(bool gnyida, bool dhcp, bool dns, string[] images, bool ipv6 = false, bool ncsi = false, bool store = false)
    {
        Gnyida = gnyida; Dhcp = dhcp; Dns = dns; Images = images; Ipv6 = ipv6; Ncsi = ncsi; Store = store;
    }
    /// <summary>ICMPv6 neighbor discovery and router advertisements; IPv6 does not work without them.</summary>
    internal bool Ipv6 { get; }
    internal bool Gnyida { get; }
    internal bool Dhcp { get; }
    internal bool Store { get; }
    internal bool Ncsi { get; }
    internal bool Dns { get; }
    internal string[] Images { get; }
}

/// <summary>
/// The only GFocus exceptions. Everything not listed is blocked in and out (except loopback and
/// what GFocus learns from visible windows). One entry per line, '#' starts a comment:
/// <c>gnyida</c>, <c>dhcp</c>, <c>dns</c>, or a full path to an .exe. The file lives in the protected
/// %ProgramData%\Gnyida directory, so only administrators can change it. A file with an untrusted
/// owner or ACL is ignored (fail closed). Reread only when its timestamp changes.
/// </summary>
public sealed class GFocusAllowlist
{
    internal const int MaxEntries = 256;
    internal const string Template =
        "# GFocus allowlist. Everything else is blocked, inbound and outbound.\r\n" +
        "# One entry per line. Remove a line to block it too.\r\n" +
        "#   gnyida  Gnyida's own service and agent\r\n" +
        "#   dhcp    automatic IP address from the router\r\n" +
        "#   dns     name lookups to the DNS servers of active adapters\r\n" +
        "#   store   Microsoft Store and licensing (outbound TCP 443)\r\n" +
        "#   ncsi    Windows internet connectivity check (outbound HTTP)\r\n" +
        "#   ipv6    IPv6 neighbor discovery (ICMPv6); IPv6 does not work without it\r\n" +
        "#   a full path to a program, for example C:\\Program Files\\Mozilla Firefox\\firefox.exe\r\n" +
        "# Only list programs in folders that standard users cannot write to. A program in a\r\n" +
        "# user-writable folder can be replaced, and the replacement gets the same access.\r\n" +
        "# Changes apply a few seconds after saving.\r\n" +
        "gnyida\r\n" +
        "dhcp\r\n" +
        "dns\r\nncsi\r\nstore\r\n" +
        "# GitHub CLI (machine-wide install)\r\n" +
        "C:\\Program Files\\GitHub CLI\\gh.exe\r\n" +
        "# Git for Windows (machine-wide install). git.exe does not connect itself; these helpers do:\r\n" +
        "# HTTPS remotes (ucrt64 in current releases, mingw64 in older ones) and SSH remotes.\r\n" +
        "C:\\Program Files\\Git\\ucrt64\\libexec\\git-core\\git-remote-https.exe\r\n" +
        "C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git-remote-https.exe\r\n" +
        "C:\\Program Files\\Git\\usr\\bin\\ssh.exe\r\n" +
        "# Chocolatey (default install; the installer limits the folder to Administrators)\r\n" +
        "C:\\ProgramData\\chocolatey\\choco.exe\r\n";

    private readonly string _path;
    private DateTime _stamp = DateTime.MinValue;
    private GFocusAllowed _current = GFocusAllowed.None;

    public GFocusAllowlist(string? path = null) => _path = path ?? DefaultPath;

    public static string DefaultPath => Path.Combine(ProgramDataGuard.GnyidaRoot, "gfocus-allow.txt");

    internal const int MaxFileBytes = 64 * 1024;

    /// <summary>Protect the directory and create the default file if it is missing.</summary>
    internal void EnsureFile()
    {
        ProgramDataGuard.EnsureProtectedDirectory(Path.GetDirectoryName(_path)!, interactiveReadExecute: true);
        if (!File.Exists(_path)) Write(Template);
        else Protect(_path);
    }

    /// <summary>The file as saved, for the dashboard editor. Null when it cannot be read or is untrusted.</summary>
    internal string? ReadText()
    {
        try
        {
            if (!ProgramDataGuard.IsTrustedFile(_path) || new FileInfo(_path).Length > MaxFileBytes) return null;
            return File.ReadAllText(_path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine("GFocus allowlist read: " + ex.Message);
            return null;
        }
    }

    /// <summary>
    /// Service only (SYSTEM), after an elevated dashboard approval. Atomic replace; afterwards only
    /// SYSTEM can write the file, so editing goes through the dashboard.
    /// </summary>
    internal void Write(string text)
    {
        if (text.Length > MaxFileBytes) throw new ArgumentException("The allowlist is too large.");
        if (text.IndexOf('\0') >= 0) throw new ArgumentException("The allowlist contains invalid characters.");
        var temp = _path + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
        try
        {
            File.WriteAllText(temp, text.Replace("\r\n", "\n").Replace("\n", "\r\n"));
            Protect(temp);
            if (File.Exists(_path)) File.Replace(temp, _path, null);
            else File.Move(temp, _path);
            Protect(_path);
        }
        finally
        {
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    // Owner SYSTEM; SYSTEM full control; Administrators and interactive users read only.
    private static void Protect(string path)
    {
        var system = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.LocalSystemSid, null);
        var admins = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.BuiltinAdministratorsSid, null);
        var interactive = new System.Security.Principal.SecurityIdentifier(System.Security.Principal.WellKnownSidType.InteractiveSid, null);
        var security = new System.Security.AccessControl.FileSecurity();
        security.SetOwner(system);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(system,
            System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
        foreach (var reader in new[] { admins, interactive })
            security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(reader,
                System.Security.AccessControl.FileSystemRights.Read, System.Security.AccessControl.AccessControlType.Allow));
        File.SetAccessControl(path, security);
    }

    /// <summary>Never throws; a missing, unreadable or untrusted file allows nothing.</summary>
    internal GFocusAllowed Current()
    {
        try
        {
            if (!File.Exists(_path))
            {
                _stamp = DateTime.MinValue;
                return _current = GFocusAllowed.None;
            }
            var stamp = File.GetLastWriteTimeUtc(_path);
            if (stamp == _stamp) return _current;
            _stamp = stamp;
            _current = ProgramDataGuard.IsTrustedFile(_path) ? Parse(File.ReadAllLines(_path)) : GFocusAllowed.None;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            System.Diagnostics.Debug.WriteLine("GFocus allowlist: " + ex.Message);
            _stamp = DateTime.MinValue;
            _current = GFocusAllowed.None;
        }
        return _current;
    }

    /// <summary>Keywords plus absolute local .exe paths; drops comments, blanks, duplicates and anything else.</summary>
    internal static GFocusAllowed Parse(IEnumerable<string> lines)
    {
        bool gnyida = false, dhcp = false, dns = false, ipv6 = false, ncsi = false, store = false;
        var images = new List<string>();
        foreach (var raw in lines)
        {
            var line = raw.Trim().Trim('"');
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal) || line.Length > 1024) continue;
            switch (line.ToLowerInvariant())
            {
                case "gnyida": gnyida = true; continue;
                case "dhcp": dhcp = true; continue;
                case "dns": dns = true; continue;
                case "store": store = true; continue;
                case "ncsi": ncsi = true; continue;
                case "ipv6": ipv6 = true; continue;
            }
            if (images.Count >= MaxEntries) continue;
            if (line.Length < 4 || !char.IsLetter(line[0]) || line[1] != ':' || line[2] != '\\') continue;
            if (!line.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || line.IndexOfAny(Path.GetInvalidPathChars()) >= 0) continue;
            string full;
            try { full = Path.GetFullPath(line); }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { continue; }
            if (!string.Equals(full, line, StringComparison.OrdinalIgnoreCase)) continue; // no ".." tricks
            if (!images.Contains(full, StringComparer.OrdinalIgnoreCase)) images.Add(full);
        }
        return new GFocusAllowed(gnyida, dhcp, dns, images.ToArray(), ipv6, ncsi, store);
    }
}
