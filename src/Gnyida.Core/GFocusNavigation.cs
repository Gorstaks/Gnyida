using System;
using System.Security.Cryptography;
using System.Text;

namespace Gnyida.Core;

/// <summary>Short-lived fingerprints for the current foreground window. Never persist URLs.</summary>
public sealed class GFocusNavigation
{
    public static bool IsBrowser(string name) =>
        name.ToLowerInvariant() is "chrome" or "firefox" or "msedge" or "brave" or "opera"
            or "vivaldi" or "librewolf" or "waterfox" or "chromium" or "gbrowser" or "ceprkac" or "msedgewebview2";

    private IntPtr _window;
    private string? _previous;
    private TimeSpan? _gesture;

    public bool Observe(IntPtr window, string? visibleAddress, bool gesture, TimeSpan now)
    {
        if (window != _window || window == IntPtr.Zero)
        {
            _window = window;
            _previous = null;
            _gesture = null;
        }
        if (window == IntPtr.Zero) return false;
        if (gesture) _gesture = now;
        if (string.IsNullOrWhiteSpace(visibleAddress) || visibleAddress!.Length > 8192) return false;
        var address = visibleAddress.Trim();
        if (!address.Contains("://")) address = "https://" + address;
        if (!Uri.TryCreate(address, UriKind.Absolute, out var url) || (url.Scheme != "https" && url.Scheme != "http")
            || url.UserInfo.Length != 0 || url.Host.Length == 0) return false;
        using var sha = SHA256.Create();
        var key = Convert.ToBase64String(sha.ComputeHash(Encoding.UTF8.GetBytes(url.GetLeftPart(UriPartial.Query))));
        bool changed = _previous != null && _previous != key;
        _previous = key;
        if (!changed || !_gesture.HasValue) return false;
        var elapsed = now - _gesture.Value;
        _gesture = null;
        return elapsed >= TimeSpan.Zero && elapsed < TimeSpan.FromSeconds(2);
    }
}
