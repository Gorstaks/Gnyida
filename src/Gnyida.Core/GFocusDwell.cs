using System;

namespace Gnyida.Core;

/// <summary>Require repeated exposed samples of one window with a stable process identity.</summary>
internal sealed class GFocusDwell
{
    private (IntPtr Window, int Pid, long Born, string Image, long Epoch)? _identity;
    private TimeSpan _since, _last;

    internal void Reset() => _identity = null;

    internal bool Ready(IntPtr window, int pid, long born, string path, long epoch, bool exposed, TimeSpan now, bool foreground = false)
    {
        if (!exposed || window == IntPtr.Zero || pid <= 0 || born <= 0 || string.IsNullOrWhiteSpace(path))
        {
            Reset();
            return false;
        }
        var key = (window, pid, born, path, epoch);
        if (!_identity.HasValue || _identity.Value != key || now < _last || now - _last > TimeSpan.FromSeconds(2))
        {
            _identity = key;
            _since = now;
        }
        _last = now;
        return foreground || now - _since >= TimeSpan.FromSeconds(3);
    }
}
