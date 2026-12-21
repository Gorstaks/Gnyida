using System;
using System.Collections.Generic;
using System.Linq;

namespace Gnyida.Core;

/// <summary>Short-lived playback permissions. Never extend the general learning timer.</summary>
public sealed class GFocusMedia
{
    private readonly Dictionary<(int Pid, long Born, string Image), TimeSpan> _clicks = new();

    public static bool IsMediaControl(bool image, bool button, string? name, double width, double height)
    {
        if (image && width >= 100 && height >= 60) return true;
        if (!button || width <= 0 || height <= 0 || string.IsNullOrWhiteSpace(name)) return false;
        var label = name!.Trim().ToLowerInvariant();
        return label.StartsWith("play video,", StringComparison.Ordinal)
            || label.StartsWith("play video:", StringComparison.Ordinal)
            || label is "play" or "play video" or "play media" or "play embedded video" or "play audio"
            or "play movie" or "start playback" or "resume playback" or "open video" or "play clip"
            or "open image" or "view image" or "reproducir" or "wiedergabe" or "lecture" or "riproduci"
            or "reproduzir" or "reproducir vídeo" or "reproducir video" or "reproduciraj" or "reproduciraj video";
    }

    internal void Click(FocusLearning sessions, int pid, long born, string path, TimeSpan now)
    {
        if (!sessions.Seen(pid, born, path)) return;
        foreach (var old in _clicks.Where(p => p.Value <= now).Select(p => p.Key).ToArray()) _clicks.Remove(old);
        _clicks[(pid, born, path)] = now + TimeSpan.FromSeconds(30);
    }

    internal void Prune(Func<int, long, string, bool> alive, TimeSpan now)
    {
        foreach (var old in _clicks.Where(p => p.Value <= now || !alive(p.Key.Pid, p.Key.Born, p.Key.Image))
            .Select(p => p.Key).ToArray()) _clicks.Remove(old);
    }

    internal bool Learning(int pid, long born, string path, TimeSpan at) =>
        _clicks.TryGetValue((pid, born, path), out var end) && at < end && at >= end - TimeSpan.FromSeconds(30);

    internal static IEnumerable<FocusRule> Playback(string path, string sid)
    {
        foreach (bool v6 in new[] { false, true })
        foreach (byte protocol in new byte[] { 6, 17 })
            yield return new FocusRule { Image = path, Sid = sid, V6 = v6, Protocol = protocol, Remote = 443 };
    }
}
