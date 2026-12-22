using System;
using System.Runtime.InteropServices;

namespace Gnyida.Core;

// Sample locally exposed pixels without taking screenshots or reading window titles.
internal static class GFocusVisibility
{
    [StructLayout(LayoutKind.Sequential)] private struct Rect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Rect bounds);
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromPoint(Point point, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("dwmapi.dll")] private static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);

    private static readonly int[] Samples = { 50, 10, 90, 30, 70, 2, 98 };

    internal static bool Exposed(IntPtr window)
    {
        if (window == IntPtr.Zero || window == GetShellWindow() || !IsWindowVisible(window) || IsIconic(window)
            || DwmGetWindowAttribute(window, 14, out int cloaked, 4) != 0 || cloaked != 0
            || !GetWindowRect(window, out var r)) return false;
        int width = r.Right - r.Left, height = r.Bottom - r.Top;
        if (width <= 0 || height <= 0) return false;
        // Also sample near the edges when another window covers the central grid.
        foreach (int x in Samples)
        foreach (int y in Samples)
        {
            var point = new Point { X = r.Left + width * x / 100, Y = r.Top + height * y / 100 };
            if (MonitorFromPoint(point, 0) != IntPtr.Zero && GetAncestor(WindowFromPoint(point), 2) == window)
                return true;
        }
        return false;
    }

}
