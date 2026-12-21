using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Gnyida.Core;

// Sample locally exposed pixels without taking screenshots or reading window titles.
internal static class GFocusVisibility
{
    [StructLayout(LayoutKind.Sequential)] private struct Rect { public int Left, Top, Right, Bottom; }
    [StructLayout(LayoutKind.Sequential)] private struct Point { public int X, Y; }
    private delegate bool Visitor(IntPtr window, IntPtr context);
    [DllImport("user32.dll")] private static extern bool EnumWindows(Visitor visitor, IntPtr context);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr window, out Rect bounds);
    [DllImport("user32.dll")] private static extern IntPtr WindowFromPoint(Point point);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromPoint(Point point, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetAncestor(IntPtr window, uint flags);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out int pid);
    [DllImport("dwmapi.dll")] private static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out int value, int size);

    internal static bool Exposed(IntPtr window)
    {
        if (window == IntPtr.Zero || window == GetShellWindow() || !IsWindowVisible(window) || IsIconic(window)
            || DwmGetWindowAttribute(window, 14, out int cloaked, 4) != 0 || cloaked != 0
            || !GetWindowRect(window, out var r)) return false;
        int width = r.Right - r.Left, height = r.Bottom - r.Top;
        if (width <= 0 || height <= 0) return false;
        for (int x = 1; x <= 9; x += 2)
        for (int y = 1; y <= 9; y += 2)
        {
            var point = new Point { X = r.Left + width * x / 10, Y = r.Top + height * y / 10 };
            if (MonitorFromPoint(point, 0) != IntPtr.Zero && GetAncestor(WindowFromPoint(point), 2) == window)
                return true;
        }
        return false;
    }

    internal static HashSet<int> VisibleProcesses()
    {
        var visible = new HashSet<int>();
        EnumWindows((window, _) =>
        {
            GetWindowThreadProcessId(window, out int pid);
            if (pid > 0 && !visible.Contains(pid) && Exposed(window)) visible.Add(pid);
            return true;
        }, IntPtr.Zero);
        return visible;
    }
}
