using System;
using System.Drawing;
using System.Windows.Forms;

namespace GnyidaUI
{
    // Dark palette mirrored from DriversGet (TrimKit-inspired), so the Gnyida UI
    // matches the house look. Hand-drawn WinForms surface, 60fps animation.
    public static class Theme
    {
        // DriversGet's exact Stage palette (blue gradient scheme, not neutral gray).
        public static readonly Color Background   = FromHex("#0D1122");  // BgTop
        public static readonly Color BackgroundLo = FromHex("#171C38");  // BgBottom
        public static readonly Color Sidebar      = FromHex("#0B0F1E");  // slightly darker than BgTop
        public static readonly Color Panel        = FromHex("#1B2142");  // CardColor
        public static readonly Color Card         = FromHex("#1B2142");  // CardColor
        public static readonly Color CardHot      = FromHex("#252C54");  // CardHot (hover)
        public static readonly Color CardBorder   = FromHex("#2C345F");  // Edge
        public static readonly Color Text         = FromHex("#A3ACD0");  // Muted
        public static readonly Color TextBright    = FromHex("#FFFFFF");  // Ink
        public static readonly Color TextMuted     = FromHex("#A3ACD0");  // Muted
        public static readonly Color TextDim       = FromHex("#6E769E");  // Dim
        public static readonly Color Accent       = FromHex("#6C7BFF");  // Accent1 (indigo)
        public static readonly Color Accent2      = FromHex("#2DD4F0");  // Accent2 (cyan)
        public static readonly Color Green        = FromHex("#3DDC97");  // Good
        public static readonly Color Amber        = FromHex("#FFB547");  // Warn
        public static readonly Color Danger       = FromHex("#FF6B6B");  // Bad

        public static readonly string FontFamily = PickFont();

        public static Font Font(float size) { return new Font(FontFamily, size, FontStyle.Regular, GraphicsUnit.Point); }
        public static Font Font(float size, FontStyle style) { return new Font(FontFamily, size, style, GraphicsUnit.Point); }

        public static Color FromHex(string hex)
        {
            hex = hex.TrimStart('#');
            return Color.FromArgb(
                Convert.ToInt32(hex.Substring(0, 2), 16),
                Convert.ToInt32(hex.Substring(2, 2), 16),
                Convert.ToInt32(hex.Substring(4, 2), 16));
        }

        public static Color Mix(Color a, Color b, float t)
        {
            t = t < 0 ? 0 : t > 1 ? 1 : t;
            return Color.FromArgb(
                (int)(a.R + (b.R - a.R) * t),
                (int)(a.G + (b.G - a.G) * t),
                (int)(a.B + (b.B - a.B) * t));
        }

        private static string PickFont()
        {
            foreach (string c in new[] { "Segoe UI Variable Display", "Segoe UI Variable", "Segoe UI" })
                if (FontInstalled(c)) return c;
            return "Segoe UI";
        }

        private static bool FontInstalled(string name)
        {
            try { using (var f = new Font(name, 10f)) return string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase); }
            catch { return false; }
        }
    }
}
