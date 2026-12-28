using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Windows.Forms;

namespace GnyidaUI
{
    // One custom-painted, 60fps-animated surface (DriversGet Stage.cs pattern):
    // gradient backdrop, a pulsing radar sweep for "protection active", and a
    // list of recent module detections that fade/slide in as they arrive.
    internal sealed class Stage : Control
    {
        private readonly Timer _timer = new Timer { Interval = 16 };
        private readonly Stopwatch _clock = Stopwatch.StartNew();
        private double _last;

        private float _sweep;          // rotating radar angle
        private float _pulse;          // header status pulse 0..1..0
        private float _headerFade;     // intro fade-in

        private sealed class Item
        {
            public DetectionRow Row;
            public float Anim;         // 0 -> 1 slide/fade in
            public string Key;
        }
        private readonly List<Item> _items = new List<Item>();
        private DateTime _lastSeenTime = DateTime.MinValue;
        private int _ejectedTotal;

        // ---- buttons ----
        private sealed class Btn
        {
            public string Id;
            public string Label;
            public string Group;
            public RectangleF Rect;
            public Action Click;
        }
        private readonly List<Btn> _btns = new List<Btn>();
        private readonly Dictionary<string, float> _hover = new Dictionary<string, float>();
        private float _mx, _my;
        private bool _paused;
        private string _toast = "";
        private float _toastFade;

        public Stage()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            DoubleBuffered = true;
            _headerFade = 0;
            _timer.Tick += delegate { Tick(); };
            _timer.Start();
            BuildButtons();
            PullFeed();
        }

        private void BuildButtons()
        {
            // LIVE VIEW - fully local, always work.
            Add("Scan Now", "live", ScanNow);                 // in-process memory scan
            Add("Pause", "live", TogglePause);
            Add("Clear", "live", ClearList);

            // TOOLS - local actions that don't need the Agent's privileged API.
            Add("Open Log Folder", "tools", delegate { OpenFolder(@"C:\ProgramData\Gnyida"); });
            Add("Quarantine Folder", "tools", delegate { OpenFolder(@"C:\ProgramData\Gnyida\Quarantine"); });
            Add("Windows Security", "tools", OpenWindowsSecurity);
            Add("Task Manager", "tools", delegate { Launch("taskmgr.exe", ""); });
        }

        private void OpenWindowsSecurity()
        {
            try { Process.Start(new ProcessStartInfo("windowsdefender:") { UseShellExecute = true }); ShowToast("Opening Windows Security"); }
            catch (Exception ex) { ShowToast("Could not open: " + Short(ex)); }
        }


        private void Launch(string exe, string args)
        {
            try { Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = true }); ShowToast("Launched " + exe); }
            catch (Exception ex) { ShowToast("Could not launch " + exe + ": " + Short(ex)); }
        }

        private void Add(string label, string group, Action click)
        {
            _btns.Add(new Btn { Id = group + ":" + label, Label = label, Group = group, Click = click });
        }

        // ---- generic Agent-API button helpers (run off the UI thread) ----
        private void OpenFolder(string path)
        {
            try { Process.Start("explorer.exe", "\"" + path + "\""); ShowToast("Opened " + path); }
            catch (Exception ex) { ShowToast("Could not open: " + ex.Message); }
        }

        private void RunBg(Func<string> work)
        {
            var t = new System.Threading.Thread(delegate ()
            {
                string msg = work();
                try { BeginInvoke((Action)delegate { ShowToast(msg); }); } catch { }
            });
            t.IsBackground = true;
            t.Start();
        }

        private static string Short(Exception ex)
        {
            string m = ex.Message;
            return m.Length > 40 ? m.Substring(0, 40) : m;
        }

        private void ScanNow()
        {
            ShowToast("Scanning memory...");
            // run off the UI thread so the window keeps animating
            var t = new System.Threading.Thread(delegate ()
            {
                MemScan.Result r;
                try { r = MemScan.Run(); }
                catch (Exception ex) { BeginInvoke((Action)delegate { ShowToast("Scan error: " + ex.Message); }); return; }
                string msg = r.Hits.Count == 0
                    ? "Clean: no manually-mapped code in " + r.Scanned + " processes (" + r.Blocked + " unreadable)."
                    : r.Hits.Count + " suspicious region(s) found in " + r.Scanned + " processes.";
                BeginInvoke((Action)delegate { ShowToast(msg); });
            });
            t.IsBackground = true;
            t.Start();
        }

        private void TogglePause()
        {
            _paused = !_paused;
            foreach (var b in _btns) if (b.Id == "pause") b.Label = _paused ? "Resume" : "Pause";
            ShowToast(_paused ? "Live feed paused." : "Live feed resumed.");
        }

        private void ClearList()
        {
            _items.Clear();
            ShowToast("List cleared.");
        }



        private void ShowToast(string msg)
        {
            _toast = msg;
            _toastFade = 1f;
            Invalidate();
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _timer.Dispose();
            base.Dispose(disposing);
        }

        private int _pollAccum;
        private void Tick()
        {
            double now = _clock.Elapsed.TotalSeconds;
            float dt = (float)(now - _last);
            if (dt > 0.1f) dt = 0.1f;
            _last = now;

            // The radar sweep and status pulse are ALWAYS live, so always advance + repaint.
            // (Conditional invalidation froze the sweep between events, which read as a twitch.)
            _sweep = (_sweep + dt * 70f) % 360f;
            _pulse = 0.5f + 0.5f * (float)Math.Sin(now * 2.2);
            _headerFade = Toward(_headerFade, 1f, dt * 2f);

            foreach (var it in _items)
                if (it.Anim < 1f) it.Anim = Toward(it.Anim, 1f, dt * 4f);

            foreach (var b in _btns)
            {
                float target = b.Rect.Contains(_mx, _my) ? 1f : 0f;
                float hv; _hover.TryGetValue(b.Id, out hv);
                if (hv != target) _hover[b.Id] = Toward(hv, target, dt * 12f);
            }

            if (_toastFade > 0f) _toastFade = Toward(_toastFade, 0f, dt * 0.25f);

            // poll the feed ~4x/sec unless paused
            _pollAccum++;
            if (_pollAccum >= 15) { _pollAccum = 0; if (!_paused) PullFeed(); }

            Invalidate();
        }

        private void PullFeed()
        {
            var rows = EventFeed.Recent(40);
            // merge: add new rows (by time+rule+process+module) at the top
            foreach (var r in rows)
            {
                string key = r.Time.Ticks + "|" + r.Rule + "|" + r.Process + "|" + r.Module;
                bool exists = false;
                foreach (var it in _items) if (it.Key == key) { exists = true; break; }
                if (!exists)
                {
                    _items.Insert(0, new Item { Row = r, Anim = 0f, Key = key });
                    if (r.Sev == Severity.Ejected) _ejectedTotal++;
                }
            }
            while (_items.Count > 40) _items.RemoveAt(_items.Count - 1);
        }

        private static float Toward(float v, float target, float step)
        {
            if (v < target) { v += step; if (v > target) v = target; }
            else if (v > target) { v -= step; if (v < target) v = target; }
            return v;
        }

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            _mx = e.X; _my = e.Y;
            bool hot = false;
            foreach (var b in _btns) if (b.Rect.Contains(_mx, _my)) { hot = true; break; }
            Cursor = hot ? Cursors.Hand : Cursors.Default;
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            _mx = -1; _my = -1;
            Cursor = Cursors.Default;
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            base.OnMouseUp(e);
            foreach (var b in _btns)
                if (b.Rect.Contains(e.X, e.Y)) { if (b.Click != null) b.Click(); Invalidate(); return; }
        }

        private const int SidebarW = 220;
        private static readonly string[] GroupOrder = { "live", "tools" };
        private static readonly Dictionary<string, string> GroupTitle = new Dictionary<string, string>
        {
            { "live", "LIVE VIEW" }, { "tools", "LOCAL TOOLS" }
        };
        private float _scroll;      // sidebar scroll offset
        private float _sidebarContentH;

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            int w = Width, h = Height;

            // DriversGet's blue vertical gradient backdrop (BgTop -> BgBottom, 90deg) + drifting orbs.
            using (var bg = new LinearGradientBrush(new Rectangle(0, 0, w, h + 1), Theme.Background, Theme.BackgroundLo, 90f))
                g.FillRectangle(bg, 0, 0, w + 1, h + 1);
            DrawOrbs(g, w, h);

            DrawSidebar(g, h);
            DrawHeader(g, w);
            DrawList(g, w, h);
            DrawToast(g, w, h);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            if (_mx >= 0 && _mx <= SidebarW)
            {
                _scroll -= e.Delta * 0.5f;
                float max = Math.Max(0, _sidebarContentH - Height + 20);
                if (_scroll < 0) _scroll = 0;
                if (_scroll > max) _scroll = max;
                Invalidate();
            }
        }

        private void DrawSidebar(Graphics g, int h)
        {
            using (var panel = new SolidBrush(Theme.Sidebar))
                g.FillRectangle(panel, 0, 0, SidebarW, h);
            using (var pen = new Pen(Theme.CardBorder))
                g.DrawLine(pen, SidebarW, 0, SidebarW, h);

            float bw = SidebarW - 24, bh = 30, y = 18 - _scroll;
            string lastGroup = null;
            using (var gf = Theme.Font(8.5f, FontStyle.Bold))
            using (var bf = Theme.Font(9.5f, FontStyle.Bold))
            {
                foreach (var grp in GroupOrder)
                {
                    foreach (var b in _btns)
                    {
                        if (b.Group != grp) continue;
                        if (b.Group != lastGroup)
                        {
                            lastGroup = b.Group;
                            y += 10;
                            using (var hb = new SolidBrush(Theme.TextDim))
                                g.DrawString(GroupTitle[grp], gf, hb, 14, y);
                            y += 20;
                        }
                        b.Rect = new RectangleF(12, y, bw, bh);
                        float hv; _hover.TryGetValue(b.Id, out hv);
                        bool primary = b.Label == "Scan Now" || b.Label == "Full Scan";

                        bool visible = y + bh > 0 && y < h;
                        if (visible)
                        {
                            Color fill = primary
                                ? Theme.Mix(Theme.Accent, Theme.TextBright, hv * 0.12f)
                                : Theme.Mix(Theme.Card, Theme.Panel, 0.4f + hv * 0.6f);
                            using (var br = new SolidBrush(fill))
                            using (var path = Rounded(b.Rect, 7))
                                g.FillPath(br, path);
                            using (var pen = new Pen(Theme.Mix(Theme.CardBorder, Theme.Accent, hv), 1f))
                            using (var path = Rounded(b.Rect, 7))
                                g.DrawPath(pen, path);
                            Color txt = primary ? Theme.Background : Theme.Mix(Theme.Text, Theme.TextBright, hv);
                            using (var tb = new SolidBrush(txt))
                                g.DrawString(b.Label, bf, tb, b.Rect.X + 12, b.Rect.Y + 7);
                        }
                        y += bh + 6;
                    }
                }
            }
            _sidebarContentH = y + _scroll + 20;
        }

        // Two soft glowing orbs drifting in the backdrop (DriversGet depth effect).
        private void DrawOrbs(Graphics g, int w, int h)
        {
            double t = _clock.Elapsed.TotalSeconds;
            Orb(g, (float)(w * 0.85 + Math.Sin(t * 0.25) * 60), (float)(h * 0.15 + Math.Cos(t * 0.21) * 40), 360, Theme.Accent, 0.20f);
            Orb(g, (float)(w * 0.10 + Math.Cos(t * 0.19) * 50), (float)(h * 0.95 + Math.Sin(t * 0.23) * 40), 420, Theme.Accent2, 0.12f);
        }

        private static void Orb(Graphics g, float cx, float cy, float r, Color color, float strength)
        {
            using (var path = new GraphicsPath())
            {
                path.AddEllipse(cx - r, cy - r, r * 2, r * 2);
                using (var pgb = new PathGradientBrush(path))
                {
                    pgb.CenterColor = Color.FromArgb((int)(255 * strength), color);
                    pgb.SurroundColors = new[] { Color.FromArgb(0, color) };
                    g.FillPath(pgb, path);
                }
            }
        }

        private void DrawToast(Graphics g, int w, int h)
        {
            if (_toastFade <= 0f || _toast.Length == 0) return;
            int a = (int)(255 * Math.Min(1f, _toastFade * 1.5f));
            using (var f = Theme.Font(10))
            {
                var sz = g.MeasureString(_toast, f);
                float pad = 14, tw = sz.Width + pad * 2, th = sz.Height + 12;
                var r = new RectangleF((w - tw) / 2, h - th - 18, tw, th);
                using (var br = new SolidBrush(Color.FromArgb((int)(a * 0.92f), Theme.Panel)))
                using (var path = Rounded(r, 10))
                    g.FillPath(br, path);
                using (var pen = new Pen(Color.FromArgb((int)(a * 0.5f), Theme.Accent), 1f))
                using (var path = Rounded(r, 10))
                    g.DrawPath(pen, path);
                using (var tb = new SolidBrush(Color.FromArgb(a, Theme.TextBright)))
                    g.DrawString(_toast, f, tb, r.X + pad, r.Y + 6);
            }
        }

        private void DrawHeader(Graphics g, int w)
        {
            int hf = (int)(255 * _headerFade);
            float cx = SidebarW + 46, cy = 72, rad = 34;

            // radar rings
            for (int i = 1; i <= 3; i++)
            {
                using (var pen = new Pen(Color.FromArgb((int)(40 * _headerFade), Theme.Accent), 1.5f))
                    g.DrawEllipse(pen, cx - rad * i / 3f, cy - rad * i / 3f, rad * 2 * i / 3f, rad * 2 * i / 3f);
            }
            // rotating sweep wedge
            using (var path = new GraphicsPath())
            {
                path.AddPie(cx - rad, cy - rad, rad * 2, rad * 2, _sweep, 55f);
                using (var grad = new PathGradientBrush(path))
                {
                    grad.CenterColor = Color.FromArgb((int)(150 * _headerFade), Theme.Accent);
                    grad.SurroundColors = new[] { Color.FromArgb(0, Theme.Accent) };
                    g.FillPath(grad, path);
                }
            }
            // center pulse dot (green = protecting)
            float dot = 5 + 3 * _pulse;
            using (var b = new SolidBrush(Color.FromArgb(hf, Theme.Green)))
                g.FillEllipse(b, cx - dot, cy - dot, dot * 2, dot * 2);

            // title + status
            bool running = EventFeed.ServiceEventsExist;
            using (var tb = new SolidBrush(Color.FromArgb(hf, Theme.TextBright)))
            using (var sb = new SolidBrush(Color.FromArgb(hf, running ? Theme.Green : Theme.Amber)))
            using (var mb = new SolidBrush(Color.FromArgb(hf, Theme.TextMuted)))
            using (var title = Theme.Font(22, FontStyle.Bold))
            using (var sub = Theme.Font(10.5f))
            using (var small = Theme.Font(9.5f))
            {
                g.DrawString("Gnyida", title, tb, SidebarW + 96, 46);
                g.DrawString(running ? "Protection active - DLL ejection armed" : "Service not detected",
                    sub, sb, SidebarW + 98, 80);
                g.DrawString("Modules ejected this session: " + _ejectedTotal, small, mb, SidebarW + 98, 100);
            }

            // divider
            using (var pen = new Pen(Color.FromArgb((int)(60 * _headerFade), Theme.CardBorder)))
                g.DrawLine(pen, SidebarW + 24, 134, w - 24, 134);
        }

        private void DrawList(Graphics g, int w, int h)
        {
            float y = 150;
            float rowH = 58;
            using (var head = Theme.Font(10, FontStyle.Bold))
            using (var hb = new SolidBrush(Theme.TextMuted))
                g.DrawString("RECENT MODULE ACTIVITY", head, hb, SidebarW + 24, y - 2);
            y += 26;

            if (_items.Count == 0)
            {
                using (var f = Theme.Font(11))
                using (var b = new SolidBrush(Theme.TextDim))
                    g.DrawString("No module detections yet. Nothing hostile is loaded.", f, b, SidebarW + 24, y + 8);
                return;
            }

            foreach (var it in _items)
            {
                if (y > h - 10) break;
                DrawRow(g, it, w, y, rowH);
                y += rowH + 8;
            }
        }

        private void DrawRow(Graphics g, Item it, int w, float y, float rowH)
        {
            float a = it.Anim;
            float slide = (1 - a) * 18;   // slide-in only; cards stay crisp at full opacity
            var r = new RectangleF(SidebarW + 24 + slide, y, w - SidebarW - 48, rowH);

            Color accent =
                it.Row.Sev == Severity.Ejected ? Theme.Green :
                it.Row.Sev == Severity.Hostile ? Theme.Danger :
                it.Row.Sev == Severity.Review ? Theme.Amber : Theme.Accent;

            // Solid card on the flat backdrop - crisp, not washed. Alpha drives only the quick
            // fade-in (which completes in ~0.25s), so settled rows render at full opacity.
            using (var card = new SolidBrush(Theme.Card))
            using (var path = Rounded(r, 10))
                g.FillPath(card, path);
            using (var border = new Pen(Theme.CardBorder, 1f))
            using (var path = Rounded(r, 10))
                g.DrawPath(border, path);

            // left severity bar (full-strength accent = the pop DriversGet has)
            using (var bar = new SolidBrush(accent))
            using (var barPath = Rounded(new RectangleF(r.X, r.Y, 4, r.Height), 2))
                g.FillPath(bar, barPath);

            using (var ruleF = Theme.Font(11, FontStyle.Bold))
            using (var metaF = Theme.Font(9.5f))
            using (var rb = new SolidBrush(Theme.TextBright))
            using (var mb = new SolidBrush(Theme.TextMuted))
            using (var ab = new SolidBrush(accent))
            {
                g.DrawString(it.Row.Rule, ruleF, rb, r.X + 16, r.Y + 8);
                string meta = it.Row.Process;
                if (it.Row.Module.Length > 0) meta += "  -  " + it.Row.Module;
                g.DrawString(meta, metaF, mb, r.X + 16, r.Y + 30);

                string tag =
                    it.Row.Sev == Severity.Ejected ? (it.Row.Quarantined ? "EJECTED + QUARANTINED" : "EJECTED") :
                    it.Row.Sev == Severity.Hostile ? "HOSTILE" :
                    it.Row.Sev == Severity.Review ? "REVIEW" : "INFO";
                using (var tagF = Theme.Font(8.5f, FontStyle.Bold))
                {
                    var sz = g.MeasureString(tag, tagF);
                    g.DrawString(tag, tagF, ab, r.Right - sz.Width - 14, r.Y + 10);
                    g.DrawString(it.Row.Time.ToString("HH:mm:ss"), metaF, mb, r.Right - 74, r.Y + 32);
                }
            }
        }

        private static GraphicsPath Rounded(RectangleF r, float rad)
        {
            var p = new GraphicsPath();
            float d = rad * 2;
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }
    }
}
