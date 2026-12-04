using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace ScriptKiddieShield
{
    /// <summary>Read-only text viewer used when a script file is double-clicked. Nothing is executed.</summary>
    internal static class Viewer
    {
        public static void Show(string path)
        {
            string text;
            try
            {
                FileInfo fi = new FileInfo(path);
                if (fi.Length > 4 * 1024 * 1024) text = "(file is larger than 4 MB, not shown)";
                else text = File.ReadAllText(path);
            }
            catch (Exception ex) { text = "Cannot read file: " + ex.Message; }

            Application.EnableVisualStyles();
            Form f = new Form();
            f.Text = "Script Kiddie Shield - read-only view (not executed): " + path;
            f.Width = 900; f.Height = 650;
            f.StartPosition = FormStartPosition.CenterScreen;
            TextBox t = new TextBox();
            t.Multiline = true; t.ReadOnly = true; t.ScrollBars = ScrollBars.Both; t.WordWrap = false;
            t.Dock = DockStyle.Fill; t.Font = new Font("Consolas", 10f);
            t.Text = text.Replace("\r\n", "\n").Replace("\n", "\r\n");
            f.Controls.Add(t);
            Application.Run(f);
        }
    }
}
