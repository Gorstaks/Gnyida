using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Gnyida.PolicyHost
{
    internal static class EmergencyDirectory
    {
        private const int Limit = 16;

        private static string[] Entries()
        {
            using var reader = new StreamReader(typeof(EmergencyDirectory).Assembly
                .GetManifestResourceStream("Gnyida.PolicyHost.EmergencySites.txt"));
            return reader.ReadToEnd().Split(new[] {'\r','\n'}, StringSplitOptions.RemoveEmptyEntries);
        }

        private static string Host(string entry) => entry.Split(' ')[2];

        public static string[] Active()
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\GnyidaOwnerEgress");
            var state = new JavaScriptSerializer().Deserialize<Dictionary<string,object>>(
                key?.GetValue("Snapshot") as string ?? "{}");
            if (state["InternetMode"] as string != "Emergency" ||
                !(state["Prefix"] is string prefix) || prefix != key?.GetValue("Activated") as string)
                throw new InvalidOperationException("Apply Emergency first.");
            if (!state.ContainsKey("EmergencySites")) return EmergencyGateway.Sites; // 4.5.4
            var selected = ((System.Collections.IEnumerable)state["EmergencySites"]).Cast<string>().ToArray();
            if (selected.Length == 0 || selected.Length > Limit || selected.Except(Entries().Select(Host)).Any())
                throw new InvalidDataException("Reapply Emergency to refresh the site selection.");
            return selected;
        }

        public static string[] Pick()
        {
            string[] entries = Entries();
            using var form = new Form { Text = "Gnyida Emergency | Select up to 16 sites for this PC",
                Width = 620, Height = 520, StartPosition = FormStartPosition.CenterScreen,
                FormBorderStyle = FormBorderStyle.FixedDialog, MaximizeBox = false };
            var search = new TextBox { Left = 15, Top = 40, Width = 565 };
            var results = new ListBox { Left = 15, Top = 72, Width = 565, Height = 165 };
            var chosen = new ListBox { Left = 15, Top = 280, Width = 565, Height = 140 };
            var add = new Button { Left = 15, Top = 242, Text = "Add" };
            var remove = new Button { Left = 105, Top = 242, Text = "Remove" };
            var apply = new Button { Left = 390, Top = 435, Text = "Apply", Enabled = false, DialogResult = DialogResult.OK };
            var cancel = new Button { Left = 490, Top = 435, Text = "Cancel", DialogResult = DialogResult.Cancel };
            form.Controls.AddRange(new Control[] { new Label { Left=15, Top=15, AutoSize=true,
                Text="Search by hostname or two-letter country code. Results show country, source and host." },
                search, results, add, remove, chosen, apply, cancel });
            form.CancelButton = cancel;
            void Filter()
            {
                results.BeginUpdate();
                results.Items.Clear();
                string term = search.Text.Trim();
                results.Items.AddRange(entries.Where(e => term.Length == 2 ?
                    e.StartsWith(term, StringComparison.OrdinalIgnoreCase) :
                    e.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0).ToArray());
                results.EndUpdate();
            }
            search.TextChanged += (_, __) => Filter();
            add.Click += (_, __) => {
                if (results.SelectedItem is string entry && !chosen.Items.Contains(Host(entry)))
                    chosen.Items.Add(Host(entry));
                apply.Enabled = chosen.Items.Count > 0;
                add.Enabled = chosen.Items.Count < Limit;
            };
            remove.Click += (_, __) => {
                if (chosen.SelectedIndex >= 0) chosen.Items.RemoveAt(chosen.SelectedIndex);
                apply.Enabled = chosen.Items.Count > 0;
                add.Enabled = chosen.Items.Count < Limit;
            };
            Filter();
            if (form.ShowDialog() != DialogResult.OK) throw new OperationCanceledException();
            return chosen.Items.Cast<string>().ToArray();
        }
    }
}
