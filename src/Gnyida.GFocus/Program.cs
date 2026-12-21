using System;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Gnyida.Core;
using Microsoft.Extensions.Logging.Abstractions;

namespace Gnyida.GFocus;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        using var id = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
        {
            MessageBox.Show("Start GFocus enforcement through the Gnyida tray and approve elevation.");
            return;
        }
        if (MessageBox.Show("Restrict networking for ALL sessions until this window closes?\n\n" +
            "Three seconds in the foreground or recognized browser navigation allows new destinations for 30 seconds. " +
            "Discord media clicks reopen port 443 for 30 seconds. Learned endpoints " +
            "remain eligible until exit. DHCP and configured DNS are exceptions. VPNs and remote access may disconnect. Use a local console. " +
            "Other instances of an eligible image in this logon share access.",
            "GFocus · Experimental enforcement", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;

        using var cache = new ProcessAncestryCache();
        var signers = new SignerTrustService(NullLogger<SignerTrustService>.Instance);
        using var form = new Form { Text = "GFocus · Starting", Width = 760, Height = 360 };
        var apps = new ListBox { Dock = DockStyle.Fill, HorizontalScrollbar = true };
        var stop = new Button { Dock = DockStyle.Bottom, Text = "Stop restrictions and close", Height = 42 };
        stop.Click += (_, _) => form.Close();
        form.Controls.Add(apps);
        form.Controls.Add(stop);
        using var cancel = new CancellationTokenSource();
        bool finished = false;
        form.FormClosing += (_, e) =>
        {
            if (finished || e.CloseReason == CloseReason.WindowsShutDown) return;
            e.Cancel = true;
            form.Text = "GFocus · Stopping";
            cancel.Cancel();
        };
        form.Shown += async (_, _) =>
        {
            try
            {
                var progress = new Progress<string[]>(paths =>
                {
                    if (cancel.IsCancellationRequested || finished) return;
                    form.Text = "GFocus · Active · Learning windows and saved endpoints (" + paths.Length + ")";
                    apps.DataSource = paths;
                });
                using var events = new ForegroundEvents();
                await Task.Run(() => Monitor(cache, signers, events, progress, cancel.Token));
            }
            catch (OperationCanceledException) when (cancel.IsCancellationRequested) { }
            catch (Exception ex)
            {
                cancel.Cancel();
                form.Text = "GFocus · Inactive";
                MessageBox.Show(form, "Restrictions stopped. " + ex.Message, "GFocus", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally { finished = true; form.Close(); }
        };
        Application.Run(form);
    }

    private static async Task Monitor(ProcessAncestryCache cache, SignerTrustService signers, ForegroundEvents events,
        IProgress<string[]> progress, CancellationToken token)
    {
        using var singleton = new Mutex(false, @"Global\Gnyida.GFocus.Guard", out bool created);
        if (!created) throw new InvalidOperationException("GFocus is already running.");
        using var traffic = new GFocusTraffic(NullLogger<UnifiedEtwSession>.Instance);
        await traffic.StartAsync(token).ConfigureAwait(false);
        if (!traffic.Active) throw new InvalidOperationException("Network tracing unavailable.");
        using var links = new BrowserLinks();
        var media = new GFocusDiscordMedia();
        using var guard = new GFocusGuard(cache, signers, traffic, media, () => events.Epoch);
        while (!token.IsCancellationRequested)
        {
            progress.Report(guard.Refresh(links.Take(), links.TakeMedia()));
            await links.WaitAsync(token).ConfigureAwait(false);
        }
    }
}
