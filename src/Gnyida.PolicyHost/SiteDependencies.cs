using System;
using System.Collections.Generic;
using System.Linq;

namespace Gnyida.PolicyHost
{
    // One instance per gateway. CONNECT carries no trusted tab or document origin.
    internal sealed class SiteDependencies
    {
        private readonly Func<long> milliseconds;
        private readonly Dictionary<string,string[]> edges = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,long> until = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string,int> blocked = new(StringComparer.OrdinalIgnoreCase);
        private readonly object gate = new();
        private static readonly string[] tracking = { "google-analytics.com", "googletagmanager.com",
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "connect.facebook.net",
            "hotjar.com", "clarity.ms", "scorecardresearch.com", "adservice.google.com" };

        internal SiteDependencies(HashSet<string> sites, Func<long> milliseconds)
        {
            this.milliseconds = milliseconds;
            void Map(string parent, params string[] children)
            {
                if (sites.Contains(parent)) edges.Add(parent, children);
            }
            Map("www.gov.uk", "assets.publishing.service.gov.uk");
            Map("www.gov.sg", "isomer-user-content.by.gov.sg");
            Map("www.irs.gov", "sa.www4.irs.gov", "la.www4.irs.gov");
            Map("www.erstebank.hr", "cdn.erstegroup.com");
            Map("www.bankofamerica.com", "www2.bac-assets.com");
            Map("www.capitalone.com", "verified.capitalone.com", "ecm.capitalone.com");
            Map("www.usbank.com", "onlinebanking.usbank.com");
            Map("www.pnc.com", "secure.pnc.com");
            Map("www.wellsfargo.com", "www17.wellsfargomedia.com", "oam.wellsfargo.com");
            Map("www.nhs.uk", "assets.nhs.uk");
            Map("www.openstreetmap.org", "tile.openstreetmap.org");
            foreach (var host in sites.Where(h => h.EndsWith(".wikipedia.org", StringComparison.OrdinalIgnoreCase)
                || h == "commons.wikimedia.org" || h == "www.wiktionary.org"))
                Map(host, "upload.wikimedia.org");
            Map("github.com", "github.githubassets.com", "avatars.githubusercontent.com",
                "uploads.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "user-images.githubusercontent.com");
            Map("docs.github.com", "github.githubassets.com");
            foreach (var host in new[] { "login.microsoftonline.com", "login.live.com", "outlook.office.com" })
                Map(host, "aadcdn.msauth.net", "aadcdn.msftauth.net");
            foreach (var host in new[] { "www.youtube.com", "music.youtube.com", "m.youtube.com" })
                Map(host, "i.ytimg.com", "www.gstatic.com");
            foreach (var host in new[] { "accounts.google.com", "mail.google.com", "docs.google.com",
                "maps.google.com", "drive.google.com", "calendar.google.com" })
                Map(host, "fonts.googleapis.com", "fonts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com",
                    "lh3.googleusercontent.com");
        }

        internal bool Allowed(string host, HashSet<string> sites)
        {
            if (tracking.Any(d => host.Equals(d, StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith("." + d, StringComparison.OrdinalIgnoreCase))) return false;
            if (sites.Contains(host)) return true;
            lock (gate) return until.TryGetValue(host, out long expiry) && milliseconds() < expiry;
        }

        internal void Connected(string host)
        {
            if (!edges.TryGetValue(host, out var children)) return;
            lock (gate)
            {
                long expiry = milliseconds() + 120000;
                foreach (string child in children) until[child] = expiry;
            }
        }

        internal void Denied(string host)
        {
            lock (gate)
            {
                if (blocked.TryGetValue(host, out int n)) blocked[host] = Math.Min(1000000, n + 1);
                else if (blocked.Count < 128) blocked.Add(host, 1);
            }
        }

        internal string[] Summary()
        {
            lock (gate)
            {
                var lines = blocked.OrderByDescending(x => x.Value).Take(10)
                    .Select(x => x.Key + " (" + x.Value + ")").ToArray();
                blocked.Clear();
                return lines;
            }
        }
    }
}
