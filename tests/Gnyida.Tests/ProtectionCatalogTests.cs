using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xunit;
namespace Gnyida.Tests
{
    /// <summary>
    /// The dashboard's "What Gnyida protects you from" page joins src/Gnyida.Agent/Dashboard/protections.json with the
    /// live MonitorRegistry roster. These tests keep the catalogue in step with what the service actually registers, so a
    /// new monitor cannot ship without a plain-language entry and a removed one cannot linger on the page.
    /// </summary>
    public class ProtectionCatalogTests
    {
        private static readonly string[] Categories =
            { "malware", "credentials", "dataTheft", "network", "browser", "exploits", "system", "devices", "self" };
        private static string RepoRoot()
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir != null && !File.Exists(Path.Combine(dir.FullName, "Gnyida.sln"))) dir = dir.Parent;
            Assert.NotNull(dir);
            return dir!.FullName;
        }
        private static string Read(params string[] parts) => File.ReadAllText(Path.Combine(new[] { RepoRoot() }.Concat(parts).ToArray()));
        /// <summary>
        /// Names the service registers with MonitorRegistry: monitor-group members (SafeMonitorResolver tuples, registered
        /// under their type name), IMonitor implementations (and DisabledMonitor&lt;T&gt;, which reports typeof(T).Name), and the
        /// constructor-injected singletons GnyidaService registers itself.
        /// </summary>
        private static HashSet<string> RegisteredMonitorNames()
        {
            string program = Read("src", "Gnyida.Service", "Program.cs");
            string service = Read("src", "Gnyida.Service", "GnyidaService.cs");
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (Match m in Regex.Matches(program, @"\(\s*""(\w+)""\s*,\s*s\s*=>\s*s\.GetRequiredService<(\w+)>\(\)\)"))
            {
                Assert.Equal(m.Groups[1].Value, m.Groups[2].Value); // the registry uses the type name, not the tuple label
                names.Add(m.Groups[2].Value);
            }
            foreach (Match m in Regex.Matches(program, @"AddSingleton<IMonitor,\s*(\w+)>\(\)")) names.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(program, @"new DisabledMonitor<(\w+)>")) names.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(service, @"\bReg\(nameof\((\w+)\)")) names.Add(m.Groups[1].Value);
            Assert.True(names.Count > 100, "Monitor registration parsing found only " + names.Count + " names; the patterns are out of date.");
            return names;
        }
        private static List<JsonElement> CatalogEntries(out JsonElement root, out JsonDocument doc)
        {
            doc = JsonDocument.Parse(Read("src", "Gnyida.Agent", "Dashboard", "protections.json").TrimStart('\uFEFF'));
            root = doc.RootElement;
            return root.GetProperty("protections").EnumerateArray().ToList();
        }
        [Fact]
        public void EveryRegisteredMonitorHasACatalogueEntry_AndNoEntryIsStale()
        {
            var registered = RegisteredMonitorNames();
            var entries = CatalogEntries(out _, out var doc);
            using (doc)
            {
                var ids = entries.Select(e => e.GetProperty("id").GetString() ?? "").ToList();
                var missing = registered.Except(ids).OrderBy(n => n).ToList();
                var stale = ids.Except(registered).OrderBy(n => n).ToList();
                Assert.True(missing.Count == 0, "Add protections.json entries for: " + string.Join(", ", missing));
                Assert.True(stale.Count == 0, "Remove protections.json entries for monitors no longer registered: " + string.Join(", ", stale));
                var duplicates = ids.GroupBy(i => i).Where(g => g.Count() > 1).Select(g => g.Key).ToList();
                Assert.True(duplicates.Count == 0, "Duplicate protections.json ids: " + string.Join(", ", duplicates));
            }
        }
        [Fact]
        public void CatalogueEntriesAreComplete_AndUseKnownCategories()
        {
            var entries = CatalogEntries(out var root, out var doc);
            using (doc)
            {
                var declared = root.GetProperty("categories").EnumerateArray().Select(c => c.GetProperty("id").GetString() ?? "").ToList();
                Assert.Equal(Categories.OrderBy(c => c).ToList(), declared.OrderBy(c => c).ToList());
                foreach (var e in entries)
                {
                    string id = e.GetProperty("id").GetString() ?? "";
                    string title = e.GetProperty("title").GetString() ?? "";
                    string text = e.GetProperty("protectsFrom").GetString() ?? "";
                    string category = e.GetProperty("category").GetString() ?? "";
                    Assert.False(string.IsNullOrWhiteSpace(title), id + ": empty title");
                    Assert.False(string.IsNullOrWhiteSpace(text), id + ": empty protectsFrom");
                    Assert.True(text.Length <= 200, id + ": protectsFrom is " + text.Length + " characters; keep it to one short sentence");
                    Assert.Contains(category, Categories);
                }
            }
        }
        [Fact]
        public void DashboardServesTheCatalogue_AndShowsTheProtectionsPage()
        {
            Assert.Contains("Dashboard\\protections.json", Read("src", "Gnyida.Agent", "Gnyida.Agent.csproj"));
            Assert.Contains("case \"/api/protections\":", Read("src", "Gnyida.Agent", "WebDashboardService.cs"));
            string page = Read("src", "Gnyida.Agent", "Dashboard", "dashboard.html");
            Assert.Contains("data-pages=\"overview protections\"", page);
            Assert.Contains("id=\"page-protections\"", page);
            Assert.Contains("apiCall('/api/protections'", page);
        }
        [Fact]
        public void Sidebar_HasSixTabs_AndEveryPageSectionIsReachable()
        {
            string page = Read("src", "Gnyida.Agent", "Dashboard", "dashboard.html");
            var tabs = Regex.Matches(page, @"class=""nav-item[^""]*"" data-page=""(\w+)"" data-pages=""([\w ]*)""")
                .Cast<Match>().ToDictionary(m => m.Groups[1].Value, m => m.Groups[2].Value);
            Assert.Equal(new[] { "protection", "activity", "help", "tools", "firewall", "about" }, tabs.Keys.ToArray());
            var toolPages = Regex.Match(page, @"var TOOL_PAGES = \{([^}]*)\}").Groups[1].Value;
            var reachable = new HashSet<string>(tabs.Values.SelectMany(v => v.Split(' ')));
            foreach (Match m in Regex.Matches(toolPages, @"'(\w+)'")) reachable.Add(m.Groups[1].Value);
            foreach (Match m in Regex.Matches(page, @"<div class=""page[^""]*"" id=""page-(\w+)"">"))
                Assert.True(reachable.Contains(m.Groups[1].Value), "page-" + m.Groups[1].Value + " is not shown by any tab or tool");
            // The sidebar wiring lives in an immediately-invoked function. Losing its opening line leaves a stray
            // "})();", a syntax error that stops the whole dashboard script (the window sits on "Checking Gnyida...").
            int wiring = page.IndexOf("    function handleNavClick(idx) {", StringComparison.Ordinal);
            Assert.True(wiring > 0, "handleNavClick not found");
            string before = page.Substring(0, wiring);
            Assert.EndsWith("(function() {\n    var navItems = document.getElementById('sidebar-nav').getElementsByClassName('nav-item');",
                before.Replace("\r\n", "\n").TrimEnd());
            var toolKeys = Regex.Matches(toolPages, @"(\w+): \[").Cast<Match>().Select(m => m.Groups[1].Value).ToList();
            var toolButtons = Regex.Matches(page, @"data-tool=""(\w+)""").Cast<Match>().Select(m => m.Groups[1].Value).ToList();
            Assert.Equal(toolKeys, toolButtons);
        }
        [Fact]
        public void OfflineScan_OnlyOpensWindowsSecurity_WithCsrf()
        {
            string service = Read("src", "Gnyida.Agent", "WebDashboardService.cs");
            int route = service.IndexOf("case \"/api/offline-scan/open\":", StringComparison.Ordinal);
            Assert.True(route > 0);
            string block = service.Substring(route, 300);
            Assert.Contains("method != \"POST\"", block);
            Assert.Contains("ValidateCsrf(request, response)", block);
            Assert.Contains("new System.Diagnostics.ProcessStartInfo(\"windowsdefender://threat/\")", service);
        }
    }
}
