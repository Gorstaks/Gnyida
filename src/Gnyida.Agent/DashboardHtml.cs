using System;
using System.IO;

namespace Gnyida.Agent
{
    /// <summary>
    /// The Gnyida settings window. The page is the embedded resource Dashboard/dashboard.html (plain HTML, CSS and
    /// JavaScript, so it can be edited and previewed as a normal file), loaded once and cached.
    ///
    /// The page never contains a secret: the bearer token reaches it only through sessionStorage after the tray launch
    /// (see DashboardRequestGuard.BootstrapHtml).
    /// </summary>
    public static class DashboardHtml
    {
        internal const string ResourceName = "Gnyida.Agent.Dashboard.dashboard.html";

        private static readonly Lazy<string> Page = new Lazy<string>(Load);
        internal const string I18nBlockStart = "<script type=\"application/json\" id=\"gnyida-i18n\">";
        internal const string I18nPlaceholder = I18nBlockStart + "{}</script>";

        public static string GetHtml() => Page.Value;

        private static string Load()
        {
            using Stream? stream = typeof(DashboardHtml).Assembly.GetManifestResourceStream(ResourceName);
            if (stream == null)
                throw new InvalidOperationException("Dashboard page resource '" + ResourceName + "' is missing from the build.");
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8);
            // The translation dictionary goes into a JSON data block (not executed, so the CSP is unaffected).
            // JsonSerializer escapes '<' and '>' as \u003C/\u003E, so a translation cannot close the block.
            return reader.ReadToEnd().Replace(I18nPlaceholder, I18nBlockStart + UiText.DictionaryJson() + "</script>")
                .Replace("<html lang=\"en\">", "<html lang=\"" + UiText.Language + "\">");
        }
    }
}