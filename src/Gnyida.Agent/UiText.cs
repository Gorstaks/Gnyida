using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text.Json;

namespace Gnyida.Agent
{
    /// <summary>
    /// Translated text for the tray menu and the settings window. Dictionaries are the embedded resources
    /// localization\&lt;lang&gt;\ui.json, keyed by the English text, built by tools\translate\Translate-Localization.ps1.
    /// The language follows the Windows display language of the signed-in user. Any text without a
    /// translation stays English. Detection names, evidence and log text are never translated: they are evidence.
    /// </summary>
    public static class UiText
    {
        private const string ResourcePrefix = "Gnyida.Agent.Localization.";
        private static readonly Lazy<(string Lang, Dictionary<string, string> Map)> Current = new(Load);

        /// <summary>Folder name of the active language ("en" when there is no translation for Windows' language).</summary>
        public static string Language => Current.Value.Lang;

        /// <summary>Translation of an English UI string, or the string itself.</summary>
        public static string T(string english)
            => english != null && Current.Value.Map.TryGetValue(english, out var t) && t.Length > 0 ? t : english!;

        /// <summary>The active dictionary as JSON for the settings page ("{}" for English).</summary>
        public static string DictionaryJson() => JsonSerializer.Serialize(Current.Value.Map);

        /// <summary>Maps a Windows UI culture to a localization folder name.</summary>
        internal static IEnumerable<string> Candidates(CultureInfo culture)
        {
            string name = culture.Name;
            if (name.StartsWith("zh", StringComparison.OrdinalIgnoreCase))
            {
                // Only Simplified Chinese is translated; Traditional (zh-TW, zh-HK, zh-Hant) falls back to English.
                if (name.Equals("zh-CN", StringComparison.OrdinalIgnoreCase) || name.Equals("zh-SG", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("zh-Hans", StringComparison.OrdinalIgnoreCase))
                    yield return "zh-CN";
                yield break;
            }
            if (name.StartsWith("pt", StringComparison.OrdinalIgnoreCase)) { yield return "pt-BR"; yield break; }
            yield return name;
            yield return culture.TwoLetterISOLanguageName;
        }

        private static (string, Dictionary<string, string>) Load()
        {
            try
            {
                foreach (var lang in Candidates(CultureInfo.CurrentUICulture))
                {
                    if (string.Equals(lang, "en", StringComparison.OrdinalIgnoreCase)) break;
                    var map = Read(lang);
                    if (map != null) return (lang, map);
                }
            }
            catch (Exception ex) { Gnyida.Core.BestEffort.Debug(ex, "UiText.Load()"); }
            return ("en", new Dictionary<string, string>(StringComparer.Ordinal));
        }

        internal static Dictionary<string, string>? Read(string lang)
        {
            using Stream? s = typeof(UiText).Assembly.GetManifestResourceStream(ResourcePrefix + lang + ".ui.json");
            if (s == null) return null;
            using var reader = new StreamReader(s, System.Text.Encoding.UTF8);
            var map = JsonSerializer.Deserialize<Dictionary<string, string>>(reader.ReadToEnd());
            return map == null ? null : new Dictionary<string, string>(map, StringComparer.Ordinal);
        }
    }
}
