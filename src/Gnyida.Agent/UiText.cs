using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using Microsoft.Win32;

namespace Gnyida.Agent
{
    /// <summary>
    /// Translated text for the tray menu and the settings window. Dictionaries are the embedded resources
    /// localization\&lt;lang&gt;\ui.json, keyed by the English text, built by tools\translate\Translate-Localization.ps1.
    /// The language is the one chosen in Setup (HKLM\SOFTWARE\Gnyida\UiLanguage, 32-bit view; HKCU overrides it).
    /// "auto", or no value, follows the user's keyboard layouts, then the Windows display language. Any text without a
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

        /// <summary>Registry value written by Setup: a localization folder name ("hr"), or "auto".</summary>
        internal const string SettingKey = @"SOFTWARE\Gnyida";
        internal const string SettingValue = "UiLanguage";
        internal const string AutoSetting = "auto";

        private static (string, Dictionary<string, string>) Load()
        {
            try
            {
                var found = Resolve(ReadSetting(), KeyboardCultures(), CultureInfo.CurrentUICulture, lang => Read(lang));
                if (found != null) return (found.Value.Lang, found.Value.Map);
            }
            catch (Exception ex) { Gnyida.Core.BestEffort.Debug(ex, "UiText.Load()"); }
            return ("en", new Dictionary<string, string>(StringComparer.Ordinal));
        }

        /// <summary>
        /// Picks the language: an explicit choice (the Setup page, "en" included) wins; otherwise the first
        /// installed keyboard layout that has a translation, then the Windows display language. Returns null for
        /// English. Pure so it can be tested without a registry or a keyboard.
        /// </summary>
        internal static (string Lang, Dictionary<string, string> Map)? Resolve(
            string? setting, IEnumerable<CultureInfo> keyboards, CultureInfo display,
            Func<string, Dictionary<string, string>?> read)
        {
            setting = setting?.Trim();
            if (setting != null && setting.Length > 0 && !setting.Equals(AutoSetting, StringComparison.OrdinalIgnoreCase))
            {
                if (setting.Equals("en", StringComparison.OrdinalIgnoreCase)) return null;
                var chosen = read(setting);
                if (chosen != null) return (setting, chosen);
                // Unknown or untranslated folder name: fall through to automatic rather than show English.
            }
            foreach (var culture in keyboards)
            {
                var hit = FirstTranslation(culture, read);
                if (hit != null) return hit;
            }
            return FirstTranslation(display, read);
        }

        private static (string Lang, Dictionary<string, string> Map)? FirstTranslation(
            CultureInfo culture, Func<string, Dictionary<string, string>?> read)
        {
            foreach (var lang in Candidates(culture))
            {
                if (string.Equals(lang, "en", StringComparison.OrdinalIgnoreCase)) return null;
                var map = read(lang);
                if (map != null) return (lang, map);
            }
            return null;
        }

        private static string? ReadSetting()
        {
            // Setup is 32-bit, so its HKLM write lands in the 32-bit view; read that view on any bitness.
            // A per-user value overrides the machine-wide one.
            var sources = new[] { (RegistryHive.CurrentUser, RegistryView.Default), (RegistryHive.LocalMachine, RegistryView.Registry32) };
            foreach (var (hive, view) in sources)
            {
                try
                {
                    using var root = RegistryKey.OpenBaseKey(hive, view);
                    using var key = root.OpenSubKey(SettingKey);
                    if (key?.GetValue(SettingValue) is string s && s.Trim().Length > 0) return s;
                }
                catch (Exception ex) { Gnyida.Core.BestEffort.Debug(ex, "UiText.ReadSetting()"); }
            }
            return null;
        }

        [DllImport("user32.dll")] private static extern IntPtr GetKeyboardLayout(uint threadId);
        [DllImport("user32.dll")] private static extern int GetKeyboardLayoutList(int size, [Out] IntPtr[]? list);

        /// <summary>Input languages of the signed-in user: the active layout first, then the installed ones in order.</summary>
        internal static IEnumerable<CultureInfo> KeyboardCultures()
        {
            var result = new List<CultureInfo>();
            try
            {
                var ids = new List<int> { (int)((long)GetKeyboardLayout(0) & 0xFFFF) };
                int count = GetKeyboardLayoutList(0, null);
                if (count > 0)
                {
                    var list = new IntPtr[count];
                    count = GetKeyboardLayoutList(count, list);
                    for (int i = 0; i < count; i++) ids.Add((int)((long)list[i] & 0xFFFF));
                }
                foreach (int id in ids)
                {
                    try
                    {
                        var c = new CultureInfo(id);
                        if (!c.IsNeutralCulture && result.TrueForAll(r => r.LCID != c.LCID)) result.Add(c);
                    }
                    catch (CultureNotFoundException) { }
                }
            }
            catch (Exception ex) { Gnyida.Core.BestEffort.Debug(ex, "UiText.KeyboardCultures()"); }
            return result;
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
