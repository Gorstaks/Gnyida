using System;
using System.IO;
using System.Text;
namespace Gnyida.Agent
{
    /// <summary>
    /// The plain-language protection catalogue (embedded resource Dashboard/protections.json): one entry per monitor the
    /// service registers, with a user-facing title, a "protects you from" sentence and a category. The dashboard joins it
    /// with the live monitor roster from /api/health to show which protections are online. The file is static, secret-free
    /// data; it is loaded once and served as-is.
    /// </summary>
    internal static class ProtectionCatalog
    {
        internal const string ResourceName = "Gnyida.Agent.Dashboard.protections.json";
        private static readonly Lazy<byte[]> Json = new Lazy<byte[]>(Load);
        /// <summary>The catalogue as UTF-8 JSON bytes (no BOM).</summary>
        public static byte[] GetJsonBytes() => Json.Value;
        private static byte[] Load()
        {
            using Stream? stream = typeof(ProtectionCatalog).Assembly.GetManifestResourceStream(ResourceName);
            if (stream == null)
                throw new InvalidOperationException("Protection catalogue resource '" + ResourceName + "' is missing from the build.");
            // StreamReader drops a UTF-8 BOM if the file was saved with one.
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return new UTF8Encoding(false).GetBytes(reader.ReadToEnd());
        }
    }
}
