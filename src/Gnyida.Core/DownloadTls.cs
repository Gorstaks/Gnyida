using System;
using System.Security.Authentication;

namespace Gnyida.Core
{
    public static class DownloadTls
    {
        // Older Framework installations may not expose TLS 1.3.
        public static SslProtocols Protocols { get; } =
            Enum.TryParse<SslProtocols>("Tls13", out var newer)
                ? SslProtocols.Tls12 | newer
                : SslProtocols.Tls12;
    }
}
