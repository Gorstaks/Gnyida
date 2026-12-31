using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Gnyida.PolicyHost
{
    // Review-only directory candidates are never loaded here. No certificate installation,
    // TLS termination, content inspection, credentials, history or persistent proxy settings.
    internal static class EmergencyGateway
    {
        internal static string[] Sites = {
            "gov.hr", "nias.gov.hr", "mojprofil.gov.hr", "pretinac.gov.hr", "vlada.gov.hr",
            "www.hnb.hr", "www.zaba.hr", "e-zaba.zaba.hr", "www.pbz.hr",
            "www.erstebank.hr", "george.erstebank.hr"
        };

        internal static string? Destination(string request)
        {
            foreach (string host in Sites)
                if (request.Equals("CONNECT " + host + ":443 HTTP/1.1", StringComparison.OrdinalIgnoreCase) ||
                    request.Equals("CONNECT " + host + ":443 HTTP/1.0", StringComparison.OrdinalIgnoreCase)) return host;
            return null;
        }

        // Accept one complete TLS ClientHello with one exact server name. Reject ambiguous,
        // truncated, encrypted-name and fragmented greetings instead of guessing the destination.
        internal static bool Matches(byte[] b, string host)
        {
            int i = 0;
            int Byte() => i < b.Length ? b[i++] : throw new InvalidDataException();
            int Word() => Byte() * 256 + Byte();
            void Skip(int n) { if (n > b.Length - i) throw new InvalidDataException(); i += n; }
            try
            {
                if (Byte() != 1 || Byte() != 0 || Word() != b.Length - 4) return false;
                Skip(34);
                Skip(Byte());
                Skip(Word());
                Skip(Byte());
                if (Word() != b.Length - i) return false;
                bool matched = false;
                while (i < b.Length)
                {
                    int type = Word(), length = Word();
                    if (type == 0xfe0d) return false;
                    if (type != 0) { Skip(length); continue; }
                    if (matched || length != host.Length + 5 || Word() != length - 2 ||
                        Byte() != 0 || Word() != host.Length) return false;
                    int start = i;
                    Skip(host.Length);
                    matched = Encoding.ASCII.GetString(b, start, host.Length).Equals(host, StringComparison.OrdinalIgnoreCase);
                    if (!matched) return false;
                }
                return matched;
            }
            catch (InvalidDataException) { return false; }
        }

        private static byte[] Read(Stream stream, int size)
        {
            var bytes = new byte[size];
            for (int i = 0; i < size;)
            {
                int n = stream.Read(bytes, i, size - i);
                if (n == 0) throw new EndOfStreamException();
                i += n;
            }
            return bytes;
        }

        private static async Task Tunnel(TcpClient client)
        {
            using (client)
            using (var deadline = new Timer(_ => client.Close(), null, 15000, Timeout.Infinite))
            {
                client.ReceiveTimeout = 7000;
                var browser = client.GetStream();
                var header = new byte[8192];
                int n = 0;
                while (n < header.Length)
                {
                    int c = browser.ReadByte();
                    if (c < 0 || c > 127) return;
                    header[n++] = (byte)c;
                    if (n >= 4 && header[n-4] == 13 && header[n-3] == 10 && header[n-2] == 13 && c == 10) break;
                }
                if (n == header.Length) return;
                var name = Destination(Encoding.ASCII.GetString(header, 0, n).Split('\r')[0]);
                var reply = Encoding.ASCII.GetBytes(name == null ? "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" :
                    "HTTP/1.1 200 Connection Established\r\n\r\n");
                browser.Write(reply, 0, reply.Length);
                if (name == null) return;
                var head = Read(browser, 5);
                int len = head[3] * 256 + head[4];
                if (head[0] != 22 || head[1] != 3 || len > 16384) return;
                var hello = Read(browser, len);
                if (!Matches(hello, name)) return;
                using var server = new TcpClient();
                using var limit = new Timer(_ => server.Close(), null, 10000, Timeout.Infinite);
                // Windows Firewall additionally pins this executable to the reviewed IPv4 set.
                var ip = (await Dns.GetHostAddressesAsync(name)).FirstOrDefault(PublicV4);
                if (ip == null) return;
                await server.ConnectAsync(ip, 443);
                limit.Change(Timeout.Infinite, Timeout.Infinite);
                deadline.Change(Timeout.Infinite, Timeout.Infinite);
                var remote = server.GetStream();
                await remote.WriteAsync(head, 0, head.Length);
                await remote.WriteAsync(hello, 0, hello.Length);
                var up = browser.CopyToAsync(remote);
                var down = remote.CopyToAsync(browser);
                await Task.WhenAny(up, down, Task.Delay(TimeSpan.FromMinutes(30)));
                server.Close();
                client.Close();
                await Task.WhenAll(up, down);
            }
        }

        internal static bool PublicV4(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return b.Length == 4 && b[0] > 0 && b[0] < 224 && b[0] != 127 && b[0] != 10 &&
                !(b[0] == 172 && b[1] >= 16 && b[1] <= 31) && !(b[0] == 192 && b[1] == 168) &&
                !(b[0] == 169 && b[1] == 254) && !(b[0] == 100 && b[1] >= 64 && b[1] <= 127);
        }

        internal static int Run(string[] selected)
        {
            Sites = selected;
            if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
                throw new InvalidOperationException("Run the emergency browser without elevation.");
            var browser = new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
                .SelectMany(folder => new[] { @"Google\Chrome\Application\chrome.exe", @"Microsoft\Edge\Application\msedge.exe" }
                    .Select(relative => Path.Combine(Environment.GetFolderPath(folder), relative)))
                .FirstOrDefault(path => Path.IsPathRooted(path) && File.Exists(path));
            if (browser == null) throw new InvalidOperationException("Install Chrome or Edge for all users first.");
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start(32);
            try
            {
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Gnyida", "EmergencyBrowser");
                Console.WriteLine("Keep this window open while browsing. Close it to stop the local gateway.\n" + string.Join("\n", Sites));
                using var process = Process.Start(new ProcessStartInfo(browser,
                    "--user-data-dir=\"" + dir + "\" --no-first-run --disable-extensions --disable-quic --proxy-server=http://127.0.0.1:" +
                    port + " https://" + Sites[0] + "/") { UseShellExecute = false });
                var slots = new SemaphoreSlim(48);
                while (true)
                {
                    var socket = listener.AcceptTcpClient();
                    if (!slots.Wait(0)) { socket.Close(); continue; }
                    _ = Task.Run(async () => {
                        try { await Tunnel(socket); }
                        catch (Exception ex) { Trace.WriteLine(ex.GetType().Name); }
                        finally { slots.Release(); }
                    });
                }
            }
            finally { listener.Stop(); }
        }
    }
}
