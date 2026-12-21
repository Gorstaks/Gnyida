using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Gnyida.Core
{
    /// <summary>
    /// Service-side check that a pipe client is the installed Gnyida Agent in an interactive session.
    /// The HMAC key is readable by every interactive session, so possession of it does not identify
    /// the Agent. GFocus sensor reports are accepted only from the Agent image in the protected
    /// install directory.
    /// </summary>
    public static class PipeClientIdentity
    {
        public const string AgentExeName = "Gnyida.Agent.exe";

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint clientSessionId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref uint size);

        /// <summary>Returns the client's session when it is the installed Agent, otherwise null.</summary>
        public static int? AgentSession(SafePipeHandle pipe)
        {
            try
            {
                if (!GetNamedPipeClientSessionId(pipe, out var session) || session == 0 || session > int.MaxValue) return null;
                if (!GetNamedPipeClientProcessId(pipe, out var pid) || pid == 0 || pid > int.MaxValue) return null;
                var image = ImagePath((int)pid);
                return image != null && IsExpectedAgentImage(image) ? (int)session : null;
            }
            catch (Exception ex)
            {
                System.Diagnostics.Trace.TraceWarning("[PipeClientIdentity] verification failed closed: " + ex.Message);
                return null;
            }
        }

        private static string? ImagePath(int pid)
        {
            var process = NativeResolver.OpenProcess(0x1000, false, pid);
            if (process == IntPtr.Zero) return null;
            try
            {
                var builder = new StringBuilder(1024);
                uint size = (uint)builder.Capacity;
                return QueryFullProcessImageName(process, 0, builder, ref size) ? builder.ToString() : null;
            }
            finally { CloseHandle(process); }
        }

        internal static bool IsExpectedAgentImage(string imagePath)
        {
            var expected = Path.Combine(AppContext.BaseDirectory, AgentExeName);
            return string.Equals(Path.GetFullPath(imagePath), Path.GetFullPath(expected), StringComparison.OrdinalIgnoreCase);
        }
    }
}
