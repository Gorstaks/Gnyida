using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace Gnyida.Core
{
    // Wecapi reports subscription health separately from the health of its sources.
    // The local service can be running while every individual source is retrying.
    internal static class CollectorHealth
    {
        private const int ActiveStatus = 0, LastError = 1, EventSources = 5, Disabled = 1, Active = 2;
        private const int MaxSubscriptions = 64, MaxSources = 256;
        private const int BufferSize = 65536;

        [DllImport("wecapi.dll", SetLastError = true, ExactSpelling = true)]
        private static extern IntPtr EcOpenSubscriptionEnum(int flags);
        [DllImport("wecapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern bool EcEnumNextSubscription(IntPtr handle, int size, StringBuilder name, out int used);
        [DllImport("wecapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
        private static extern bool EcGetSubscriptionRunTimeStatus(string name, int property, string? source,
            int flags, int size, IntPtr value, out int used);
        [DllImport("wecapi.dll", ExactSpelling = true)]
        private static extern bool EcClose(IntPtr handle);

        internal sealed class Summary
        {
            internal int Enabled, Checked, Unavailable, ChannelErrors;
            internal bool Partial;

            internal void AddSource(int status)
            {
                if (status == Disabled) return;
                Checked++;
                if (status != Active) Unavailable++;
            }

            internal string? Warning()
            {
                if (ChannelErrors > 0) return $"{Unavailable} of {Checked} collector source(s) unavailable. {ChannelErrors} reported WEF error 5004. Check channel names, subscription filters and read permissions.";
                if (Unavailable > 0) return $"{Unavailable} of {Checked} checked collector source(s) are inactive or retrying. Check subscription runtime status and event read permissions.";
                if (Partial) return "Some collector subscription or source states could not be verified.";
                if (Enabled == 0) return "No active Windows Event Collector subscriptions were found.";
                if (Checked == 0) return "No enabled source has reported to the collector.";
                return null;
            }
        }

        internal static Summary Inspect(CancellationToken ct)
        {
            var result = new Summary();
            var handle = EcOpenSubscriptionEnum(0);
            if (handle == IntPtr.Zero) return new Summary { Partial = true };
            try
            {
                var name = new StringBuilder(1024);
                for (int i = 0; i <= MaxSubscriptions; i++)
                {
                    ct.ThrowIfCancellationRequested();
                    name.Clear();
                    if (!EcEnumNextSubscription(handle, name.Capacity, name, out _))
                    {
                        if (Marshal.GetLastWin32Error() != 259) result.Partial = true;
                        break;
                    }
                    if (i == MaxSubscriptions) { result.Partial = true; break; }
                    var subscription = name.ToString();
                    try
                    {
                        int status = ReadStatus(subscription, null);
                        if (status == Disabled) continue;
                        result.Enabled++;
                        if (status != Active) result.Partial = true;
                        foreach (var source in Sources(subscription, result))
                        {
                            ct.ThrowIfCancellationRequested();
                            if (result.Checked >= MaxSources) { result.Partial = true; return result; }
                            try
                            {
                                int state = ReadStatus(subscription, source);
                                result.AddSource(state);
                                // Count the outage even if the second native call fails. Ignore stale errors on recovered sources.
                                if (state != Active && state != Disabled && ReadStatus(subscription, source, LastError) == 5004)
                                    result.ChannelErrors++;
                            }
                            catch (Win32Exception) { result.Partial = true; }
                        }
                    }
                    catch (Win32Exception) { result.Partial = true; }
                }
            }
            finally { EcClose(handle); }
            return result;
        }

        private static int ReadStatus(string subscription, string? source, int property = ActiveStatus)
        {
            var buffer = Marshal.AllocHGlobal(16);
            try
            {
                if (!EcGetSubscriptionRunTimeStatus(subscription, property, source, 0, 16, buffer, out int used))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (used < 16 || Marshal.ReadInt32(buffer, 12) != 2) throw new Win32Exception(13);
                return Marshal.ReadInt32(buffer);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }

        private static List<string> Sources(string subscription, Summary result)
        {
            var list = new List<string>();
            var buffer = Marshal.AllocHGlobal(BufferSize);
            try
            {
                if (!EcGetSubscriptionRunTimeStatus(subscription, EventSources, null, 0, BufferSize, buffer, out int used))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (used < 16 || used > BufferSize) throw new Win32Exception(13);
                int count = Marshal.ReadInt32(buffer, 8);
                if (count == 0) return list;
                if (count < 0 || Marshal.ReadInt32(buffer, 12) != 0x84) throw new Win32Exception(13);
                var array = Marshal.ReadIntPtr(buffer);
                if (count > MaxSources) result.Partial = true;
                for (int i = 0; i < Math.Min(count, MaxSources); i++)
                {
                    var value = Marshal.PtrToStringUni(Marshal.ReadIntPtr(array, i * IntPtr.Size));
                    if (!string.IsNullOrEmpty(value)) list.Add(value!);
                    else result.Partial = true;
                }
                return list;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
