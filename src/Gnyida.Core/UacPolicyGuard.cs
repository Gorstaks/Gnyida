using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

namespace Gnyida.Core
{
    public interface IUacPolicyStore
    {
        int? Read(string name);
        IDisposable Watch(EventWaitHandle signal);
        void Write(string name, int value);
    }

    public sealed class WindowsUacPolicyStore : IUacPolicyStore
    {
        private const string Path = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

        [DllImport("advapi32.dll", ExactSpelling = true)]
        private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle key, bool subtree,
            uint filter, SafeWaitHandle signal, bool asynchronous);

        public IDisposable Watch(EventWaitHandle signal)
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            return Arm(hive, Path, signal);
        }

        internal static IDisposable Arm(RegistryKey hive, string path, EventWaitHandle signal)
        {
            var key = hive.OpenSubKey(path, false) ?? throw new IOException("UAC key missing");
            try
            {
                const uint lastSet = 0x4;
                int error = RegNotifyChangeKeyValue(key.Handle, false, lastSet, signal.SafeWaitHandle, true);
                if (error != 0) throw new IOException("Registry notification failed with status " + error);
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }

        public int? Read(string name)
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.OpenSubKey(Path, false);
            return key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as int?;
        }

        public void Write(string name, int value)
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = hive.CreateSubKey(Path, true) ?? throw new IOException("Cannot open UAC policy key");
            key.SetValue(name, value, RegistryValueKind.DWord);
        }
    }

    // Machine hardening only. No detection event can invoke a repair.
    public sealed class UacPolicyGuard : BackgroundService
    {
        private readonly IUacPolicyStore _store;
        private readonly ILogger<UacPolicyGuard> _log;
        // Always notify on the secure desktop, including Windows elevation requests.
        private static readonly (string Name, int Value)[] Settings =
        {
            ("PromptOnSecureDesktop", 1),
            ("ConsentPromptBehaviorUser", 1),
            ("ConsentPromptBehaviorAdmin", 2),
            ("EnableLUA", 1)
        };

        public UacPolicyGuard(IUacPolicyStore store, ILogger<UacPolicyGuard> log)
        {
            _store = store;
            _log = log;
        }

        internal int Reconcile()
        {
            int failures = 0;
            foreach (var (name, value) in Settings)
            {
                try
                {
                    int? old = _store.Read(name);
                    if (old == value) continue;
                    _store.Write(name, value);
                    if (_store.Read(name) != value)
                        throw new IOException("UAC policy read-back mismatch");
                    _log.LogWarning("UAC policy restored {Name} from {Previous} to {Value}. {Notice}",
                        name, old?.ToString() ?? "missing or invalid", value,
                        name == "EnableLUA" ? "Restart Windows to apply UAC changes." : "");
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException ||
                                           ex is System.Security.SecurityException)
                {
                    failures++;
                    _log.LogError(ex, "Unable to verify or restore UAC policy {Name}", name);
                }
            }
            return failures;
        }

        // Keep thread-bound registrations alive on a dedicated worker.
        protected override Task ExecuteAsync(CancellationToken stoppingToken) =>
            Task.Factory.StartNew(() => Run(stoppingToken), stoppingToken,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);

        private void Run(CancellationToken token)
        {
            var fallback = TimeSpan.FromMinutes(1);
            var stop = token.WaitHandle;
            while (!token.IsCancellationRequested)
            {
                using var signal = new AutoResetEvent(false);
                IDisposable? watch = null;
                try
                {
                    watch = _store.Watch(signal);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException ||
                    ex is System.Security.SecurityException || ex is EntryPointNotFoundException ||
                    ex is DllNotFoundException)
                {
                    _log.LogWarning(ex, "UAC notifications unavailable. Retrying in one minute.");
                }

                // Arm before reading to cover writes during repair. Each one-shot watch owns
                // a fresh key. Closing it before disposing the event cancels outstanding waits.
                using (watch)
                {
                    if (token.IsCancellationRequested) return;
                    Reconcile();
                    if (watch == null)
                    {
                        if (stop.WaitOne(fallback)) return;
                    }
                    else if (WaitHandle.WaitAny(new WaitHandle[] { stop, signal }, fallback) == 0)
                        return;
                }
            }
        }
    }
}
