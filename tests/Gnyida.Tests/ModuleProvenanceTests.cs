using System;
using System.Collections.Generic;
using Gnyida.Core;
using Xunit;

namespace Gnyida.Tests
{
    [CollectionDefinition("ModuleProvenance", DisableParallelization = true)]
    public sealed class ModuleProvenanceCollection { }

    /// <summary>
    /// Installer self-extraction (a process loading a DLL it, or its parent installer, wrote to Temp)
    /// is downgraded to review; every other user-writable-drop load keeps kill authority.
    /// </summary>
    [Collection("ModuleProvenance")]
    public sealed class ModuleProvenanceTests : IDisposable
    {
        private const int Installer = 4100;
        private const int Child = 4200;
        private const int Other = 4300;
        private const string NsisPlugin = @"C:\Users\m\AppData\Local\Temp\nsa1B2.tmp\System.dll";
        private const string InstallerExe = @"C:\Users\m\Downloads\tool-setup.exe";
        private const string ChildExe = @"C:\Users\m\AppData\Local\Temp\is-ABC.tmp\setup.tmp";

        private readonly Dictionary<int, long> _created = new()
        {
            [Installer] = 1000, [Child] = 2000, [Other] = 3000
        };
        private readonly Dictionary<int, int> _parents = new()
        {
            [Child] = Installer, [Installer] = 900, [Other] = 900
        };
        private DateTime _now = new(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);

        public ModuleProvenanceTests()
        {
            ModuleProvenance.ResetForTests();
            ModuleProvenance.CreationTimeResolver = pid => _created.TryGetValue(pid, out var t) ? t : 0;
            ModuleProvenance.ParentResolver = pid => _parents.TryGetValue(pid, out var p) ? p : 0;
            ModuleProvenance.UtcNow = () => _now;
        }

        public void Dispose() => ModuleProvenance.ResetForTests();

        [Fact]
        public void SameProcess_ThatExtractedTheDll_IsSelfExtracted()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            Assert.True(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Fact]
        public void KernelDevicePath_AndDosPath_MatchTheSameFile()
        {
            ModuleProvenance.RecordCreate(@"\Device\HarddiskVolume3\Users\m\AppData\Local\Temp\nsa1B2.tmp\System.dll", Installer);
            Assert.True(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Fact]
        public void ChildOfTheInstaller_IsSelfExtracted()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            Assert.True(ModuleProvenance.IsSelfExtracted(NsisPlugin, Child, ChildExe));
        }

        [Fact]
        public void DllWrittenByAnotherProcess_IsNotSelfExtracted()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Other);
            Assert.False(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Fact]
        public void UnknownCreator_IsNotSelfExtracted()
        {
            Assert.False(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Fact]
        public void ReusedPid_IsNotSelfExtracted()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            _created[Installer] = 1500; // the PID now belongs to a different process
            Assert.False(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Fact]
        public void WindowsBinaryStartedByTheDropper_IsNotSelfExtracted()
        {
            // payload.dll written by a dropper, then "rundll32 payload.dll,Run".
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            string rundll32 = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\System32\rundll32.exe";
            Assert.False(ModuleProvenance.IsSelfExtracted(NsisPlugin, Child, rundll32));
        }

        [Fact]
        public void ExpiredRecord_IsNotSelfExtracted()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            _now += ModuleProvenance.EntryLifetime + TimeSpan.FromSeconds(1);
            Assert.False(ModuleProvenance.IsSelfExtracted(NsisPlugin, Installer, InstallerExe));
        }

        [Theory]
        [InlineData(@"C:\Users\m\AppData\Local\Temp\nsa1B2.tmp\version.dll")]   // sideload/hijack name
        [InlineData(@"C:\Users\m\AppData\Local\Temp\nsa1B2.tmp\dbghelp.dll")]
        [InlineData(@"C:\Users\m\Downloads\plugin.dll")]                       // not a Temp folder
        [InlineData(@"C:\Users\m\AppData\Local\Temp\nsa1B2.tmp\readme.txt")]   // not a module
        public void ExcludedPaths_AreNeverSelfExtracted(string module)
        {
            ModuleProvenance.RecordCreate(module, Installer);
            Assert.False(ModuleProvenance.IsSelfExtracted(module, Installer, InstallerExe));
        }

        [Fact]
        public void EngineDowngrade_AppliesOnlyToUserWritableDropVerdict()
        {
            ModuleProvenance.RecordCreate(NsisPlugin, Installer);
            var verdict = ModuleIdentity.Evaluate(InstallerExe, NsisPlugin, _ => false);
            Assert.Equal("user-writable-drop", verdict.Reason);
            Assert.True(DllUnloadEngine.IsSelfExtractedInstallerModule(verdict, Installer, InstallerExe, NsisPlugin));

            // A DLL injected into another (Program Files) process from Temp keeps kill authority.
            const string programFilesHost = @"C:\Program Files\Ceprkac\Ceprkac.exe";
            var injected = ModuleIdentity.Evaluate(programFilesHost, NsisPlugin, _ => false);
            Assert.False(DllUnloadEngine.IsSelfExtractedInstallerModule(injected, Other, programFilesHost, NsisPlugin));
        }

        [Fact]
        public void Store_IsBounded()
        {
            for (int i = 0; i < ModuleProvenance.MaxEntries + 10; i++)
                ModuleProvenance.RecordCreate(@"C:\Users\m\AppData\Local\Temp\x" + i + @"\a.dll", Installer);
            Assert.True(ModuleProvenance.Count <= ModuleProvenance.MaxEntries);
        }
    }
}
