using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Text;
using Microsoft.Extensions.Logging;

namespace Gnyida.Core
{
    /// <summary>
    /// Converts raw ETW events from UnifiedEtwSession into typed telemetry objects
    /// and feeds them into the TelemetryFusionEngine -> DetectionEngine pipeline.
    /// 
    /// Each provider has a dedicated handler method registered with UnifiedEtwSession.
    /// Handlers parse the provider-specific event payload and emit the appropriate
    /// telemetry type (ProcessTelemetry, FileActivityTelemetry, NetworkTelemetry, etc.).
    /// 
    /// DESIGN RULES:
    ///   - Handlers must be non-blocking (ETW callback thread pool is limited)
    ///   - Parse defensively (payload layouts vary by Windows build)
    ///   - Never throw from a handler (exceptions are swallowed by the session)
    ///   - Copy any data from UserData pointer before returning
    /// </summary>
    public sealed class EtwEventDispatcher : IRealtimeDnsTelemetry
    {
        private readonly TelemetryFusionEngine _fusionEngine;
        private readonly DetectionEngine _detectionEngine;
        private readonly ProcessAncestryCache _ancestryCache;
        private readonly BehavioralBaselineService? _baseline;
        private readonly DllUnloadEngine? _dllUnloadEngine;
        // 4.6.1: restored hook. The 3.6.6 monitor was never called on this line; the fix existed only in
        // the 4.2.3-4.4.4 line that was rolled back on 2026-12-26.
        private readonly CrossFilesystemExecutionMonitor? _crossFilesystem;
        private readonly ILogger<EtwEventDispatcher> _logger;
        private readonly CredentialReadTracker _credentialReads = new();
        private readonly UdpDatagramCoalescer _udpFlows = new();
        private readonly Dictionary<int, DateTime> _registryHintTimes = new();
        private readonly int SelfPid = System.Net48Environment.ProcessId;

        // Event IDs for Microsoft-Windows-Kernel-Process
        private const ushort ProcessStart = 1;
        private const ushort ProcessStop = 2;
        private const ushort ImageLoad = 5;

        // Event IDs for Microsoft-Windows-Kernel-File
        private const ushort FileCreate = 12;
        private const ushort FileDelete = 26;
        private const ushort FileRename = 15;  // SetInformation with rename class
        private const ushort FileWrite = 16;   // Write operations
        private const ushort FileNameCreate = 10;
        private const ushort FileNameDelete = 11;

        // Event IDs for Microsoft-Windows-Kernel-Registry
        private const ushort RegCreateKey = 1;
        private const ushort RegOpenKey = 2;
        private const ushort RegDeleteKey = 3;
        private const ushort RegSetValue = 5;
        private const ushort RegDeleteValue = 6;

        // Event IDs for Microsoft-Windows-DNS-Client
        // Provider manifest: 1001/1002 are server configuration events, not queries.
        internal const ushort DnsQueryStart = 3006;
        internal const ushort DnsQueryComplete = 3008;
        public event Action<string>? DnsQueryObserved;
        private UnifiedEtwSession? _session;
        public bool IsDnsProviderActive => _session?.IsProviderActive(UnifiedEtwSession.Providers.DnsClient) == true;

        // Event IDs for Microsoft-Windows-PowerShell
        private const ushort ScriptBlockLogging = 4104;

        // Event IDs for Microsoft-Windows-TaskScheduler
        private const ushort TaskCreated = 106;
        private const ushort TaskUpdated = 140;
        private const ushort TaskDeleted = 141;

        // Event IDs for Firewall
        private const ushort FirewallRuleAdded = 2004;
        private const ushort FirewallRuleModified = 2005;
        private const ushort FirewallRuleDeleted = 2006;

        // Event IDs for Kernel-Network (TCP/IP + UDP)
        private const ushort TcpConnect = 12; // TcpIp/Connect
        private const ushort TcpDisconnect = 14;
        private const ushort TcpAccept = 15;
        private const ushort UdpSendIpv4 = 42; // UdpIp/SendIPV4
        private const ushort UdpRecvIpv4 = 43; // UdpIp/RecvIPV4
        private const ushort UdpSendIpv6 = 56;
        private const ushort UdpRecvIpv6 = 57;

        public EtwEventDispatcher(
            TelemetryFusionEngine fusionEngine,
            DetectionEngine detectionEngine,
            ProcessAncestryCache ancestryCache,
            ILogger<EtwEventDispatcher> logger,
            BehavioralBaselineService? baseline = null,
            DllUnloadEngine? dllUnloadEngine = null,
            CrossFilesystemExecutionMonitor? crossFilesystem = null)
        {
            _crossFilesystem = crossFilesystem;
            _fusionEngine = fusionEngine;
            _detectionEngine = detectionEngine;
            _ancestryCache = ancestryCache;
            _baseline = baseline;
            _dllUnloadEngine = dllUnloadEngine;
            _logger = logger;
            ModuleProvenance.ParentResolver = pid => _ancestryCache.GetProcessInfo(pid).parentId;
        }

        /// <summary>
        /// Registers all provider handlers with the unified ETW session.
        /// Call this before UnifiedEtwSession.StartAsync().
        /// </summary>
        public void RegisterHandlers(UnifiedEtwSession session)
        {
            _session = session;
            session.RegisterHandler(UnifiedEtwSession.Providers.KernelProcess, OnKernelProcessEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.KernelFile, OnKernelFileEvent);
            session.SetFileReadAdmission(_credentialReads);
            session.RegisterHandler(UnifiedEtwSession.Providers.KernelRegistry, OnKernelRegistryEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.DnsClient, OnDnsClientEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.ThreatIntelligence, OnThreatIntelEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.PowerShell, OnPowerShellEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.Firewall, OnFirewallEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.TaskScheduler, OnTaskSchedulerEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.KernelNetwork, OnKernelNetworkEvent);
            session.RegisterHandler(UnifiedEtwSession.Providers.WmiActivity, OnWmiActivityEvent);
        }

        // 
        // Process Events (Microsoft-Windows-Kernel-Process)
        // 

        private long _lastSlowProcessLaneTicks;
        private void OnKernelProcessEvent(EtwRawEvent evt)
        {
            long started = Stopwatch.GetTimestamp();
            EtwProcessStartStageTimings? processStartTimings = null;
            try
            {
                if (evt.EventId == ProcessStart) processStartTimings = HandleProcessStart(evt);
                else if (evt.EventId == ImageLoad) HandleImageLoad(evt);
                else if (evt.EventId == ProcessStop) HandleProcessStop(evt);
            }
            finally
            {
                // A slow handler is what lets the single process/image worker fall behind and overflow its lane.
                long now = Stopwatch.GetTimestamp();
                double ms = (now - started) * 1000.0 / Stopwatch.Frequency;
                long last = Interlocked.Read(ref _lastSlowProcessLaneTicks);
                if (ms >= 100 && now - last > Stopwatch.Frequency * 30 &&
                    Interlocked.CompareExchange(ref _lastSlowProcessLaneTicks, now, last) == last)
                    _logger.LogWarning("[EtwEventDispatcher] Slow process/image handler: event {EventId} for PID {Pid} took {Ms:F0} ms; process-start stages (ms): imagePath={ImagePathMs}, parentLookup={ParentLookupMs}, baseline={BaselineMs}, creationTime={CreationTimeMs}, fusion={FusionMs}, detectionSubmit={DetectionSubmitMs}",
                        evt.EventId, evt.ProcessId, ms,
                        processStartTimings?.ImagePathMs ?? 0,
                        processStartTimings?.ParentLookupMs ?? 0,
                        processStartTimings?.BaselineMs ?? 0,
                        processStartTimings?.CreationTimeMs ?? 0,
                        processStartTimings?.FusionMs ?? 0,
                        processStartTimings?.DetectionSubmitMs ?? 0);
            }
        }
        private void HandleProcessStop(EtwRawEvent evt)
        {
            // Evict the dead PID from MappedModuleCache so its image ranges don't
            // accumulate forever (PIDs are recycled; stale entries are misleading).
            int pid = evt.ProcessId;
            if (pid <= 4) return;
            MappedModuleCache.Remove(pid);
        }

        private void HandleImageLoad(EtwRawEvent evt)
        {
            int pid = evt.ProcessId;
            if (pid <= 4) return;
            // A late module load is how a sacrificial DLL is brought in before its code is overwritten. The
            // Threat-Intelligence provider would report the write, but it is denied on an install without a protected
            // anti-malware process, so this provider (which is available) nominates the process for a module check.
            // One dictionary write: nothing is inspected on the ETW callback thread.
            if (pid != SelfPid) InjectionSuspectBoard.MarkWeak(pid, InjectionSuspectBoard.MarkKind.ImageLoad);
            if (_dllUnloadEngine == null) return;
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < IntPtr.Size + 4) return;
            ulong imageBase = (ulong)Marshal.ReadIntPtr(evt.UserData, 0);
            uint imageSize = unchecked((uint)Marshal.ReadInt32(evt.UserData, IntPtr.Size));
            // The service's own address ranges are never a threat-intel attribution target and it loads
            // modules continuously (JIT, resources, signature checks), so don't track them here. Ranges are
            // still enumerated on demand. The image load itself still goes to DllUnloadEngine below, so
            // a module injected into Gnyida stays visible.
            if (imageBase != 0 && pid != SelfPid)
                MappedModuleCache.Add(pid, imageBase, imageSize);

            int nameOff = IntPtr.Size == 8 ? 32 : 20;
            if (evt.UserDataLength <= nameOff) return;
            string path = TryExtractUnicodeString(evt.UserData, nameOff, evt.UserDataLength - nameOff);
            if (string.IsNullOrEmpty(path) || (path.IndexOf('\\') < 0 && path.IndexOf('/') < 0))
                return;
            if (path.StartsWith(@"\??\", StringComparison.Ordinal))
                path = path.Substring(4);

            string name = "";
            try { name = _ancestryCache.GetProcessInfo(pid).name; } catch (Exception ex) { /* ImageLoad is enough */ _logger.LogDebug(ex, "[EtwEventDispatcher] HandleImageLoad failed"); }

            _ = _dllUnloadEngine.NotifyMappedModuleAsync(pid, name, path);
        }

        private EtwProcessStartStageTimings? HandleProcessStart(EtwRawEvent evt)
        {
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 24) return null;

            long imagePathMs = 0, parentLookupMs = 0, baselineMs = 0;
            long creationTimeMs = 0, fusionMs = 0, detectionSubmitMs = 0;

            int pid = Marshal.ReadInt32(evt.UserData, 0);
            int parentPid = Marshal.ReadInt32(evt.UserData, 12);

            if (pid <= 4) return null;

            // Resolve process details via PID (more reliable than variable-length ETW payload)
            long phaseStarted = Stopwatch.GetTimestamp();
            string imagePath = SecurityValidation.GetProcessImagePath(pid) ?? "";
            imagePathMs = ElapsedMilliseconds(phaseStarted);
            string processName = !string.IsNullOrEmpty(imagePath) ? Path.GetFileName(imagePath) : "";

            if (string.IsNullOrEmpty(processName))
            {
                phaseStarted = Stopwatch.GetTimestamp();
                try { processName = ReadProcessName(pid); } catch { return null; }
                finally { imagePathMs += ElapsedMilliseconds(phaseStarted); }
            }

            // Resolve parent
            string parentName = "";
            phaseStarted = Stopwatch.GetTimestamp();
            try { parentName = _ancestryCache.GetProcessInfo(parentPid).name; } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] HandleProcessStart failed"); }
            finally { parentLookupMs = ElapsedMilliseconds(phaseStarted); }

            // Update baseline
            phaseStarted = Stopwatch.GetTimestamp();
            _baseline?.RecordProcess(processName, imagePath, pid, parentName);
            baselineMs = ElapsedMilliseconds(phaseStarted);

            // Emit telemetry
            var telemetry = new ProcessTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                CreationTime = GetProcessCreationTime(pid, _logger, out creationTimeMs),
                ParentProcessId = parentPid,
                ParentProcessName = parentName,
                ImagePath = imagePath,
                CommandLine = "", // Command line resolved by WMI fallback or ProcessAncestryCache
                Timestamp = evt.Timestamp
            };

            phaseStarted = Stopwatch.GetTimestamp();
            var context = _fusionEngine.FeedEvent(telemetry);
            fusionMs = ElapsedMilliseconds(phaseStarted);
            phaseStarted = Stopwatch.GetTimestamp();
            _detectionEngine.SubmitTelemetry(context);
            detectionSubmitMs = ElapsedMilliseconds(phaseStarted);
            // Network share / WSL / container execution (Tier2 observe). Local paths return at once;
            // remote ones are analyzed off this ETW worker with a small in-flight bound.
            _crossFilesystem?.QueueProcessCreation(imagePath, pid, parentName);

            if (!string.IsNullOrEmpty(imagePath) &&
                !imagePath.StartsWith(@"\\", StringComparison.Ordinal) &&
                imagePath.Length > 3 &&
                !File.Exists(imagePath))
            {
                _ = _detectionEngine.EmitAsync(new DetectionEvent
                {
                    RuleName = "Process Hollowing: Image File Missing",
                    Evidence = $"Process '{processName}' (PID {pid}) image path '{imagePath}' does not exist on disk",
                    Reasoning = "Possible hollowing indicator (T1055.012). Observe-first LogOnly until " +
                                "corroborating behavioral signals prove malice.",
                    Confidence = 0.75,
                    Tier = DetectionTier.Tier2Indicator,
                    AuthorizedResponse = ResponseAction.LogOnly,
                    ProcessName = processName,
                    ProcessId = pid,
                    Metadata = new Dictionary<string, string>
                    {
                        ["WeakObserveSeed"] = "true",
                        ["ImagePath"] = imagePath
                    }
                });
            }

            // These stage measurements explain which synchronous process-start operation held the
            // dedicated ETW process/image worker when its existing slow-handler warning fires.
            return new EtwProcessStartStageTimings
            {
                ImagePathMs = imagePathMs,
                ParentLookupMs = parentLookupMs,
                BaselineMs = baselineMs,
                CreationTimeMs = creationTimeMs,
                FusionMs = fusionMs,
                DetectionSubmitMs = detectionSubmitMs
            };
        }

        private static long GetProcessCreationTime(int pid, ILogger logger, out long elapsedMs)
        {
            long started = Stopwatch.GetTimestamp();
            try { return SecurityValidation.TryGetProcessCreationTime(pid, logger); }
            finally { elapsedMs = ElapsedMilliseconds(started); }
        }

        private static long ElapsedMilliseconds(long started)
            => (long)((Stopwatch.GetTimestamp() - started) * 1000.0 / Stopwatch.Frequency);

        private sealed class EtwProcessStartStageTimings
        {
            internal long ImagePathMs { get; set; }
            internal long ParentLookupMs { get; set; }
            internal long BaselineMs { get; set; }
            internal long CreationTimeMs { get; set; }
            internal long FusionMs { get; set; }
            internal long DetectionSubmitMs { get; set; }
        }

        // 
        // File Events (Microsoft-Windows-Kernel-File)
        // 

        private void OnKernelFileEvent(EtwRawEvent evt)
        {
            var sensitiveRead = _credentialReads.Observe(evt);
            if (sensitiveRead != null)
            {
                var readContext = _fusionEngine.FeedEvent(new FileActivityTelemetry
                {
                    ProcessId = evt.ProcessId, ProcessName = "", Timestamp = evt.Timestamp,
                    FilePath = sensitiveRead, OperationType = "READ"
                });
                _detectionEngine.SubmitTelemetry(readContext);
                return;
            }
            // NameCreate/NameDelete carry the path. FileCreate/Rename/Delete are
            // FileObject-only and still caused extract+alloc traffic (hard faults).
            if (evt.EventId != FileNameCreate && evt.EventId != FileNameDelete)
                return;

            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 4) return;

            string operationType = evt.EventId switch
            {
                FileNameCreate or FileCreate => "CREATE",
                FileNameDelete or FileDelete => "DELETE",
                FileRename => "RENAME",
                FileWrite => "WRITE",
                _ => "UNKNOWN"
            };

            // Most file-name traffic is outside the scanner's security scope. Parse
            // and filter before live identity resolution (which may open processes).
            string filePath = TryExtractFilePath(evt);
            if (string.IsNullOrEmpty(filePath) || !SecurityFileScope.IsFileEventRelevantByExtension(filePath)) return;

            // Remember who created a DLL in a Temp folder, so an installer that loads the helper DLLs it
            // extracted itself is not killed as a sideload victim (DllUnloadEngine). No-op for other paths.
            if (evt.EventId == FileNameCreate)
                ModuleProvenance.RecordCreate(filePath, evt.ProcessId);

            // Resolve the process that caused the file event
            int pid = evt.ProcessId;
            string processName = "";
            try
            {
                var info = _ancestryCache.GetProcessInfo(pid);
                processName = info.name;
            }
            catch
            {
                try { processName = ReadProcessName(pid); } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnKernelFileEvent failed"); }
            }

            if (string.IsNullOrEmpty(processName)) return;

            // File path extraction from ETW payload is provider-specific.
            // Microsoft-Windows-Kernel-File uses opaque FileObject pointers in some events.
            // For high-value events (NameCreate/NameDelete), the filename is in UserData.
            var telemetry = new FileActivityTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                FilePath = filePath,
                OperationType = operationType,
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);
        }

        // 
        // Registry Events (Microsoft-Windows-Kernel-Registry)
        // 

        private void OnKernelRegistryEvent(EtwRawEvent evt)
        {
            if (evt.EventId != RegSetValue && evt.EventId != RegCreateKey &&
                evt.EventId != RegDeleteKey && evt.EventId != RegDeleteValue)
                return;

            // These path-less events only refresh an eight-second WMI host hint;
            // they do not feed registry-write detections. Resolve a PID at most
            // once a second, rather than opening processes on every registry write.
            if (!AdmitRegistryHint(evt.ProcessId, evt.Timestamp))
            {
                _session?.RecordCoalescedRegistryHint();
                return;
            }
            // These events have no key path; record only a weak WMI host hint.
            int pid = evt.ProcessId;
            string processName = "";
            try { processName = _ancestryCache.GetProcessInfo(pid).name; } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnKernelRegistryEvent failed"); }
            if (string.IsNullOrEmpty(processName))
            {
                try { processName = ReadProcessName(pid); } catch { return; }
            }

            WmiHostRegistryHint.Record(pid, processName);
            // No key path in this provider payload (handle-based). Path-less SetValue
            // filled fusion and paged the service. RegistryMonitor still has paths.
        }

        internal bool AdmitRegistryHint(int processId, DateTime when)
        {
            if (processId <= 4) return false;
            if (_registryHintTimes.TryGetValue(processId, out var last) &&
                when >= last && when - last < TimeSpan.FromSeconds(1)) return false;
            if (_registryHintTimes.Count >= 4096) _registryHintTimes.Clear();
            _registryHintTimes[processId] = when;
            return true;
        }

        // 
        // DNS Events (Microsoft-Windows-DNS-Client)
        // 

        internal static string? DecodeDnsQuery(EtwRawEvent evt)
        {
            if (evt.EventId != DnsQueryStart && evt.EventId != DnsQueryComplete) return null;
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 8) return null;
            // 3006/3008 manifest templates start with a NUL-terminated Unicode QueryName.
            return WindowsDnsEventSource.NormalizeQueryName(
                TryExtractUnicodeString(evt.UserData, 0, evt.UserDataLength));
        }

        private void OnDnsClientEvent(EtwRawEvent evt)
        {
            string? queryName = DecodeDnsQuery(evt);
            if (queryName == null) return;
            if (evt.EventId == DnsQueryStart) DnsQueryObserved?.Invoke(queryName);

            int pid = evt.ProcessId;
            string processName = "";
            try { processName = _ancestryCache.GetProcessInfo(pid).name; } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnDnsClientEvent failed"); }
            if (string.IsNullOrEmpty(processName))
            {
                try { processName = ReadProcessName(pid); } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnDnsClientEvent failed"); }
            }

            var telemetry = new DnsTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                QueryName = queryName,
                EventType = evt.EventId == DnsQueryStart ? "QUERY" : "RESPONSE",
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);
        }

        // 
        // Threat Intelligence Events
        // 

        private void OnThreatIntelEvent(EtwRawEvent evt)
        {
            // Microsoft-Windows-Threat-Intelligence provides kernel-level API observation:
            // Remote allocation / thread context / section map APIs (names omitted for AV hygiene).
            // These events are the strongest injection signal available from userland.
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 8) return;

            int callerPid = evt.ProcessId;
            // Target PID is typically in the event payload at offset 0 or 4
            int targetPid = evt.UserDataLength >= 8 ? Marshal.ReadInt32(evt.UserData, 0) : 0;

            string processName = "";
            try { processName = _ancestryCache.GetProcessInfo(callerPid).name; } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnThreatIntelEvent failed"); }
            if (string.IsNullOrEmpty(processName))
            {
                try { processName = ReadProcessName(callerPid); } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnThreatIntelEvent failed"); }
            }

            var telemetry = new ThreatIntelTelemetry
            {
                ProcessName = processName,
                ProcessId = callerPid,
                TargetProcessId = targetPid,
                ApiName = $"ThreatIntel_EventId_{evt.EventId}",
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);

            // Stash the captured call stack (if any) for OFF-THREAD analysis. We must not
            // walk modules or read remote memory here: this runs on the ETW callback thread,
            // and heavy per-event work there is exactly what caused the historical LatencyMon
            // hard faults. EtwThreatIntelMonitor drains the stash on its own cadence, with a
            // per-PID cooldown, and classifies frames against loaded modules there.
            if (evt.StackFrames != null && evt.StackFrames.Length > 0)
                InjectionSuspectBoard.RecordStack(callerPid, evt.StackFrames);
        }

        // 
        // PowerShell Events (Script Block Logging)
        // 

        private void OnPowerShellEvent(EtwRawEvent evt)
        {
            // Event ID 4104 = Script Block Logging (deobfuscated content)
            if (evt.EventId != ScriptBlockLogging) return;
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 4) return;

            // 4104 v1: MessageNumber(uint32), MessageTotal(uint32), ScriptBlockText,
            // ScriptBlockId, Path. Never reinterpret the binary counters as script text.
            string scriptBlock = PowerShellScriptBlockPayload.Read(evt, out bool fragment);
            if (string.IsNullOrEmpty(scriptBlock)) return;

            int pid = evt.ProcessId;
            string processName = "powershell.exe";
            try { processName = ReadProcessName(pid); } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnPowerShellEvent failed"); }

            // Feed as a ProcessTelemetry with the script block as the command line
            // This allows existing detection rules (ReverseShellRule, AttackToolsRule) to evaluate it
            var telemetry = new ProcessTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                CommandLine = scriptBlock,
                IsScriptBlockText = true,
                IsScriptBlockFragment = fragment,
                ImagePath = "",
                ParentProcessName = "",
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);
        }

        // 
        // Firewall Events
        // 

        private void OnFirewallEvent(EtwRawEvent evt)
        {
            if (evt.EventId != FirewallRuleAdded && evt.EventId != FirewallRuleModified &&
                evt.EventId != FirewallRuleDeleted)
                return;

            // Firewall rule changes - emit a detection signal for monitors to correlate
            string action = evt.EventId switch
            {
                FirewallRuleAdded => "RULE_ADDED",
                FirewallRuleModified => "RULE_MODIFIED",
                FirewallRuleDeleted => "RULE_DELETED",
                _ => "UNKNOWN"
            };

            _detectionEngine.SubmitTelemetry(new FusedTelemetryContext
            {
                TriggeringEvent = new FirewallTelemetry
                {
                    ProcessId = evt.ProcessId,
                    ProcessName = "",
                    Action = action,
                    Timestamp = evt.Timestamp
                }
            });
        }

        // 
        // Task Scheduler Events
        // 

        private void OnTaskSchedulerEvent(EtwRawEvent evt)
        {
            if (evt.EventId != TaskCreated && evt.EventId != TaskUpdated && evt.EventId != TaskDeleted)
                return;

            string action = evt.EventId switch
            {
                TaskCreated => "TASK_CREATED",
                TaskUpdated => "TASK_UPDATED",
                TaskDeleted => "TASK_DELETED",
                _ => "UNKNOWN"
            };

            _detectionEngine.SubmitTelemetry(new FusedTelemetryContext
            {
                TriggeringEvent = new TaskSchedulerTelemetry
                {
                    ProcessId = evt.ProcessId,
                    ProcessName = "",
                    Action = action,
                    Timestamp = evt.Timestamp
                }
            });
        }

        // 
        // Network Events (Microsoft-Windows-Kernel-Network / TCPIP)
        // 

        private void OnKernelNetworkEvent(EtwRawEvent evt)
        {
            bool udp = evt.EventId == UdpSendIpv4 || evt.EventId == UdpRecvIpv4 ||
                       evt.EventId == UdpSendIpv6 || evt.EventId == UdpRecvIpv6;
            bool tcp = evt.EventId == TcpConnect || evt.EventId == TcpAccept;
            if (!udp && !tcp) return;
            if (evt.UserData == IntPtr.Zero || evt.UserDataLength < 16) return;

            try
            {
                if (udp)
                    HandleUdpNetworkEvent(evt);
                else
                    HandleTcpNetworkEvent(evt);
            }
            catch (Exception ex) { /* ETW callback must never throw */ _logger.LogDebug(ex, "[EtwEventDispatcher] OnKernelNetworkEvent failed"); }
        }

        /// <summary>Bytes of the TcpIp IPv4 payload this parser reads: PID(4) size(4) daddr(4) saddr(4) dport(2).</summary>
        internal const int TcpIpv4MinPayload = 18;

        /// <summary>
        /// Parses a Kernel-Network TcpIp/Connect or TcpIp/Accept IPv4 payload
        /// (TcpIp_TypeGroup: PID(4) size(4) daddr(4) saddr(4) dport(2) sport(2) ...).
        /// Earlier releases read the port at offset 12, which is the first half of saddr, and used only
        /// the header PID, which Kernel-Network often reports as 0. Like the UDP path, the payload PID is
        /// used when the header PID is 0-4, and a real header PID is never replaced.
        /// Returns false for short payloads and for unspecified or loopback peers.
        /// Pure (InternalsVisibleTo Gnyida.Tests).
        /// </summary>
        internal static bool TryParseTcpIpv4(byte[] payload, int headerPid,
            out int pid, out string remoteAddress, out ushort remotePort)
        {
            pid = headerPid; remoteAddress = ""; remotePort = 0;
            if (payload == null || payload.Length < TcpIpv4MinPayload) return false;

            if (pid <= 4)
            {
                int payloadPid = BitConverter.ToInt32(payload, 0);
                if (payloadPid > 4) pid = payloadPid;
            }

            byte b1 = payload[8], b2 = payload[9], b3 = payload[10], b4 = payload[11];
            if ((b1 | b2 | b3 | b4) == 0) return false;            // 0.0.0.0
            if (b1 == 127) return false;                            // loopback
            remoteAddress = b1 + "." + b2 + "." + b3 + "." + b4;
            remotePort = (ushort)((payload[16] << 8) | payload[17]); // network byte order
            return true;
        }

        private void HandleTcpNetworkEvent(EtwRawEvent evt)
        {
            if (evt.UserDataLength < TcpIpv4MinPayload) return;
            var payload = new byte[TcpIpv4MinPayload];
            Marshal.Copy(evt.UserData, payload, 0, TcpIpv4MinPayload);
            if (!TryParseTcpIpv4(payload, evt.ProcessId, out int pid, out string remoteAddr, out ushort remotePort))
                return;

            string processName = ResolveEtwProcessName(pid);

            var telemetry = new NetworkTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                RemoteAddress = remoteAddr,
                RemotePort = remotePort,
                Protocol = "TCP",
                State = evt.EventId == TcpConnect ? "CONNECT" : "ACCEPT",
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);
        }

        /// <summary>
        /// UdpIp_TypeGroup1: PID(4) size(4) daddr(4) saddr(4) dport(2) sport(2) ...
        /// Kernel-Network often reports session PID 0; the payload PID is then the
        /// only attribution. Never clobber a real evt.ProcessId with offset-0 garbage.
        /// </summary>
        private void HandleUdpNetworkEvent(EtwRawEvent evt)
        {
            bool ipv6 = evt.EventId == UdpSendIpv6 || evt.EventId == UdpRecvIpv6;
            // Remote port sits at offset 16 (IPv4) or 40 (IPv6) and is two bytes wide.
            if (evt.UserDataLength < (ipv6 ? 42 : 18)) return;
            int pid = evt.ProcessId;
            if (pid <= 4 && evt.UserDataLength >= 4)
            {
                int payloadPid = Marshal.ReadInt32(evt.UserData, 0);
                if (payloadPid > 4)
                    pid = payloadPid;
            }

            // Read the endpoint as raw integers first. Repeated datagrams to one endpoint are
            // dropped here, before any string, process-name or fusion work (see UdpDatagramCoalescer).
            ulong addressHigh, addressLow;
            ushort remotePort;
            if (ipv6)
            {
                addressHigh = unchecked((ulong)Marshal.ReadInt64(evt.UserData, 8));
                addressLow = unchecked((ulong)Marshal.ReadInt64(evt.UserData, 16));
                remotePort = (ushort)Marshal.ReadInt16(evt.UserData, 40);
            }
            else
            {
                addressHigh = 0;
                addressLow = unchecked((uint)Marshal.ReadInt32(evt.UserData, 8));
                remotePort = (ushort)Marshal.ReadInt16(evt.UserData, 16);
            }
            remotePort = (ushort)((remotePort >> 8) | (remotePort << 8));

            // 0.0.0.0, 127.0.0.1, :: and ::1 (little-endian integer forms of the address bytes).
            bool unspecifiedOrLoopback = ipv6
                ? addressHigh == 0 && (addressLow == 0 || addressLow == 0x0100000000000000UL)
                : addressLow == 0 || addressLow == 0x0100007FUL;
            if (unspecifiedOrLoopback) return;

            bool send = evt.EventId == UdpSendIpv4 || evt.EventId == UdpSendIpv6;
            if (!_udpFlows.TryAdmit(new UdpFlowKey(pid, addressHigh, addressLow, remotePort, send)))
            {
                _session?.RecordCoalescedUdpDatagram();
                return;
            }

            string remoteAddr;
            if (ipv6)
            {
                var addr = new byte[16];
                Marshal.Copy(IntPtr.Add(evt.UserData, 8), addr, 0, 16);
                remoteAddr = new System.Net.IPAddress(addr).ToString();
            }
            else
            {
                remoteAddr = new System.Net.IPAddress(BitConverter.GetBytes((uint)addressLow)).ToString();
            }
            string processName = ResolveEtwProcessName(pid);
            var telemetry = new NetworkTelemetry
            {
                ProcessName = processName,
                ProcessId = pid,
                RemoteAddress = remoteAddr,
                RemotePort = remotePort,
                Protocol = "UDP",
                State = (evt.EventId == UdpSendIpv4 || evt.EventId == UdpSendIpv6) ? "SEND" : "RECV",
                Timestamp = evt.Timestamp
            };

            var context = _fusionEngine.FeedEvent(telemetry);
            _detectionEngine.SubmitTelemetry(context);
        }

        private static string ReadProcessName(int pid)
        {
            // Dispose even when the process exits during the lookup. Repeated ETW
            // lookups must not leave process resources waiting for finalization.
            using var process = Process.GetProcessById(pid);
            return process.ProcessName;
        }

        private string ResolveEtwProcessName(int pid)
        {
            string processName = "";
            try { processName = _ancestryCache.GetProcessInfo(pid).name; } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] ResolveEtwProcessName failed"); }
            if (string.IsNullOrEmpty(processName) ||
                processName.Equals("unknown", StringComparison.OrdinalIgnoreCase))
            {
                try { processName = ReadProcessName(pid); } catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] ResolveEtwProcessName failed"); }
            }
            return processName ?? "";
        }

        // 
        // WMI-Activity (Microsoft-Windows-WMI-Activity) - v2.2.8
        // Event 5859 temporary consumer, 5860/5861 permanent consumer / binding.
        // 

        private const ushort WmiTempConsumer = 5859;
        private const ushort WmiPermConsumer = 5860;
        private const ushort WmiPermBinding = 5861;

        private void OnWmiActivityEvent(EtwRawEvent evt)
        {
            if (evt.EventId != WmiTempConsumer && evt.EventId != WmiPermConsumer &&
                evt.EventId != WmiPermBinding)
                return;

            string payload = "";
            if (evt.UserData != IntPtr.Zero && evt.UserDataLength >= 4)
                payload = TryExtractUnicodeString(evt.UserData, 0, evt.UserDataLength) ?? "";

            int pid = evt.ProcessId;
            if (pid <= 4)
                pid = WmiPersistenceSignals.TryGetLiveWmiHostPid();

            string processName = "WmiPrvSE.exe";
            try
            {
                if (pid > 4)
                    processName = ReadProcessName(pid);
            }
            catch (Exception ex) { _logger.LogDebug(ex, "[EtwEventDispatcher] OnWmiActivityEvent failed"); }

            bool permanent = evt.EventId == WmiPermConsumer || evt.EventId == WmiPermBinding;
            bool hostile = WmiPersistenceSignals.LooksHostile(payload);
            if (hostile)
                WmiPersistenceSignals.MarkHostileObserved();

            var detection = new DetectionEvent
            {
                RuleName = permanent
                    ? (hostile
                        ? "WMI Persistence: Hostile Event Subscription"
                        : "WMI-Activity: Permanent Consumer")
                    : "WMI-Activity: Temporary Consumer",
                Evidence = $"WMI-Activity Event {evt.EventId} PID={pid} payload='{(payload.Length > 200 ? payload.Substring(0, 200) : payload)}'",
                Reasoning = permanent
                    ? "Microsoft-Windows-WMI-Activity reported a permanent event consumer or filter-to-consumer binding (T1546.003). Polling WmiPersistenceMonitor is the fallback; this is the ~50ms path."
                    : "Temporary WMI event consumer registered. Observe fuel unless the payload is an executable LOLBin.",
                Confidence = hostile ? 0.92 : (permanent ? 0.78 : 0.55),
                Tier = hostile ? DetectionTier.Tier1Behavioral : DetectionTier.Tier2Indicator,
                AuthorizedResponse = ResponseAction.LogOnly,
                ProcessName = processName,
                ProcessId = pid,
                SignalType = SignalType.SecurityEvasion,
                // Terminal WmiPersistence for both permanent branches: hostile ->
                // "WMI Persistence: Hostile Event Subscription" and non-hostile ->
                // "WMI-Activity: Permanent Consumer" both match WmiPersistence fragments.
                // The temporary branch matches no fragment and stays non-terminal today.
                Family = permanent ? (TerminalFamily?)TerminalFamily.WmiPersistence : null,
                Metadata = new Dictionary<string, string>
                {
                    { "WmiActivityEventId", evt.EventId.ToString() },
                    { "HostileConsumer", hostile ? "true" : "false" },
                }
            };

            try { _ = _detectionEngine.EmitAsync(detection); }
            catch (Exception ex) { _logger.LogWarning(ex, "[EtwEventDispatcher] OnWmiActivityEvent failed"); }
        }

        // 
        // Helpers
        // 

        private static string TryExtractFilePath(EtwRawEvent evt)
        {
            // Kernel-File NameCreate/NameDelete events include the filename in UserData
            // Layout: FileObject(8) + IRQL(1) + ... + FileName(UnicodeString)
            // Simplified: try to read a Unicode string starting after the first 8 bytes
            if (evt.UserDataLength < 16) return "";
            return TryExtractUnicodeString(evt.UserData, 8, evt.UserDataLength - 8);
        }

        private static string TryExtractUnicodeString(IntPtr data, int offset, int maxBytes)
        {
            try
            {
                if (data == IntPtr.Zero || maxBytes <= 0) return "";

                // Scan for a null-terminated Unicode string starting at offset
                int remaining = maxBytes - offset;
                if (remaining <= 0) return "";

                int maxChars = Math.Min(remaining / 2, SecurityFileScope.MaxEtwPathChars);
                var sb = new StringBuilder(maxChars);

                for (int i = 0; i < maxChars; i++)
                {
                    char c = (char)Marshal.ReadInt16(data, offset + i * 2);
                    if (c == '\0') break;
                    if (c < 32 && c != '\t') break; // Non-printable = corrupt
                    sb.Append(c);
                }

                return sb.Length > 0 ? sb.ToString() : "";
            }
            catch { return ""; }
        }
    }

    // 
    // New Telemetry Types for ETW-sourced events
    // 

    /// <summary>Registry operation telemetry from Kernel-Registry ETW provider.</summary>
    public class RegistryTelemetry : TelemetryEvent
    {
        public string OperationType { get; set; } = "";
        public string KeyPath { get; set; } = "";
        public string ValueName { get; set; } = "";
    }

    /// <summary>DNS query telemetry from DNS-Client ETW provider.</summary>
    public class DnsTelemetry : TelemetryEvent
    {
        public string QueryName { get; set; } = "";
        public string EventType { get; set; } = ""; // QUERY or RESPONSE
        public string ResponseData { get; set; } = "";
    }

    /// <summary>Firewall rule change telemetry.</summary>
    public class FirewallTelemetry : TelemetryEvent
    {
        public string Action { get; set; } = "";
        public string RuleName { get; set; } = "";
    }

    /// <summary>Task Scheduler operation telemetry.</summary>
    public class TaskSchedulerTelemetry : TelemetryEvent
    {
        public string Action { get; set; } = "";
        public string TaskName { get; set; } = "";
        public string TaskPath { get; set; } = "";
    }
}
