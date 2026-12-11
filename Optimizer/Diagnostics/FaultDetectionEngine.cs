using Microsoft.Win32;
using Newtonsoft.Json;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    /// <summary>
    /// High-efficiency Parallel Multi-OS Failure Detection & Automatic Bug-Fixing Engine.
    /// Schedules heavy probes first with bounded SemaphoreSlim concurrency, gates OS-specific probes
    /// via PlatformCapabilities, records per-probe duration telemetry, deduplicates findings,
    /// and supports --fast, --parallel=N, and --dry-run simulation modes.
    /// </summary>
    internal static class FaultDetectionEngine {
        sealed class ProbeDescriptor {
            internal string Id;
            internal string Name;
            internal PlatformCapabilities RequiredCapabilities;
            internal bool Heavy;
            internal Action<List<FaultFinding>, CancellationToken> Run;
        }

        // Heavy probes are listed/scheduled first to maximize I/O overlap across workers.
        static readonly ProbeDescriptor[] Probes = new[]
        {
            // Heavy probes (skipped in --fast mode)
            new ProbeDescriptor { Id = "WIN_DISM", Name = "Windows Component Store (DISM/SFC)", RequiredCapabilities = PlatformCapabilities.WindowsDismSfc, Heavy = true, Run = ProbeComponentStoreHealth },
            new ProbeDescriptor { Id = "WIN_DISK_BSOD", Name = "NTFS Dirty Bit, Disk SMART & BSOD Crash Analysis", RequiredCapabilities = PlatformCapabilities.FileSystem | PlatformCapabilities.Registry, Heavy = true, Run = ProbeDiskDirtyAndBsodSymptoms },
            new ProbeDescriptor { Id = "WIN_PNP_DRIVERS", Name = "PnP Hardware Drivers & Device Manager Errors", RequiredCapabilities = PlatformCapabilities.WindowsWmi, Heavy = true, Run = ProbePnpDriverErrors },
            new ProbeDescriptor { Id = "UNI_DISK_SMART", Name = "SSD/HDD SMART Predictive Failure Monitor", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = true, Run = ProbeDiskSmartHealth },
            new ProbeDescriptor { Id = "WIN_BSOD_PARSER", Name = "BSOD BugCheck Stop-Code Event Analyzer", RequiredCapabilities = PlatformCapabilities.WindowsEventLog, Heavy = true, Run = ProbeBsodEventParser },
            new ProbeDescriptor { Id = "WIN_WMI", Name = "WMI Repository Consistency", RequiredCapabilities = PlatformCapabilities.WindowsWmi, Heavy = true, Run = ProbeWmiRepository },
            new ProbeDescriptor { Id = "WIN_EVENTLOG", Name = "Windows Event Log Crash Patterns", RequiredCapabilities = PlatformCapabilities.WindowsEventLog, Heavy = true, Run = ProbeWindowsCrashEvents },
            new ProbeDescriptor { Id = "POSIX_PKG", Name = "POSIX Package Manager Health", RequiredCapabilities = PlatformCapabilities.PosixPermissions | PlatformCapabilities.PackageManagement, Heavy = true, Run = ProbePosixPackageManager },
            new ProbeDescriptor { Id = "UNI_STORAGE_TEMP", Name = "Disk Space, RAM & Temp/WER Health", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = true, Run = ProbeStorageRamAndTemp },
            new ProbeDescriptor { Id = "UNI_DNS_NET", Name = "DNS Resolution, Latency & Network Stack", RequiredCapabilities = PlatformCapabilities.NetworkSockets | PlatformCapabilities.DnsResolution, Heavy = true, Run = ProbeNetworkDnsAndProxy },

            // Fast universal probes
            new ProbeDescriptor { Id = "APP_CONFIG", Name = "Optimizer Configuration Integrity", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeAppConfigIntegrity },
            new ProbeDescriptor { Id = "APP_ASSETS", Name = "Core Scripts & Assets Integrity", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeCoreAssetsIntegrity },
            new ProbeDescriptor { Id = "APP_LOG", Name = "Optimizer Runtime Error Log Analysis", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeErrorLogAnalysis },
            new ProbeDescriptor { Id = "UNI_PROC_HEALTH", Name = "Process Memory & Handle/FD Pressure", RequiredCapabilities = PlatformCapabilities.None, Heavy = false, Run = ProbeProcessPressure },
            new ProbeDescriptor { Id = "UNI_HOSTS", Name = "Hosts File Token & Permission Integrity", RequiredCapabilities = PlatformCapabilities.HostsFile, Heavy = false, Run = ProbeHostsFileIntegrity },
            new ProbeDescriptor { Id = "UNI_HOSTS_LOCK", Name = "Hosts File Read-Only Write Lock", RequiredCapabilities = PlatformCapabilities.HostsFile, Heavy = false, Run = ProbeHostsReadOnlyLock },
            new ProbeDescriptor { Id = "UNI_LOOPBACK", Name = "Localhost Loopback Resolution Integrity", RequiredCapabilities = PlatformCapabilities.DnsResolution, Heavy = false, Run = ProbeLocalhostLoopback },
            new ProbeDescriptor { Id = "UNI_CLOCK", Name = "System Clock & TLS Time Sanity", RequiredCapabilities = PlatformCapabilities.None, Heavy = false, Run = ProbeClockSanity },
            new ProbeDescriptor { Id = "UNI_PROXY_ENV", Name = "Proxy Environment Variables Audit", RequiredCapabilities = PlatformCapabilities.None, Heavy = false, Run = ProbeProxyEnvironment },
            new ProbeDescriptor { Id = "UNI_PATH", Name = "Environment PATH Hygiene & Security", RequiredCapabilities = PlatformCapabilities.EnvironmentPath, Heavy = false, Run = ProbeEnvironmentPathIntegrity },
            new ProbeDescriptor { Id = "UNI_ESSENTIALS", Name = "OS Essential Runtimes & Core Apps Audit", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeMissingOsEssentials },
            new ProbeDescriptor { Id = "UNI_PORT_CONFLICTS", Name = "TCP Socket Leaks & Port Conflict Audit", RequiredCapabilities = PlatformCapabilities.NetworkSockets, Heavy = false, Run = ProbePortAndSocketConflicts },
            new ProbeDescriptor { Id = "UNI_SOFT_CONFLICTS", Name = "Software Binary Shadowing & PATH Conflicts", RequiredCapabilities = PlatformCapabilities.EnvironmentPath, Heavy = false, Run = ProbeSoftwareAndPathConflicts },
            new ProbeDescriptor { Id = "UNI_PKG_LOCKS", Name = "Package Manager & Installer Lock Conflicts", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbePackageManagerLocks },
            new ProbeDescriptor { Id = "UNI_ZOMBIE_PROCS", Name = "Zombie & Hung Process Conflict Monitor", RequiredCapabilities = PlatformCapabilities.None, Heavy = false, Run = ProbeZombieAndHungProcesses },
            new ProbeDescriptor { Id = "UNI_MISSING_SYSFILES", Name = "Missing & Corrupted Critical OS System Files", RequiredCapabilities = PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeMissingSystemFiles },
            new ProbeDescriptor { Id = "UNI_NET_STACK", Name = "Network Stack, APIPA, WinHTTP & Winsock Symptoms", RequiredCapabilities = PlatformCapabilities.NetworkSockets, Heavy = false, Run = ProbeNetworkStackSymptoms },

            // Fast POSIX probes (Linux / macOS / BSD / UNIX)
            new ProbeDescriptor { Id = "POSIX_SERVICES", Name = "POSIX Failed Units & Services", RequiredCapabilities = PlatformCapabilities.PosixPermissions | PlatformCapabilities.ServiceManagement, Heavy = false, Run = ProbePosixFailedServices },
            new ProbeDescriptor { Id = "POSIX_RESOLV", Name = "POSIX /etc/resolv.conf Integrity", RequiredCapabilities = PlatformCapabilities.PosixResolvConf, Heavy = false, Run = ProbePosixResolvConf },
            new ProbeDescriptor { Id = "POSIX_INODES", Name = "POSIX Filesystem Inode Exhaustion", RequiredCapabilities = PlatformCapabilities.PosixInodes, Heavy = false, Run = ProbePosixInodes },
            new ProbeDescriptor { Id = "POSIX_PERMS", Name = "POSIX Critical File Permissions Audit", RequiredCapabilities = PlatformCapabilities.PosixPermissions, Heavy = false, Run = ProbePosixWorldWritableFiles },
            new ProbeDescriptor { Id = "POSIX_CONFLICTS", Name = "POSIX Shared Library, Symlink & Config Conflicts", RequiredCapabilities = PlatformCapabilities.PosixPermissions, Heavy = false, Run = ProbePosixConfigAndLibraryConflicts },
            new ProbeDescriptor { Id = "POSIX_DEEP_REPAIR", Name = "POSIX Read-Only Root, Journal Bloat & Linker Health", RequiredCapabilities = PlatformCapabilities.PosixPermissions, Heavy = false, Run = ProbePosixDeepDamage },

            // Fast Windows probes
            new ProbeDescriptor { Id = "WIN_POLICIES", Name = "Windows Policy Lockouts (HKCU & HKLM)", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeRegistryLockouts },
            new ProbeDescriptor { Id = "WIN_FIREWALL", Name = "Windows Firewall Profile Status", RequiredCapabilities = PlatformCapabilities.WindowsFirewall, Heavy = false, Run = ProbeFirewallHealth },
            new ProbeDescriptor { Id = "WIN_IFEO_SHELL", Name = "IFEO Hijacks & Explorer Shell Integrity", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeIfeoAndShell },
            new ProbeDescriptor { Id = "WIN_STARTUP", Name = "Broken Startup Entries", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.StartupManagement, Heavy = false, Run = ProbeBrokenStartupEntries },
            new ProbeDescriptor { Id = "WIN_SERVICES", Name = "Critical Windows Services & Spooler", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.ServiceManagement, Heavy = false, Run = ProbeCriticalServices },
            new ProbeDescriptor { Id = "WIN_UPDATE", Name = "Windows Update Stack Health", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.ServiceManagement, Heavy = false, Run = ProbeWindowsUpdateHealth },
            new ProbeDescriptor { Id = "WIN_PFRO", Name = "Pending File Rename Operations Lock", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbePendingFileRenames },
            new ProbeDescriptor { Id = "WIN_ICONCACHE", Name = "Explorer Icon Cache Health", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.FileSystem, Heavy = false, Run = ProbeIconCacheHealth },
            new ProbeDescriptor { Id = "WIN_TLS", Name = "Windows SCHANNEL TLS 1.2 Hardening", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeWindowsTlsHardening },
            new ProbeDescriptor { Id = "WIN_REG_CONFLICTS", Name = "Windows Registry Associations, AppInit & Orphan Conflicts", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeRegistryConflictsAndOrphans },
            new ProbeDescriptor { Id = "WIN_SHELL_COM", Name = "Shell File Associations, Userinit & Audio Stack Symptoms", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.ServiceManagement, Heavy = false, Run = ProbeShellAssociationsAndAudio },
            new ProbeDescriptor { Id = "WIN_SECURITY_UAC", Name = "UAC, Defender Policy, Time Sync & Core OS Services", RequiredCapabilities = PlatformCapabilities.Registry | PlatformCapabilities.ServiceManagement, Heavy = false, Run = ProbeSecurityUacAndCoreServices },
            new ProbeDescriptor { Id = "SEC_SMBV1_RDP", Name = "SMBv1 & RDP Network Level Authentication Hardening", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeSmbAndRdpHardening },
            new ProbeDescriptor { Id = "SEC_DEFENDER_EXCL", Name = "Windows Defender Suspicious Exclusions Audit", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbeDefenderSuspiciousExclusions },
            new ProbeDescriptor { Id = "SEC_PS_POLICY", Name = "PowerShell Execution Policy Hardening Audit", RequiredCapabilities = PlatformCapabilities.Registry, Heavy = false, Run = ProbePowerShellSecurity }
        };

        internal static Task<DiagnosticReport> ScanAllAsync(IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken), DiagnosticScanOptions options = null)
        {
            return Task.Run(() => ScanAll(progress, cancellationToken, options), cancellationToken);
        }

        internal static DiagnosticReport ScanAll(IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken), DiagnosticScanOptions options = null)
        {
            DiagnosticScanOptions opts = options ?? DiagnosticScanOptions.Default;
            int workers = opts.MaxParallelism > 0
                ? Math.Max(1, Math.Min(16, opts.MaxParallelism))
                : Math.Min(8, Math.Max(2, Environment.ProcessorCount));

            PlatformInfo platform = PlatformManager.Current;
            Stopwatch totalSw = Stopwatch.StartNew();

            ConcurrentBag<FaultFinding> rawFindings = new ConcurrentBag<FaultFinding>();
            ConcurrentBag<ProbeExecutionSummary> summaries = new ConcurrentBag<ProbeExecutionSummary>();

            // Schedule heavy probes first for optimal parallel overlap
            List<ProbeDescriptor> orderedProbes = Probes
                .OrderByDescending(p => p.Heavy)
                .ToList();

            int completed = 0;
            int total = orderedProbes.Count;

            using (SemaphoreSlim gate = new SemaphoreSlim(workers, workers))
            {
                List<Task> tasks = new List<Task>(total);
                foreach (ProbeDescriptor probe in orderedProbes)
                {
                    ProbeDescriptor current = probe;
                    tasks.Add(Task.Run(async () =>
                    {
                        if (cancellationToken.IsCancellationRequested) return;

                        if (current.Heavy && opts.FastMode)
                        {
                            summaries.Add(new ProbeExecutionSummary
                            {
                                ProbeId = current.Id,
                                ProbeName = current.Name,
                                Heavy = true,
                                Skipped = true,
                                SkipReason = "Skipped in --fast mode"
                            });
                            int step = Interlocked.Increment(ref completed);
                            progress?.Report(new DiagnosticProgress
                            {
                                CurrentStep = step,
                                TotalSteps = total,
                                CurrentProbe = current.Name,
                                StatusMessage = string.Format("Scanning ({0}/{1}): {2} [skipped: fast mode]", step, total, current.Name)
                            });
                            return;
                        }

                        if (!platform.HasCapability(current.RequiredCapabilities))
                        {
                            summaries.Add(new ProbeExecutionSummary
                            {
                                ProbeId = current.Id,
                                ProbeName = current.Name,
                                Heavy = current.Heavy,
                                Skipped = true,
                                SkipReason = "Unsupported on " + platform.Family
                            });
                            int step = Interlocked.Increment(ref completed);
                            progress?.Report(new DiagnosticProgress
                            {
                                CurrentStep = step,
                                TotalSteps = total,
                                CurrentProbe = current.Name,
                                StatusMessage = string.Format("Scanning ({0}/{1}): {2} [n/a on {3}]", step, total, current.Name, platform.Family)
                            });
                            return;
                        }

                        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                        Stopwatch probeSw = Stopwatch.StartNew();
                        List<FaultFinding> localFindings = new List<FaultFinding>();
                        string errorMsg = null;
                        try
                        {
                            if (!cancellationToken.IsCancellationRequested)
                            {
                                current.Run(localFindings, cancellationToken);
                            }
                        }
                        catch (OperationCanceledException)
                        {
                            errorMsg = "Cancelled";
                        }
                        catch (Exception ex)
                        {
                            errorMsg = ex.Message;
                            Logger.LogError("FaultDetectionEngine." + current.Id, ex.Message, ex.StackTrace);
                            SelfHealingEngine.CaptureException("FaultDetectionEngine." + current.Id, ex);
                        }
                        finally
                        {
                            probeSw.Stop();
                            gate.Release();
                        }

                        foreach (FaultFinding f in localFindings) rawFindings.Add(f);

                        summaries.Add(new ProbeExecutionSummary
                        {
                            ProbeId = current.Id,
                            ProbeName = current.Name,
                            Heavy = current.Heavy,
                            Skipped = false,
                            DurationMs = probeSw.ElapsedMilliseconds,
                            FindingsCount = localFindings.Count,
                            Error = errorMsg
                        });

                        int done = Interlocked.Increment(ref completed);
                        progress?.Report(new DiagnosticProgress
                        {
                            CurrentStep = done,
                            TotalSteps = total,
                            CurrentProbe = current.Name,
                            StatusMessage = string.Format("Scanning ({0}/{1}): {2} ({3} ms)", done, total, current.Name, probeSw.ElapsedMilliseconds)
                        });
                    }, cancellationToken));
                }

                try
                {
                    Task.WaitAll(tasks.ToArray());
                }
                catch (AggregateException agg)
                {
                    if (!agg.InnerExceptions.All(e => e is OperationCanceledException || e is TaskCanceledException))
                    {
                        foreach (Exception ex in agg.InnerExceptions)
                        {
                            if (!(ex is OperationCanceledException))
                                Logger.LogError("FaultDetectionEngine.ScanAll", ex.Message, ex.StackTrace);
                        }
                    }
                }
            }

            totalSw.Stop();
            List<FaultFinding> deduplicated = DeduplicateFindings(rawFindings);
            DiagnosticReport report = BuildReport(deduplicated, totalSw.ElapsedMilliseconds);
            report.FastMode = opts.FastMode;
            report.DryRun = opts.DryRun;
            report.WorkerCount = workers;
            report.ProbeTimings = summaries.OrderByDescending(s => s.DurationMs).ToList();
            return report;
        }

        static List<FaultFinding> DeduplicateFindings(IEnumerable<FaultFinding> findings)
        {
            Dictionary<string, FaultFinding> unique = new Dictionary<string, FaultFinding>(StringComparer.OrdinalIgnoreCase);
            foreach (FaultFinding f in findings ?? Enumerable.Empty<FaultFinding>())
            {
                if (f == null) continue;
                string key = (f.RuleId ?? string.Empty) + "|" + (f.Title ?? string.Empty);
                if (!unique.ContainsKey(key)) unique[key] = f;
            }
            return unique.Values.ToList();
        }

        internal static Task<FixOutcome> FixFindingAsync(FaultFinding finding, CancellationToken cancellationToken = default(CancellationToken), bool dryRun = false)
        {
            return Task.Run(() => FixFinding(finding, cancellationToken, dryRun), cancellationToken);
        }

        internal static FixOutcome FixFinding(FaultFinding finding, CancellationToken cancellationToken = default(CancellationToken), bool dryRun = false)
        {
            if (finding == null) return FixOutcome.Fail("No finding selected.");
            if (finding.FixAction == null) return FixOutcome.Fail("This item requires manual inspection.");
            if (finding.Status == FaultStatus.Fixed) return FixOutcome.Ok("Already fixed.");

            if (dryRun)
            {
                finding.Status = FaultStatus.Simulated;
                finding.FixResultMessage = "[DRY-RUN] Would apply: " + finding.RecommendedAction;
                return FixOutcome.DryRunOk("Would apply: " + finding.RecommendedAction);
            }

            finding.Status = FaultStatus.Fixing;
            try
            {
                FixOutcome outcome = finding.FixAction(cancellationToken) ?? FixOutcome.Fail("Repair returned no result.");
                if (outcome.Succeeded)
                {
                    finding.Status = FaultStatus.Fixed;
                    finding.FixedAt = DateTime.Now;
                    finding.FixResultMessage = outcome.Summary;
                    finding.RollbackId = outcome.RollbackId;
                    finding.RequiresRestart = outcome.RequiresRestart;
                    finding.Selected = false;
                }
                else
                {
                    finding.Status = FaultStatus.Failed;
                    finding.FixResultMessage = outcome.Summary;
                }
                return outcome;
            }
            catch (OperationCanceledException)
            {
                finding.Status = FaultStatus.Detected;
                finding.FixResultMessage = "Cancelled by user.";
                return FixOutcome.Fail("Cancelled.");
            }
            catch (Exception ex)
            {
                Logger.LogError("FaultDetectionEngine.Fix:" + finding.RuleId, ex.Message, ex.StackTrace);
                SelfHealingEngine.CaptureException("FaultDetectionEngine.Fix:" + finding.RuleId, ex);
                finding.Status = FaultStatus.Failed;
                finding.FixResultMessage = ex.Message;
                return FixOutcome.Fail(ex.Message);
            }
        }

        internal static Task<int> AutoFixAllSafeAsync(IEnumerable<FaultFinding> findings, IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken), bool dryRun = false)
        {
            return Task.Run(() =>
            {
                List<FaultFinding> targets = (findings ?? Enumerable.Empty<FaultFinding>())
                    .Where(f => f != null && f.IsSafeAutoFix && f.Status != FaultStatus.Fixed)
                    .ToList();

                int fixedCount = 0;
                for (int i = 0; i < targets.Count; i++)
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    FaultFinding item = targets[i];
                    progress?.Report(new DiagnosticProgress
                    {
                        CurrentStep = i + 1,
                        TotalSteps = targets.Count,
                        CurrentProbe = item.Title,
                        StatusMessage = string.Format("{0} ({1}/{2}): {3}", dryRun ? "Simulating" : "Auto-fixing", i + 1, targets.Count, item.Title)
                    });

                    FixOutcome outcome = FixFinding(item, cancellationToken, dryRun);
                    if (outcome.Succeeded) fixedCount++;
                }
                return fixedCount;
            }, cancellationToken);
        }

        static int GetRepairPhasePriority(FaultFinding f)
        {
            string id = (f != null && f.RuleId != null) ? f.RuleId.ToUpperInvariant() : string.Empty;
            if (id.Contains("LOCK") || id.Contains("READONLY") || id.Contains("WORLD_WRITABLE") || id.Contains("POLICY_LOCKOUT")) return 1;
            if (id.Contains("MISSING") || id.Contains("DISM") || id.Contains("WMI") || id.Contains("BSOD") || id.Contains("DIRTY")) return 2;
            if (id.StartsWith("REG_", StringComparison.Ordinal) || id.StartsWith("SEC_", StringComparison.Ordinal) || id.Contains("SHELL") || id.Contains("USERINIT")) return 3;
            if (id.StartsWith("NET_", StringComparison.Ordinal) || id.Contains("HOSTS") || id.Contains("DNS") || id.Contains("PROXY")) return 4;
            if (id.StartsWith("SVC_", StringComparison.Ordinal) || id.Contains("UPDATE") || id.Contains("AUDIO") || id.Contains("POSIX_")) return 5;
            return 6;
        }

        /// <summary>
        /// Closed-Loop Definitive Multi-Phase Repair Orchestrator:
        /// Phase 1: Full deep scan across all probes (missing files, symptoms, registry, conflicts, network, services).
        /// Phase 2: Dependency-ordered atomic repairs (SafeAuto + Moderate when includeModerate=true) with rollback checkpoints.
        /// Phase 3: Closed-loop verification re-scan (with 1 unblocked-dependency retry pass) and Before/After diff.
        /// </summary>
        internal static Task<DefinitiveRepairResult> DefinitiveRepairAsync(
            bool includeModerate = true,
            bool dryRun = false,
            bool fastMode = false,
            IProgress<DiagnosticProgress> progress = null,
            CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                Stopwatch totalSw = Stopwatch.StartNew();
                DefinitiveRepairResult result = new DefinitiveRepairResult { DryRun = dryRun };

                DiagnosticScanOptions scanOpts = new DiagnosticScanOptions { FastMode = fastMode, DryRun = dryRun, MaxParallelism = 0 };
                progress?.Report(new DiagnosticProgress { CurrentStep = 1, TotalSteps = 3, CurrentProbe = "Phase 1/3", StatusMessage = "Phase 1/3: Deep scanning all 48 probes for errors, drivers, SMART, security & missing files..." });
                DiagnosticReport before = ScanAll(progress, cancellationToken, scanOpts);
                result.BeforeScore = before.HealthScore;
                result.InitialFaultCount = before.Findings.Count(f => f.Status != FaultStatus.Fixed);
                result.ActionLog.Add(string.Format(CultureInfo.InvariantCulture, "[Phase 1] Initial scan: Score {0}/100, {1} fault(s) detected ({2} ms).",
                    before.HealthScore, result.InitialFaultCount, before.ScanDurationMs));

                if (!dryRun && PlatformManager.IsWindows && before.Findings.Any(f => f != null && f.CanAutoFix))
                {
                    if (RollbackManager.CreateWindowsSystemRestorePoint("Optimizer Definitive Repair", out string vssMsg))
                    {
                        result.ActionLog.Add("[VSS] " + vssMsg);
                    }
                }

                // Phase 2: Ordered definitive repairs
                List<FaultFinding> targets = before.Findings
                    .Where(f => f != null && f.CanAutoFix && (f.Safety == FixSafety.SafeAuto || (includeModerate && f.Safety == FixSafety.Moderate)))
                    .OrderBy(GetRepairPhasePriority)
                    .ThenByDescending(f => f.Severity)
                    .ToList();

                for (int i = 0; i < targets.Count; i++)
                {
                    if (cancellationToken.IsCancellationRequested) break;
                    FaultFinding item = targets[i];
                    progress?.Report(new DiagnosticProgress
                    {
                        CurrentStep = i + 1,
                        TotalSteps = Math.Max(1, targets.Count),
                        CurrentProbe = item.Title,
                        StatusMessage = string.Format(CultureInfo.InvariantCulture, "Phase 2/3 ({0}/{1}): {2} {3}",
                            i + 1, targets.Count, dryRun ? "[DRY-RUN]" : "Definitive repair:", item.Title)
                    });

                    FixOutcome outcome = FixFinding(item, cancellationToken, dryRun);
                    if (outcome.Succeeded)
                    {
                        result.RepairedCount++;
                        if (outcome.RequiresRestart) result.RequiresRestart = true;
                        result.ActionLog.Add("[FIXED] " + item.RuleId + " -> " + outcome.Summary);
                    }
                    else
                    {
                        result.FailedFixCount++;
                        result.ActionLog.Add("[FAILED] " + item.RuleId + " -> " + outcome.Summary);
                    }
                }

                // Phase 3: Closed-loop verification re-scan (skipped only if dryRun with zero live changes)
                DiagnosticReport after;
                if (dryRun || cancellationToken.IsCancellationRequested)
                {
                    after = BuildReport(before.Findings, before.ScanDurationMs);
                    after.FastMode = before.FastMode;
                    after.DryRun = dryRun;
                    after.WorkerCount = before.WorkerCount;
                    after.ProbeTimings = before.ProbeTimings;
                    result.VerificationDiff = new DiagnosticReportDiff { ScoreDelta = 0 };
                    result.VerifiedResolvedCount = result.RepairedCount;
                }
                else
                {
                    progress?.Report(new DiagnosticProgress { CurrentStep = 3, TotalSteps = 3, CurrentProbe = "Phase 3/3", StatusMessage = "Phase 3/3: Running post-repair verification re-scan..." });
                    after = ScanAll(null, cancellationToken, scanOpts);

                    // Unblocked-dependency retry pass (e.g. hosts unlocked -> hosts malformed line now fixable)
                    List<FaultFinding> unblocked = after.Findings
                        .Where(f => f != null && f.CanAutoFix && f.Safety == FixSafety.SafeAuto && result.ActionLog.Any(l => l.StartsWith("[FAILED] " + f.RuleId, StringComparison.Ordinal)))
                        .OrderBy(GetRepairPhasePriority)
                        .ToList();
                    if (unblocked.Count > 0 && !cancellationToken.IsCancellationRequested)
                    {
                        foreach (FaultFinding retryItem in unblocked)
                        {
                            FixOutcome retryOut = FixFinding(retryItem, cancellationToken, false);
                            if (retryOut.Succeeded)
                            {
                                result.RepairedCount++;
                                if (retryOut.RequiresRestart) result.RequiresRestart = true;
                                result.ActionLog.Add("[RETRY FIXED] " + retryItem.RuleId + " -> " + retryOut.Summary);
                            }
                        }
                        after = ScanAll(null, cancellationToken, scanOpts);
                    }

                    result.VerificationDiff = CompareReports(before, after);
                    result.VerifiedResolvedCount = result.VerificationDiff.ResolvedFindings.Count;
                }

                totalSw.Stop();
                result.AfterScore = after.HealthScore;
                result.ScoreDelta = after.HealthScore - before.HealthScore;
                result.RemainingFaultCount = after.Findings.Count(f => f.Status != FaultStatus.Fixed);
                result.TotalDurationMs = totalSw.ElapsedMilliseconds;
                result.FinalReport = after;
                result.ActionLog.Add(string.Format(CultureInfo.InvariantCulture, "[Phase 3] Verification complete: Score {0} -> {1} ({2:+#;-#;0}), {3} verified resolved, {4} remaining ({5} ms).",
                    result.BeforeScore, result.AfterScore, result.ScoreDelta, result.VerifiedResolvedCount, result.RemainingFaultCount, result.TotalDurationMs));
                return result;
            }, cancellationToken);
        }

        internal static int CalculateHealthScore(IEnumerable<FaultFinding> findings)
        {
            int score = 100;
            if (findings == null) return score;

            foreach (FaultFinding f in findings)
            {
                if (f.Status == FaultStatus.Fixed || f.Status == FaultStatus.Ignored) continue;
                switch (f.Severity)
                {
                    case FaultSeverity.Critical: score -= 18; break;
                    case FaultSeverity.Warning: score -= 8; break;
                    case FaultSeverity.Info: score -= 2; break;
                }
            }
            return Math.Max(0, Math.Min(100, score));
        }

        internal static DiagnosticReport BuildReport(List<FaultFinding> findings, long durationMs)
        {
            List<FaultFinding> ordered = (findings ?? new List<FaultFinding>())
                .OrderByDescending(f => f.Severity)
                .ThenBy(f => f.Category)
                .ToList();

            PlatformInfo platform = PlatformManager.Current;
            return new DiagnosticReport
            {
                GeneratedAt = DateTime.Now,
                OptimizerVersion = Program.GetCurrentVersionTostring(),
                OsDetails = platform.OsVersion,
                PlatformFamily = platform.Family.ToString(),
                HealthScore = CalculateHealthScore(ordered),
                ScanDurationMs = durationMs,
                CriticalCount = ordered.Count(f => f.Severity == FaultSeverity.Critical && f.Status != FaultStatus.Fixed),
                WarningCount = ordered.Count(f => f.Severity == FaultSeverity.Warning && f.Status != FaultStatus.Fixed),
                InfoCount = ordered.Count(f => f.Severity == FaultSeverity.Info && f.Status != FaultStatus.Fixed),
                FixedCount = ordered.Count(f => f.Status == FaultStatus.Fixed),
                Findings = ordered,
                RuntimeIncidents = SelfHealingEngine.GetIncidentsSnapshot()
            };
        }

        internal static DiagnosticReportDiff CompareReports(DiagnosticReport baseline, DiagnosticReport current)
        {
            DiagnosticReportDiff diff = new DiagnosticReportDiff();
            if (baseline == null || current == null) return diff;

            diff.ScoreDelta = current.HealthScore - baseline.HealthScore;
            HashSet<string> baseKeys = new HashSet<string>(
                (baseline.Findings ?? Enumerable.Empty<FaultFinding>())
                    .Where(f => f != null && f.Status != FaultStatus.Fixed)
                    .Select(f => (f.RuleId ?? string.Empty) + "|" + (f.Title ?? string.Empty)),
                StringComparer.OrdinalIgnoreCase);

            HashSet<string> currKeys = new HashSet<string>(
                (current.Findings ?? Enumerable.Empty<FaultFinding>())
                    .Where(f => f != null && f.Status != FaultStatus.Fixed)
                    .Select(f => (f.RuleId ?? string.Empty) + "|" + (f.Title ?? string.Empty)),
                StringComparer.OrdinalIgnoreCase);

            foreach (FaultFinding f in current.Findings ?? Enumerable.Empty<FaultFinding>())
            {
                if (f == null || f.Status == FaultStatus.Fixed) continue;
                string key = (f.RuleId ?? string.Empty) + "|" + (f.Title ?? string.Empty);
                if (!baseKeys.Contains(key))
                {
                    diff.NewFindings.Add(f);
                    if (f.Severity == FaultSeverity.Critical) diff.NewCriticalCount++;
                }
            }

            foreach (FaultFinding f in baseline.Findings ?? Enumerable.Empty<FaultFinding>())
            {
                if (f == null || f.Status == FaultStatus.Fixed) continue;
                string key = (f.RuleId ?? string.Empty) + "|" + (f.Title ?? string.Empty);
                if (!currKeys.Contains(key))
                {
                    diff.ResolvedFindings.Add(f);
                }
            }

            return diff;
        }

        internal static string FormatPrometheusMetrics(DiagnosticReport report)
        {
            if (report == null) return string.Empty;
            string fam = (report.PlatformFamily ?? "Unknown").Replace("\"", string.Empty);
            string host = (Environment.MachineName ?? "localhost").Replace("\"", string.Empty);
            StringBuilder sb = new StringBuilder();

            sb.AppendLine("# HELP optimizer_health_score Overall system health score (0-100)");
            sb.AppendLine("# TYPE optimizer_health_score gauge");
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_health_score{{platform=\"{0}\",host=\"{1}\"}} {2}\n", fam, host, report.HealthScore);

            sb.AppendLine("# HELP optimizer_scan_duration_ms Total parallel diagnostic scan duration in milliseconds");
            sb.AppendLine("# TYPE optimizer_scan_duration_ms gauge");
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_scan_duration_ms{{platform=\"{0}\"}} {1}\n", fam, report.ScanDurationMs);

            sb.AppendLine("# HELP optimizer_findings_total Active diagnostic findings by severity");
            sb.AppendLine("# TYPE optimizer_findings_total gauge");
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_findings_total{{severity=\"critical\"}} {0}\n", report.CriticalCount);
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_findings_total{{severity=\"warning\"}} {0}\n", report.WarningCount);
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_findings_total{{severity=\"info\"}} {0}\n", report.InfoCount);
            sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_findings_total{{severity=\"fixed\"}} {0}\n", report.FixedCount);

            if (report.ProbeTimings != null)
            {
                sb.AppendLine("# HELP optimizer_probe_duration_ms Individual diagnostic probe duration in ms");
                sb.AppendLine("# TYPE optimizer_probe_duration_ms gauge");
                foreach (ProbeExecutionSummary p in report.ProbeTimings)
                {
                    if (p == null) continue;
                    string pid = (p.ProbeId ?? "UNKNOWN").Replace("\"", string.Empty);
                    sb.AppendFormat(CultureInfo.InvariantCulture, "optimizer_probe_duration_ms{{probe=\"{0}\",skipped=\"{1}\"}} {2}\n",
                        pid, p.Skipped ? "true" : "false", p.DurationMs);
                }
            }

            return sb.ToString();
        }

        internal static string ExportReport(DiagnosticReport report, string targetPath)
        {
            if (report == null) throw new ArgumentNullException(nameof(report));

            if (targetPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                RollbackManager.WriteFileAtomically(targetPath, new UTF8Encoding(false).GetBytes(JsonConvert.SerializeObject(report, Formatting.Indented)));
                return targetPath;
            }

            if (targetPath.EndsWith(".prom", StringComparison.OrdinalIgnoreCase))
            {
                RollbackManager.WriteFileAtomically(targetPath, new UTF8Encoding(false).GetBytes(FormatPrometheusMetrics(report)));
                return targetPath;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# Optimizer Universal Failure Detection & Auto-Repair Report");
            sb.AppendLine();
            sb.AppendLine("- **Generated:** " + report.GeneratedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
            sb.AppendLine("- **Optimizer Version:** " + report.OptimizerVersion);
            sb.AppendLine("- **Platform:** " + report.PlatformFamily + " — " + report.OsDetails);
            sb.AppendLine("- **Mode:** " + (report.FastMode ? "Fast" : "Full") + (report.DryRun ? " (Dry-Run)" : string.Empty) + " | Workers: " + Math.Max(1, report.WorkerCount));
            sb.AppendLine("- **Health Score:** " + report.HealthScore + "/100");
            sb.AppendLine("- **Scan Duration:** " + report.ScanDurationMs + " ms");
            sb.AppendLine("- **Summary:** " + report.CriticalCount + " critical, " + report.WarningCount + " warning, " + report.InfoCount + " info, " + report.FixedCount + " fixed");
            sb.AppendLine();

            sb.AppendLine("## Detected Findings");
            if (report.Findings.Count == 0)
            {
                sb.AppendLine("No faults detected.");
            }
            else
            {
                foreach (FaultFinding f in report.Findings)
                {
                    sb.AppendLine(string.Format("### [{0}] {1} ({2} | {3})", f.Severity, f.Title, f.Category, f.Status));
                    sb.AppendLine("- **Rule:** `" + f.RuleId + "`");
                    sb.AppendLine("- **Description:** " + f.Description);
                    sb.AppendLine("- **Root Cause:** " + f.RootCause);
                    if (!string.IsNullOrWhiteSpace(f.Evidence)) sb.AppendLine("- **Evidence:** " + f.Evidence);
                    sb.AppendLine("- **Recommended Action:** " + f.RecommendedAction);
                    if (!string.IsNullOrWhiteSpace(f.FixResultMessage)) sb.AppendLine("- **Repair Outcome:** " + f.FixResultMessage);
                    sb.AppendLine();
                }
            }

            if (report.ProbeTimings != null && report.ProbeTimings.Count > 0)
            {
                sb.AppendLine("## Probe Execution Telemetry");
                sb.AppendLine("| Probe | Status | Duration (ms) | Findings |");
                sb.AppendLine("| --- | --- | ---: | ---: |");
                foreach (ProbeExecutionSummary p in report.ProbeTimings)
                {
                    string status = p.Skipped ? ("Skipped (" + p.SkipReason + ")") : (string.IsNullOrEmpty(p.Error) ? "OK" : "Error: " + p.Error);
                    sb.AppendLine(string.Format("| {0} | {1} | {2} | {3} |", p.ProbeName, status, p.DurationMs, p.FindingsCount));
                }
                sb.AppendLine();
            }

            sb.AppendLine("## Runtime Self-Healing Incidents");
            if (report.RuntimeIncidents.Count == 0)
            {
                sb.AppendLine("No runtime incidents recorded.");
            }
            else
            {
                foreach (RuntimeIncident inc in report.RuntimeIncidents)
                {
                    sb.AppendLine(string.Format("- **[{0}]** `{1}` ({2}x) — {3} | Auto-Healed: **{4}** {5}",
                        inc.LastSeen.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
                        inc.Source,
                        inc.OccurrenceCount,
                        inc.Message,
                        inc.AutoHealed ? "Yes" : "No",
                        string.IsNullOrEmpty(inc.RemediationSummary) ? string.Empty : "— " + inc.RemediationSummary));
                }
            }

            RollbackManager.WriteFileAtomically(targetPath, new UTF8Encoding(false).GetBytes(sb.ToString()));
            return targetPath;
        }

        static FaultFinding CreateFinding(
            string ruleId,
            FaultCategory category,
            FaultSeverity severity,
            FixSafety safety,
            string title,
            string description,
            string rootCause,
            string evidence,
            string recommendedAction,
            Func<CancellationToken, FixOutcome> fixAction)
        {
            return new FaultFinding
            {
                Id = ruleId + "-" + Guid.NewGuid().ToString("N").Substring(0, 6),
                RuleId = ruleId,
                Category = category,
                Severity = severity,
                Safety = safety,
                Title = title,
                Description = description,
                RootCause = rootCause,
                Evidence = evidence,
                RecommendedAction = recommendedAction,
                Status = FaultStatus.Detected,
                DetectedAt = DateTime.Now,
                Selected = safety == FixSafety.SafeAuto,
                FixAction = fixAction
            };
        }

        // =====================================================================
        // UNIVERSAL PROBES
        // =====================================================================
        static void ProbeAppConfigIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            bool invalid = false;
            string reason = string.Empty;

            if (!File.Exists(OptionsHelper.SettingsFile))
            {
                invalid = true;
                reason = "Optimizer.json is missing.";
            }
            else
            {
                try
                {
                    string json = File.ReadAllText(OptionsHelper.SettingsFile);
                    if (string.IsNullOrWhiteSpace(json))
                    {
                        invalid = true;
                        reason = "Optimizer.json is empty (0 bytes).";
                    }
                    else
                    {
                        Options parsed = JsonConvert.DeserializeObject<Options>(json);
                        if (parsed == null)
                        {
                            invalid = true;
                            reason = "Optimizer.json deserialized to null.";
                        }
                    }
                }
                catch (Exception ex)
                {
                    invalid = true;
                    reason = "JSON parse failure: " + ex.Message;
                }
            }

            if (invalid)
            {
                findings.Add(CreateFinding(
                    "APP_CONFIG_CORRUPT",
                    FaultCategory.AppRuntime,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    "Optimizer configuration file is corrupted or missing",
                    "The settings file Optimizer.json could not be parsed cleanly.",
                    "Interrupted write, disk error, or manual malformed edit to Optimizer.json.",
                    OptionsHelper.SettingsFile + " (" + reason + ")",
                    "Back up the broken file and re-serialize a clean configuration.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("APP_CONFIG_CORRUPT", "Optimizer.json backup");
                        RollbackManager.CaptureFile(snap, OptionsHelper.SettingsFile);
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        if (OptionsHelper.CurrentOptions == null) OptionsHelper.ResetToDefaults();
                        OptionsHelper.SaveSettings();
                        return FixOutcome.Ok("Rebuilt valid Optimizer.json cleanly.", rbId);
                    }));
            }
        }

        static void ProbeCoreAssetsIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            List<string> expectedFolders = new List<string>
            {
                CoreHelper.CoreFolder,
                CoreHelper.RepairBackupsFolder
            };
            List<string> expectedScripts = new List<string>();

            if (PlatformManager.IsWindows)
            {
                expectedFolders.Add(CoreHelper.ReadyMadeMenusFolder);
                expectedFolders.Add(CoreHelper.ScriptsFolder);
                expectedFolders.Add(CoreHelper.ExtractedIconsFolder);
                expectedFolders.Add(CoreHelper.FavIconsFolder);
                expectedFolders.Add(CoreHelper.StartupItemsBackupFolder);
                expectedScripts.AddRange(new[]
                {
                    "DisableOfficeTelemetryTasks.bat",
                    "DisableOfficeTelemetryTasks.reg",
                    "EnableOfficeTelemetryTasks.bat",
                    "EnableOfficeTelemetryTasks.reg",
                    "DisableTelemetryTasks.bat",
                    "EnableTelemetryTasks.bat",
                    "DisableXboxTasks.bat",
                    "EnableXboxTasks.bat",
                    "OneDrive_Uninstaller.cmd",
                    "GPEditEnablerInHome.bat",
                    "AddOpenWithCMD.reg",
                    "RestoreClassicPhotoViewer.reg",
                    "DisableClassicPhotoViewer.reg"
                });
            }

            List<string> missing = new List<string>();
            foreach (string folder in expectedFolders)
            {
                if (!Directory.Exists(folder)) missing.Add(folder);
            }
            foreach (string script in expectedScripts)
            {
                string full = Path.Combine(CoreHelper.ScriptsFolder, script);
                if (!File.Exists(full) || new FileInfo(full).Length == 0) missing.Add(script);
            }

            if (missing.Count > 0)
            {
                findings.Add(CreateFinding(
                    "APP_ASSETS_MISSING",
                    FaultCategory.AppRuntime,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    string.Format("Missing or empty Optimizer runtime assets ({0})", missing.Count),
                    "Some deployed helper scripts or folders required by Optimizer are absent or empty.",
                    "Antivirus quarantine, external cleanup tool, or incomplete initialization.",
                    string.Join(", ", missing.Take(8)) + (missing.Count > 8 ? " ..." : string.Empty),
                    "Re-deploy embedded scripts and required directories automatically.",
                    token =>
                    {
                        foreach (string script in expectedScripts)
                        {
                            string full = Path.Combine(CoreHelper.ScriptsFolder, script);
                            if (File.Exists(full) && new FileInfo(full).Length == 0)
                            {
                                try { File.Delete(full); } catch { }
                            }
                        }
                        CoreHelper.Deploy();
                        return FixOutcome.Ok(string.Format("Re-deployed {0} missing asset(s).", missing.Count));
                    }));
            }
        }

        static void ProbeErrorLogAnalysis(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!File.Exists(Logger.ErrorLogFile)) return;
            FileInfo info = new FileInfo(Logger.ErrorLogFile);
            if (info.Length == 0) return;

            int errorEntries = 0;
            bool oversized = info.Length > 2L * 1024L * 1024L;
            Dictionary<string, int> topFunctions = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            try
            {
                foreach (string line in File.ReadLines(Logger.ErrorLogFile))
                {
                    if (ct.IsCancellationRequested) break;
                    if (line.StartsWith("[ERROR]", StringComparison.Ordinal))
                    {
                        errorEntries++;
                        int idx = line.IndexOf("in function [", StringComparison.Ordinal);
                        if (idx >= 0)
                        {
                            int start = idx + "in function [".Length;
                            int end = line.IndexOf(']', start);
                            if (end > start)
                            {
                                string fn = line.Substring(start, end - start);
                                int count;
                                topFunctions[fn] = topFunctions.TryGetValue(fn, out count) ? count + 1 : 1;
                            }
                        }
                    }
                }
            }
            catch { return; }

            if (errorEntries >= 10 || oversized)
            {
                string summary = string.Join(", ", topFunctions.OrderByDescending(kv => kv.Value).Take(3).Select(kv => kv.Key + " (" + kv.Value + "x)"));
                findings.Add(CreateFinding(
                    "APP_LOG_ERRORS",
                    FaultCategory.AppRuntime,
                    oversized ? FaultSeverity.Warning : FaultSeverity.Info,
                    FixSafety.SafeAuto,
                    string.Format("Optimizer error log has {0} recorded error(s) ({1})", errorEntries, ByteSize.FromBytes(info.Length)),
                    "Recurring historical errors or oversized log file detected in Optimizer.log.",
                    "Past exceptions, permission denials, or repeated retries logged over time.",
                    string.IsNullOrEmpty(summary) ? Logger.ErrorLogFile : "Top sources: " + summary,
                    "Archive the old log file to RepairBackups and start a clean Optimizer.log.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("APP_LOG_ERRORS", "Archive Optimizer.log");
                        RollbackManager.CaptureFile(snap, Logger.ErrorLogFile);
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        File.WriteAllText(Logger.ErrorLogFile, string.Empty);
                        return FixOutcome.Ok("Archived old Optimizer.log and initialized a clean log.", rbId);
                    }));
            }
        }

        static void ProbeProcessPressure(List<FaultFinding> findings, CancellationToken ct)
        {
            ProcessHandleMetrics m = PlatformManager.Adapter.GetProcessHandleMetrics();
            bool highMem = m.WorkingSetMb > 400;
            bool highHandles = PlatformManager.IsWindows ? (m.GdiHandles > 1500 || m.UserHandles > 1500) : (m.OpenHandlesOrFds > 768);
            if (!highMem && !highHandles) return;

            findings.Add(CreateFinding(
                "UNI_PROCESS_PRESSURE",
                FaultCategory.AppRuntime,
                FaultSeverity.Warning,
                FixSafety.SafeAuto,
                string.Format("Elevated Optimizer resource usage (RAM: {0} MB, Handles/FDs: {1})", m.WorkingSetMb, PlatformManager.IsWindows ? m.GdiHandles : m.OpenHandlesOrFds),
                "The Optimizer process is holding an elevated amount of memory or OS handles.",
                "Extended runtime session or retained managed/GDI objects.",
                string.Format("WorkingSet={0}MB, Handles/FDs={1}, GDI={2}, USER={3}, Threads={4}", m.WorkingSetMb, m.OpenHandlesOrFds, m.GdiHandles, m.UserHandles, m.ThreadCount),
                "Force a full garbage collection and finalizer pass to reclaim unused memory and handles.",
                token =>
                {
                    GC.Collect();
                    GC.WaitForPendingFinalizers();
                    GC.Collect();
                    ProcessHandleMetrics after = PlatformManager.Adapter.GetProcessHandleMetrics();
                    return FixOutcome.Ok(string.Format("Reclaimed resources (RAM now {0} MB).", after.WorkingSetMb));
                }));
        }

        static void ProbeHostsFileIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            string hostsPath = PlatformManager.Current.HostsFilePath;
            if (!File.Exists(hostsPath))
            {
                findings.Add(CreateFinding(
                    "NET_HOSTS_MISSING",
                    FaultCategory.NetworkStack,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    "System hosts file is missing",
                    "The hosts file does not exist at " + hostsPath + ".",
                    "Accidental deletion or security software cleanup.",
                    hostsPath,
                    "Restore the default hosts file.",
                    token =>
                    {
                        HostsHelper.RestoreDefaultHosts();
                        return FixOutcome.Ok("Restored default hosts file at " + hostsPath + ".");
                    }));
                return;
            }

            try
            {
                string[] lines = File.ReadAllLines(hostsPath);
                List<string> malformed = new List<string>();
                for (int i = 0; i < lines.Length; i++)
                {
                    if (!IsValidHostsLine(lines[i]))
                    {
                        malformed.Add(string.Format("Line {0}: {1}", i + 1, lines[i].Trim()));
                    }
                }

                if (malformed.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "NET_HOSTS_MALFORMED",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Warning,
                        FixSafety.SafeAuto,
                        string.Format("Hosts file contains {0} malformed entry(ies)", malformed.Count),
                        "Invalid lines in the hosts file can cause DNS resolution anomalies or break Hosts Editor parsing.",
                        "Corrupted manual edit or bad blocklist import.",
                        string.Join("; ", malformed.Take(4)),
                        "Back up hosts once and comment out malformed lines safely.",
                        token =>
                        {
                            // Single rollback snapshot (no duplicate backup)
                            RollbackSnapshot snap = RollbackManager.BeginSnapshot("NET_HOSTS_MALFORMED", "Sanitize malformed hosts lines");
                            RollbackManager.CaptureFile(snap, hostsPath);
                            string[] currentLines = File.ReadAllLines(hostsPath);
                            for (int i = 0; i < currentLines.Length; i++)
                            {
                                if (!IsValidHostsLine(currentLines[i]))
                                {
                                    currentLines[i] = "# [Auto-Fixed malformed line] " + currentLines[i];
                                }
                            }
                            HostsHelper.SaveHosts(currentLines);
                            string rbId = RollbackManager.CommitSnapshot(snap);
                            return FixOutcome.Ok(string.Format("Commented out {0} malformed hosts line(s).", malformed.Count), rbId);
                        }));
                }
            }
            catch { }
        }

        static void ProbeHostsReadOnlyLock(List<FaultFinding> findings, CancellationToken ct)
        {
            string hostsPath = PlatformManager.Current.HostsFilePath;
            if (string.IsNullOrWhiteSpace(hostsPath) || !File.Exists(hostsPath)) return;
            try
            {
                FileInfo fi = new FileInfo(hostsPath);
                if (fi.IsReadOnly)
                {
                    findings.Add(CreateFinding(
                        "NET_HOSTS_READONLY",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Info,
                        FixSafety.SafeAuto,
                        "System hosts file is locked as Read-Only",
                        "The Read-Only attribute prevents hosts editor updates and automated DNS blocklist maintenance.",
                        "Previous security lock or manual attribute flag on the hosts file.",
                        hostsPath + " (ReadOnly=true)",
                        "Clear the Read-Only attribute on the hosts file.",
                        token =>
                        {
                            HostsHelper.ReadOnly(false);
                            return FixOutcome.Ok("Cleared Read-Only attribute on " + hostsPath + ".");
                        }));
                }
            }
            catch { }
        }

        static void ProbeLocalhostLoopback(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses("localhost");
                bool ok = addrs != null && addrs.Any(IPAddress.IsLoopback);
                if (!ok)
                {
                    findings.Add(CreateFinding(
                        "NET_LOCALHOST_LOOPBACK_BROKEN",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Critical,
                        FixSafety.SafeAuto,
                        "Localhost does not resolve to a loopback address (127.0.0.1 / ::1)",
                        "Broken localhost resolution breaks local development servers, IPC, and OS services.",
                        "Corrupted hosts mapping or hijacked local DNS resolver.",
                        "Dns.GetHostAddresses(\"localhost\") returned no loopback IP",
                        "Back up hosts and append standard '127.0.0.1 localhost' entry.",
                        token =>
                        {
                            RollbackSnapshot snap = RollbackManager.BeginSnapshot("NET_LOCALHOST_LOOPBACK_BROKEN", "Restore localhost loopback mapping");
                            RollbackManager.CaptureFile(snap, PlatformManager.Current.HostsFilePath);
                            HostsHelper.AddEntry("127.0.0.1 localhost");
                            string rbId = RollbackManager.CommitSnapshot(snap);
                            return FixOutcome.Ok("Restored '127.0.0.1 localhost' mapping in hosts file.", rbId);
                        }));
                }
            }
            catch { }
        }

        static bool IsValidHostsLine(string rawLine)
        {
            if (string.IsNullOrWhiteSpace(rawLine)) return true;
            string trimmed = rawLine.Trim();
            if (trimmed.StartsWith("#", StringComparison.Ordinal)) return true;

            int commentIdx = trimmed.IndexOf('#');
            string body = commentIdx >= 0 ? trimmed.Substring(0, commentIdx).Trim() : trimmed;
            if (body.Length == 0) return true;

            string[] tokens = Regex.Split(body, @"\s+");
            if (tokens.Length < 2) return false;
            IPAddress ip;
            if (!IPAddress.TryParse(tokens[0], out ip)) return false;

            for (int i = 1; i < tokens.Length; i++)
            {
                if (!Regex.IsMatch(tokens[i], @"^[A-Za-z0-9\.\-_]+$")) return false;
            }
            return true;
        }

        static void ProbeEnvironmentPathIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            PlatformInfo info = PlatformManager.Current;
            char sep = info.PathSeparator;
            const string envSubKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

            string rawPath;
            if (PlatformManager.IsWindows && PlatformManager.HasCapability(PlatformCapabilities.Registry))
            {
                rawPath = null;
                try
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(envSubKey, false))
                    {
                        if (key != null) rawPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                    }
                }
                catch { rawPath = Environment.GetEnvironmentVariable("PATH"); }
            }
            else
            {
                rawPath = Environment.GetEnvironmentVariable("PATH");
            }

            if (string.IsNullOrWhiteSpace(rawPath)) return;

            string[] parts = rawPath.Split(new[] { sep }, StringSplitOptions.RemoveEmptyEntries);
            HashSet<string> seen = new HashSet<string>(info.PathComparer);
            List<string> duplicates = new List<string>();
            List<string> missingDirs = new List<string>();
            List<string> insecureEntries = new List<string>();
            List<string> cleaned = new List<string>();

            foreach (string rawSegment in parts)
            {
                string seg = rawSegment.Trim();
                if (seg.Length == 0) continue;

                if (seg == "." || seg == "./" || seg == ".\\")
                {
                    insecureEntries.Add(seg);
                    continue;
                }

                string expanded = PlatformManager.IsWindows
                    ? Environment.ExpandEnvironmentVariables(seg).Trim('"')
                    : seg.Trim('"');

                if (!seen.Add(expanded))
                {
                    duplicates.Add(seg);
                    continue;
                }

                bool hasUnexpandedVar = expanded.Contains("%") || expanded.Contains("$");
                bool isAbsolute = PlatformManager.IsWindows
                    ? (expanded.Length >= 3 && char.IsLetter(expanded[0]) && expanded[1] == ':' && (expanded[2] == '\\' || expanded[2] == '/'))
                    : expanded.StartsWith("/", StringComparison.Ordinal);

                if (!hasUnexpandedVar && isAbsolute && !Directory.Exists(expanded))
                {
                    missingDirs.Add(seg);
                    continue;
                }

                cleaned.Add(seg);
            }

            if (insecureEntries.Count > 0)
            {
                findings.Add(CreateFinding(
                    "ENV_PATH_INSECURE_DOT",
                    FaultCategory.RegistryAndShell,
                    FaultSeverity.Critical,
                    PlatformManager.IsWindows ? FixSafety.SafeAuto : FixSafety.ManualGuided,
                    "Insecure current-directory ('.') entry found in PATH",
                    "Having '.' in PATH allows binary hijacking from untrusted working directories.",
                    "Unsafe manual shell profile or system PATH customization.",
                    "Found insecure relative entry: " + string.Join(", ", insecureEntries),
                    PlatformManager.IsWindows
                        ? "Remove '.' from System PATH and back up the original value."
                        : "Remove '.' from your shell profile (~/.profile, ~/.bashrc, /etc/profile).",
                    PlatformManager.IsWindows ? (Func<CancellationToken, FixOutcome>)(token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("ENV_PATH_INSECURE_DOT", "Remove insecure '.' from PATH");
                        RollbackManager.CaptureRegistryValue(snap, true, envSubKey, "Path");
                        IntegratorHelper.UpdatePathSystemVariables(cleaned.ToArray());
                        IntegratorHelper.ApplyPathSystemVariables();
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok("Removed insecure '.' entry from System PATH.", rbId);
                    }) : null));
            }

            if (duplicates.Count > 0 || missingDirs.Count > 0)
            {
                findings.Add(CreateFinding(
                    "ENV_PATH_CORRUPT",
                    FaultCategory.RegistryAndShell,
                    FaultSeverity.Warning,
                    PlatformManager.IsWindows ? FixSafety.SafeAuto : FixSafety.ManualGuided,
                    string.Format("System PATH contains {0} duplicate(s) and {1} dead folder(s)", duplicates.Count, missingDirs.Count),
                    "Invalid or duplicated entries in PATH slow down command resolution and can break CLI tools.",
                    "Uninstalled software leaving stale paths or repeated installer appends.",
                    "Examples: " + string.Join("; ", missingDirs.Concat(duplicates).Take(5)),
                    PlatformManager.IsWindows
                        ? "Clean dead/duplicate PATH entries while preserving %SystemRoot% variables and saving a rollback backup."
                        : "Remove dead/duplicate entries from your shell configuration files.",
                    PlatformManager.IsWindows ? (Func<CancellationToken, FixOutcome>)(token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("ENV_PATH_CORRUPT", "System PATH cleanup");
                        RollbackManager.CaptureRegistryValue(snap, true, envSubKey, "Path");
                        IntegratorHelper.UpdatePathSystemVariables(cleaned.ToArray());
                        IntegratorHelper.ApplyPathSystemVariables();
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok(string.Format("Cleaned System PATH (removed {0} duplicate(s) and {1} missing path(s)).", duplicates.Count, missingDirs.Count), rbId);
                    }) : null));
            }
        }

        static void ProbeStorageRamAndTemp(List<FaultFinding> findings, CancellationToken ct)
        {
            // 1. Low disk space on OS drive / root volume
            try
            {
                string rootPath = PlatformManager.IsWindows
                    ? Path.GetPathRoot(CleanHelper.OSDriveWindows)
                    : "/";
                if (!string.IsNullOrEmpty(rootPath))
                {
                    DriveInfo drive = new DriveInfo(rootPath);
                    if (drive.IsReady)
                    {
                        double freeGb = drive.AvailableFreeSpace / (1024.0 * 1024.0 * 1024.0);
                        double freePct = drive.TotalSize > 0 ? (drive.AvailableFreeSpace * 100.0 / drive.TotalSize) : 100.0;
                        if (freeGb < 10.0 || freePct < 8.0)
                        {
                            findings.Add(CreateFinding(
                                "DISK_LOW_SPACE",
                                FaultCategory.StorageAndCache,
                                freeGb < 4.0 ? FaultSeverity.Critical : FaultSeverity.Warning,
                                FixSafety.SafeAuto,
                                string.Format("Low free disk space on {0} ({1:0.0} GB remaining)", rootPath, freeGb),
                                "Low free space on the system volume causes update failures, crashes, and severe slowdown.",
                                "Accumulated temporary files, crash dumps, or large caches.",
                                string.Format("{0} has {1:0.0} GB free ({2:0.0}%)", rootPath, freeGb, freePct),
                                "Automatically clean safe temporary files and crash report archives.",
                                token =>
                                {
                                    int count = CleanWerAndTemp(includeTemp: true);
                                    return FixOutcome.Ok(string.Format("Cleaned {0} temporary/WER file(s) to reclaim disk space.", count));
                                }));
                        }
                    }
                }
            }
            catch { }

            // 2. System RAM pressure
            try
            {
                MemoryPressureInfo mem = PlatformManager.Adapter.GetMemoryPressure();
                if (mem != null && mem.TotalMemoryBytes > 0 && mem.UsedPercent >= 90.0)
                {
                    double availGb = mem.AvailableMemoryBytes / (1024.0 * 1024.0 * 1024.0);
                    findings.Add(CreateFinding(
                        "UNI_RAM_PRESSURE",
                        FaultCategory.StorageAndCache,
                        mem.UsedPercent >= 96.0 ? FaultSeverity.Critical : FaultSeverity.Warning,
                        FixSafety.SafeAuto,
                        string.Format("High system memory pressure ({0:0}% RAM in use)", mem.UsedPercent),
                        "Available physical memory is critically low, increasing paging and risking OOM kills.",
                        "Memory-heavy applications or leaked background processes.",
                        string.Format("Available RAM: {0:0.00} GB / {1:0.00} GB", availGb, mem.TotalMemoryBytes / (1024.0 * 1024.0 * 1024.0)),
                        "Trim Optimizer managed memory and inspect memory-heavy background apps.",
                        token =>
                        {
                            GC.Collect();
                            GC.WaitForPendingFinalizers();
                            GC.Collect();
                            return FixOutcome.Ok("Triggered managed GC sweep to reduce Optimizer memory footprint.");
                        }));
                }
            }
            catch { }

            // 3. Bloated Temp + WER folders (> 500 MB)
            try
            {
                long tempBytes = (long)CleanHelper.CalculateSize(PlatformManager.Current.TempDirectory).Bytes;
                long werBytes = 0;
                if (PlatformManager.IsWindows)
                {
                    werBytes = (long)CleanHelper.CalculateSize(Path.Combine(CleanHelper.ProgramData, "Microsoft", "Windows", "WER", "ReportArchive")).Bytes
                        + (long)CleanHelper.CalculateSize(Path.Combine(CleanHelper.ProfileAppDataLocal, "Microsoft", "Windows", "WER", "ReportArchive")).Bytes;
                }
                long total = tempBytes + werBytes;

                if (total > 500L * 1024L * 1024L)
                {
                    findings.Add(CreateFinding(
                        "DISK_TEMP_BLOAT",
                        FaultCategory.StorageAndCache,
                        FaultSeverity.Info,
                        FixSafety.SafeAuto,
                        string.Format("Temporary & crash report folders are bloated ({0})", ByteSize.FromBytes(total)),
                        "Over 500 MB of temporary and error reporting files have accumulated.",
                        "Unfinished installers, app caches, and historical crash dumps.",
                        string.Format("Temp: {0}, WER: {1}", ByteSize.FromBytes(tempBytes), ByteSize.FromBytes(werBytes)),
                        "Safely delete unlocked files in Temp and crash report archives.",
                        token =>
                        {
                            int count = CleanWerAndTemp(includeTemp: true);
                            return FixOutcome.Ok(string.Format("Removed {0} temporary/WER file(s).", count));
                        }));
                }
            }
            catch { }
        }

        static void ProbeNetworkDnsAndProxy(List<FaultFinding> findings, CancellationToken ct)
        {
            // Windows proxy check (gated by Registry capability)
            if (PlatformManager.HasCapability(PlatformCapabilities.Registry))
            {
                const string inetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
                try
                {
                    using (RegistryKey key = Registry.CurrentUser.OpenSubKey(inetKey, false))
                    {
                        object enabledObj = key == null ? null : key.GetValue("ProxyEnable");
                        string proxyServer = key == null ? null : key.GetValue("ProxyServer") as string;
                        if (enabledObj is int && (int)enabledObj == 1 && !string.IsNullOrWhiteSpace(proxyServer))
                        {
                            if (!TestProxyReachable(proxyServer))
                            {
                                findings.Add(CreateFinding(
                                    "NET_DEAD_PROXY",
                                    FaultCategory.NetworkStack,
                                    FaultSeverity.Critical,
                                    FixSafety.SafeAuto,
                                    "Unreachable Windows system proxy is enabled",
                                    "Internet Settings routes traffic through a proxy server that is not responding, breaking browsers and apps.",
                                    "Crashed VPN/proxy client, Fiddler/Charles leftover, or adware hijack.",
                                    "ProxyServer = " + proxyServer + " (connection refused / timed out)",
                                    "Back up proxy settings and disable the broken system proxy.",
                                    token =>
                                    {
                                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("NET_DEAD_PROXY", "Disable unreachable system proxy");
                                        RollbackManager.CaptureRegistryValue(snap, false, inetKey, "ProxyEnable");
                                        RollbackManager.CaptureRegistryValue(snap, false, inetKey, "ProxyServer");
                                        using (RegistryKey wKey = Registry.CurrentUser.OpenSubKey(inetKey, true))
                                        {
                                            if (wKey != null) wKey.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                                        }
                                        string rbId = RollbackManager.CommitSnapshot(snap);
                                        return FixOutcome.Ok("Disabled unreachable proxy (" + proxyServer + ").", rbId);
                                    }));
                            }
                        }
                    }
                }
                catch { }
            }

            // Universal DNS resolution & real latency check
            try
            {
                NetworkInterface[] active = PingerHelper.GetActiveNetworkAdapters();
                if (active != null && active.Length > 0)
                {
                    Stopwatch dnsSw = Stopwatch.StartNew();
                    bool dnsOk = false;
                    try
                    {
                        IPAddress[] resolved = Dns.GetHostAddresses("one.one.one.one");
                        dnsOk = resolved != null && resolved.Length > 0;
                    }
                    catch { dnsOk = false; }
                    dnsSw.Stop();

                    if (!dnsOk)
                    {
                        if (PingerHelper.IsInternetAvailable())
                        {
                            findings.Add(CreateFinding(
                                "NET_DNS_RESOLUTION_BROKEN",
                                FaultCategory.NetworkStack,
                                FaultSeverity.Critical,
                                FixSafety.SafeAuto,
                                "DNS name resolution failed while raw IP connectivity works",
                                "Internet IP packets succeed, but domain names fail to resolve.",
                                "Corrupted DNS cache, misconfigured DNS server, or stalled DNS Client.",
                                "Ping to " + (OptionsHelper.CurrentOptions.InternalDNS ?? Constants.INTERNAL_DNS) + " succeeded, DNS lookup failed.",
                                "Flush the OS DNS cache automatically.",
                                token =>
                                {
                                    bool ok = PlatformManager.Adapter.FlushDnsCache(token);
                                    return ok
                                        ? FixOutcome.Ok("Flushed OS DNS cache successfully.")
                                        : FixOutcome.Fail("DNS cache flush command did not succeed.");
                                }));
                        }
                    }
                    else if (dnsSw.ElapsedMilliseconds > 1500)
                    {
                        findings.Add(CreateFinding(
                            "NET_DNS_HIGH_LATENCY",
                            FaultCategory.NetworkStack,
                            FaultSeverity.Warning,
                            FixSafety.SafeAuto,
                            string.Format("High DNS resolution latency detected ({0} ms)", dnsSw.ElapsedMilliseconds),
                            "Domain lookups are taking over 1.5 seconds, slowing down web browsing and app connections.",
                            "Stale resolver cache or slow upstream ISP DNS server.",
                            "Lookup of one.one.one.one took " + dnsSw.ElapsedMilliseconds + " ms",
                            "Flush the OS DNS cache to clear stale negative entries.",
                            token =>
                            {
                                bool ok = PlatformManager.Adapter.FlushDnsCache(token);
                                return ok
                                    ? FixOutcome.Ok("Flushed DNS cache.")
                                    : FixOutcome.Fail("Unable to flush DNS cache.");
                            }));
                    }
                }
            }
            catch { }
        }

        // =====================================================================
        // POSIX PROBES (Linux / macOS / BSD / UNIX)
        // =====================================================================
        static void ProbePosixFailedServices(List<FaultFinding> findings, CancellationToken ct)
        {
            List<string> failed = PlatformManager.Adapter.GetFailedServices(ct).ToList();
            if (failed.Count == 0) return;

            findings.Add(CreateFinding(
                "POSIX_FAILED_SERVICES",
                FaultCategory.PosixSystem,
                FaultSeverity.Warning,
                FixSafety.Moderate,
                string.Format("Failed system service unit(s) detected ({0})", failed.Count),
                "One or more system daemons reported a failed state under " + PlatformManager.Current.InitSystem + ".",
                "Daemon crash, missing dependency, or misconfigured unit file.",
                string.Join(", ", failed.Take(8)),
                "Attempt to restart failed units via " + PlatformManager.Current.InitSystem + ".",
                token =>
                {
                    int restarted = 0;
                    foreach (string unit in failed)
                    {
                        string cleanName = unit.Split(' ')[0];
                        if (PlatformManager.Adapter.RestartService(cleanName, token)) restarted++;
                    }
                    return restarted > 0
                        ? FixOutcome.Ok(string.Format("Restarted {0} of {1} failed service(s).", restarted, failed.Count))
                        : FixOutcome.Fail("Could not restart failed units; inspect system journal/logs.");
                }));
        }

        static void ProbePosixResolvConf(List<FaultFinding> findings, CancellationToken ct)
        {
            const string resolv = "/etc/resolv.conf";
            if (!File.Exists(resolv))
            {
                findings.Add(CreateFinding(
                    "POSIX_RESOLV_MISSING",
                    FaultCategory.PosixSystem,
                    FaultSeverity.Critical,
                    FixSafety.ManualGuided,
                    "/etc/resolv.conf is missing",
                    "DNS resolution on POSIX systems requires a valid /etc/resolv.conf file.",
                    "Broken symlink to systemd-resolved or misconfigured network manager.",
                    resolv,
                    "Verify systemd-resolved/NetworkManager or recreate /etc/resolv.conf with valid nameserver entries.",
                    null));
                return;
            }

            try
            {
                bool hasNameserver = File.ReadLines(resolv)
                    .Select(l => l.Trim())
                    .Any(l => !l.StartsWith("#", StringComparison.Ordinal) && l.StartsWith("nameserver ", StringComparison.OrdinalIgnoreCase));

                if (!hasNameserver)
                {
                    findings.Add(CreateFinding(
                        "POSIX_RESOLV_NO_NAMESERVER",
                        FaultCategory.PosixSystem,
                        FaultSeverity.Critical,
                        FixSafety.Moderate,
                        "/etc/resolv.conf has no active nameserver entries",
                        "No uncommented 'nameserver' directive was found in /etc/resolv.conf.",
                        "DHCP/NetworkManager failed to populate DNS servers.",
                        resolv,
                        "Back up /etc/resolv.conf and append Cloudflare 1.1.1.1 fallback nameserver.",
                        token =>
                        {
                            RollbackSnapshot snap = RollbackManager.BeginSnapshot("POSIX_RESOLV_NO_NAMESERVER", "Add fallback nameserver to resolv.conf");
                            RollbackManager.CaptureFile(snap, resolv);
                            string existing = File.ReadAllText(resolv);
                            string updated = existing + "\n# Added by Optimizer Auto-Repair\nnameserver 1.1.1.1\n";
                            RollbackManager.WriteFileAtomically(resolv, new UTF8Encoding(false).GetBytes(updated));
                            string rbId = RollbackManager.CommitSnapshot(snap);
                            return FixOutcome.Ok("Added fallback nameserver 1.1.1.1 to /etc/resolv.conf.", rbId);
                        }));
                }
            }
            catch { }
        }

        static void ProbePosixInodes(List<FaultFinding> findings, CancellationToken ct)
        {
            CommandResult res = PlatformManager.Adapter.RunShellCommand("df -Pi", 10000, ct);
            if (!res.Succeeded || string.IsNullOrWhiteSpace(res.StdOut)) return;

            List<string> highMounts = new List<string>();
            foreach (string line in res.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                string[] cols = Regex.Split(line.Trim(), @"\s+");
                if (cols.Length < 6) continue;
                string pctToken = cols[4].TrimEnd('%');
                int pct;
                if (int.TryParse(pctToken, NumberStyles.Integer, CultureInfo.InvariantCulture, out pct) && pct >= 90)
                {
                    highMounts.Add(cols[5] + " (" + pct + "% inodes used)");
                }
            }

            if (highMounts.Count > 0)
            {
                findings.Add(CreateFinding(
                    "POSIX_INODE_EXHAUSTION",
                    FaultCategory.PosixSystem,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    string.Format("High filesystem inode utilization detected on {0} mount(s)", highMounts.Count),
                    "Running out of inodes prevents creating new files even when disk space appears free.",
                    "Millions of tiny stale files in /tmp, mail spool, or container/cache directories.",
                    string.Join(", ", highMounts),
                    "Clean unlocked temporary files in Temp directory.",
                    token =>
                    {
                        int count = CleanWerAndTemp(includeTemp: true);
                        return FixOutcome.Ok(string.Format("Removed {0} temporary file(s) to free inodes.", count));
                    }));
            }
        }

        static void ProbePosixPackageManager(List<FaultFinding> findings, CancellationToken ct)
        {
            string pm = PlatformManager.Current.PackageManager;
            CommandResult res = null;
            string fixCmd = null;

            if (pm == "apt-get")
            {
                res = PlatformManager.Adapter.RunShellCommand("dpkg --audit", 20000, ct);
                if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut)) fixCmd = "dpkg --configure -a";
                else return;
            }
            else if (pm == "pacman")
            {
                if (File.Exists("/var/lib/pacman/db.lck"))
                {
                    findings.Add(CreateFinding(
                        "POSIX_PKG_LOCKED",
                        FaultCategory.PosixSystem,
                        FaultSeverity.Warning,
                        FixSafety.Moderate,
                        "Stale pacman database lock detected (/var/lib/pacman/db.lck)",
                        "A leftover pacman lock file blocks all package updates and installations.",
                        "Interrupted pacman transaction.",
                        "/var/lib/pacman/db.lck",
                        "Verify pacman is not running and remove the stale db.lck file.",
                        token =>
                        {
                            CommandResult pg = PlatformManager.Adapter.RunShellCommand("pgrep -x pacman", 5000, token);
                            if (pg.Succeeded && !string.IsNullOrWhiteSpace(pg.StdOut))
                                return FixOutcome.Fail("pacman is currently running; refusing to remove lock.");
                            File.Delete("/var/lib/pacman/db.lck");
                            return FixOutcome.Ok("Removed stale /var/lib/pacman/db.lck.");
                        }));
                }
                return;
            }
            else if (pm == "brew")
            {
                res = PlatformManager.Adapter.RunShellCommand("brew doctor", 25000, ct);
                if (res.Succeeded) return;
            }
            else if (pm == "pkg")
            {
                res = PlatformManager.Adapter.RunShellCommand("pkg check -d -q", 25000, ct);
                if (res.Succeeded) return;
            }
            else
            {
                return;
            }

            if (res != null && (!res.Succeeded || !string.IsNullOrWhiteSpace(res.StdOut)))
            {
                findings.Add(CreateFinding(
                    "POSIX_PKG_HEALTH",
                    FaultCategory.PosixSystem,
                    FaultSeverity.Warning,
                    fixCmd != null ? FixSafety.Moderate : FixSafety.ManualGuided,
                    "Package manager (" + pm + ") reported broken or unconfigured packages",
                    "The system package database has warnings or pending broken package states.",
                    "Interrupted package installation or unmet dependencies.",
                    (res.StdOut + " " + res.StdErr).Trim(),
                    fixCmd != null ? ("Run '" + fixCmd + "' to repair pending package configuration.") : ("Review '" + pm + "' diagnostic output and resolve conflicts."),
                    fixCmd != null ? (Func<CancellationToken, FixOutcome>)(token =>
                    {
                        CommandResult fix = PlatformManager.Adapter.RunShellCommand(fixCmd, 120000, token);
                        return fix.Succeeded
                            ? FixOutcome.Ok("Package database repaired via '" + fixCmd + "'.")
                            : FixOutcome.Fail("Repair failed: " + fix.StdErr);
                    }) : null));
            }
        }

        static void ProbePosixWorldWritableFiles(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] criticalFiles = { "/etc/hosts", "/etc/passwd", "/etc/sudoers" };
            List<string> unsafeFiles = new List<string>();

            foreach (string path in criticalFiles)
            {
                if (!File.Exists(path)) continue;
                string q = PosixPlatformAdapter.EscapeShellSingleQuoted(path);
                CommandResult res = PlatformManager.Adapter.RunShellCommand("ls -ld " + q, 5000, ct);
                if (!res.Succeeded || string.IsNullOrWhiteSpace(res.StdOut)) continue;
                string mode = res.StdOut.Trim().Split(' ')[0];
                // World-writable bit is char index 8 ('w') in "-rw-r--rw-"
                if (mode.Length >= 9 && mode[8] == 'w')
                {
                    unsafeFiles.Add(path + " (" + mode + ")");
                }
            }

            if (unsafeFiles.Count > 0)
            {
                findings.Add(CreateFinding(
                    "POSIX_WORLD_WRITABLE_CRITICAL",
                    FaultCategory.PosixSystem,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    string.Format("Critical system file(s) are world-writable ({0})", unsafeFiles.Count),
                    "World-writable system files allow any local user to escalate privileges or hijack name resolution.",
                    "Unsafe chmod (e.g. 0666 / 0777) applied to critical /etc files.",
                    string.Join(", ", unsafeFiles),
                    "Remove world-write permission (chmod o-w) on affected critical files.",
                    token =>
                    {
                        int fixedCount = 0;
                        foreach (string entry in unsafeFiles)
                        {
                            string p = entry.Split(' ')[0];
                            string q = PosixPlatformAdapter.EscapeShellSingleQuoted(p);
                            if (PlatformManager.Adapter.RunShellCommand("chmod o-w " + q, 5000, token).Succeeded) fixedCount++;
                        }
                        return fixedCount == unsafeFiles.Count
                            ? FixOutcome.Ok(string.Format("Hardened permissions on {0} critical file(s).", fixedCount))
                            : FixOutcome.Fail("Could not harden all files (root privileges required).");
                    }));
            }
        }

        // =====================================================================
        // WINDOWS-SPECIFIC CAPABILITY-GATED PROBES
        // =====================================================================
        static void ProbeRegistryLockouts(List<FaultFinding> findings, CancellationToken ct)
        {
            var checks = new[]
            {
                new { Name = "Task Manager", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\System", Val = "DisableTaskMgr" },
                new { Name = "Command Prompt", Path = @"Software\Policies\Microsoft\Windows\System", Val = "DisableCMD" },
                new { Name = "Control Panel & Settings", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", Val = "NoControlPanel" },
                new { Name = "Folder Options", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", Val = "NoFolderOptions" },
                new { Name = "Run Dialog (Win+R)", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", Val = "NoRun" },
                new { Name = "Explorer Context Menu", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", Val = "NoViewContextMenu" },
                new { Name = "Registry Editor", Path = @"Software\Microsoft\Windows\CurrentVersion\Policies\System", Val = "DisableRegistryTools" }
            };

            List<Tuple<bool, string, string, string>> blocked = new List<Tuple<bool, string, string, string>>();
            foreach (var c in checks)
            {
                if (IsPolicyBlocked(false, c.Path, c.Val)) blocked.Add(Tuple.Create(false, c.Path, c.Val, "HKCU (" + c.Name + ")"));
                if (IsPolicyBlocked(true, c.Path, c.Val)) blocked.Add(Tuple.Create(true, c.Path, c.Val, "HKLM (" + c.Name + ")"));
            }

            if (blocked.Count > 0)
            {
                findings.Add(CreateFinding(
                    "WIN_POLICY_LOCKOUT",
                    FaultCategory.SystemPolicies,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    string.Format("Restricted Windows administrative tool(s) detected ({0})", blocked.Count),
                    "One or more essential Windows administration tools are blocked by Registry policies.",
                    "Malware residue, broken Group Policy, or restrictive tweak left behind.",
                    string.Join(", ", blocked.Select(b => b.Item4)),
                    "Reset all detected lockout policies to 0 and create a rollback backup.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("WIN_POLICY_LOCKOUT", "Policy lockouts restore");
                        foreach (var b in blocked)
                        {
                            RollbackManager.CaptureRegistryValue(snap, b.Item1, b.Item2, b.Item3);
                            RegistryKey root = b.Item1 ? Registry.LocalMachine : Registry.CurrentUser;
                            using (RegistryKey key = root.OpenSubKey(b.Item2, true))
                            {
                                if (key != null) key.SetValue(b.Item3, 0, RegistryValueKind.DWord);
                            }
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok(string.Format("Restored {0} blocked Windows policy setting(s).", blocked.Count), rbId);
                    }));
            }
        }

        static bool IsPolicyBlocked(bool localMachine, string subKey, string valueName)
        {
            try
            {
                RegistryKey root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
                using (RegistryKey key = root.OpenSubKey(subKey, false))
                {
                    object v = key == null ? null : key.GetValue(valueName);
                    return v is int && (int)v != 0;
                }
            }
            catch { return false; }
        }

        static void ProbeFirewallHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            List<string> offProfiles = new List<string>();
            var profiles = new[]
            {
                new { Key = "DomainProfile", Label = "Domain" },
                new { Key = "StandardProfile", Label = "Private" },
                new { Key = "PublicProfile", Label = "Public" }
            };

            foreach (var p in profiles)
            {
                try
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + p.Key, false))
                    {
                        object v = key == null ? null : key.GetValue("EnableFirewall");
                        if (v is int && (int)v == 0) offProfiles.Add(p.Label);
                    }
                }
                catch { }
            }

            if (offProfiles.Count > 0)
            {
                findings.Add(CreateFinding(
                    "WIN_FIREWALL_DISABLED",
                    FaultCategory.SystemPolicies,
                    FaultSeverity.Warning,
                    FixSafety.Moderate,
                    string.Format("Windows Defender Firewall is disabled on {0} profile(s)", offProfiles.Count),
                    "Firewall protection is turned off for: " + string.Join(", ", offProfiles) + ".",
                    "Manual override, third-party tool conflict, or malware tampering.",
                    "Disabled profiles: " + string.Join(", ", offProfiles),
                    "Re-enable Windows Firewall on all network profiles.",
                    token =>
                    {
                        CommandResult res = Utilities.RunCommandWithOutput("netsh advfirewall set allprofiles state on", 15000, token);
                        if (res.Succeeded) return FixOutcome.Ok("Enabled Windows Firewall across all profiles.");
                        return FixOutcome.Fail("Failed to enable Windows Firewall: " + (string.IsNullOrEmpty(res.StdErr) ? res.StdOut : res.StdErr));
                    }));
            }
        }

        static void ProbeIfeoAndShell(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] criticalBins = { "taskmgr.exe", "cmd.exe", "regedit.exe", "explorer.exe", "powershell.exe", "msconfig.exe", "mmc.exe", "rstrui.exe" };
            List<string> hijacked = new List<string>();

            try
            {
                using (RegistryKey ifeo = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options", false))
                {
                    if (ifeo != null)
                    {
                        foreach (string bin in criticalBins)
                        {
                            using (RegistryKey sub = ifeo.OpenSubKey(bin, false))
                            {
                                string dbg = sub == null ? null : sub.GetValue("Debugger", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                                if (!string.IsNullOrWhiteSpace(dbg))
                                {
                                    string cleanPath = dbg.Trim().Trim('"');
                                    bool looksLegitMonitor = (cleanPath.IndexOf("procexp", StringComparison.OrdinalIgnoreCase) >= 0
                                        || cleanPath.IndexOf("SystemInformer", StringComparison.OrdinalIgnoreCase) >= 0
                                        || cleanPath.IndexOf("ProcessHacker", StringComparison.OrdinalIgnoreCase) >= 0)
                                        && File.Exists(cleanPath);
                                    if (!looksLegitMonitor)
                                    {
                                        hijacked.Add(bin + " -> " + dbg);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            catch { }

            if (hijacked.Count > 0)
            {
                findings.Add(CreateFinding(
                    "REG_IFEO_HIJACK",
                    FaultCategory.RegistryAndShell,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    string.Format("Critical Windows executable(s) hijacked via IFEO Debugger ({0})", hijacked.Count),
                    "Image File Execution Options contains Debugger redirects that prevent essential system tools from launching.",
                    "Malware hijack or leftover uninstall of a replacement utility pointing to a dead executable.",
                    string.Join("; ", hijacked),
                    "Remove invalid Debugger values from Image File Execution Options.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_IFEO_HIJACK", "IFEO Debugger cleanup");
                        int removed = 0;
                        foreach (string entry in hijacked)
                        {
                            string bin = entry.Split(new[] { " -> " }, StringSplitOptions.None)[0];
                            string subPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" + bin;
                            RollbackManager.CaptureRegistryValue(snap, true, subPath, "Debugger");
                            using (RegistryKey k = Registry.LocalMachine.OpenSubKey(subPath, true))
                            {
                                if (k != null)
                                {
                                    k.DeleteValue("Debugger", false);
                                    removed++;
                                }
                            }
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok(string.Format("Cleared {0} IFEO Debugger hijack(s).", removed), rbId);
                    }));
            }

            try
            {
                const string winlogonPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(winlogonPath, false))
                {
                    string shell = key == null ? null : key.GetValue("Shell") as string;
                    if (!string.IsNullOrWhiteSpace(shell) && !string.Equals(shell.Trim(), "explorer.exe", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(CreateFinding(
                            "REG_WINLOGON_SHELL",
                            FaultCategory.RegistryAndShell,
                            FaultSeverity.Critical,
                            FixSafety.Moderate,
                            "Winlogon Shell value is altered from explorer.exe",
                            "Windows Desktop shell is configured to launch a non-standard program instead of explorer.exe.",
                            "Shell replacement software or malware persistence entry.",
                            "HKLM\\" + winlogonPath + "\\Shell = \"" + shell + "\"",
                            "Restore Winlogon Shell to default \"explorer.exe\".",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_WINLOGON_SHELL", "Restore Winlogon Shell");
                                RollbackManager.CaptureRegistryValue(snap, true, winlogonPath, "Shell");
                                using (RegistryKey wKey = Registry.LocalMachine.OpenSubKey(winlogonPath, true))
                                {
                                    if (wKey == null) return FixOutcome.Fail("Cannot open Winlogon key.");
                                    wKey.SetValue("Shell", "explorer.exe", RegistryValueKind.String);
                                }
                                string rbId = RollbackManager.CommitSnapshot(snap);
                                return FixOutcome.Ok("Restored Winlogon Shell to explorer.exe.", rbId, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbeBrokenStartupEntries(List<FaultFinding> findings, CancellationToken ct)
        {
            var broken = new List<Tuple<bool, string, string, string>>();
            var targets = new[]
            {
                Tuple.Create(false, StartupHelper.CurrentUserRun),
                Tuple.Create(true, StartupHelper.LocalMachineRun)
            };

            foreach (var t in targets)
            {
                try
                {
                    RegistryKey root = t.Item1 ? Registry.LocalMachine : Registry.CurrentUser;
                    using (RegistryKey key = root.OpenSubKey(t.Item2, false))
                    {
                        if (key == null) continue;
                        foreach (string name in key.GetValueNames())
                        {
                            string cmd = key.GetValue(name) as string;
                            if (string.IsNullOrWhiteSpace(cmd)) continue;
                            string exe = ExtractExecutablePath(cmd);
                            if (string.IsNullOrEmpty(exe)) continue;

                            string expanded = Environment.ExpandEnvironmentVariables(exe);
                            if (expanded.Length >= 3 && char.IsLetter(expanded[0]) && expanded[1] == ':' && expanded[2] == '\\' && !File.Exists(expanded))
                            {
                                broken.Add(Tuple.Create(t.Item1, t.Item2, name, expanded));
                            }
                        }
                    }
                }
                catch { }
            }

            if (broken.Count > 0)
            {
                findings.Add(CreateFinding(
                    "STARTUP_BROKEN_ENTRIES",
                    FaultCategory.RegistryAndShell,
                    FaultSeverity.Info,
                    FixSafety.SafeAuto,
                    string.Format("Broken startup entries pointing to missing files ({0})", broken.Count),
                    "Windows attempts to launch programs at sign-in whose executable files no longer exist.",
                    "Incomplete uninstallation or manually deleted application folders.",
                    string.Join("; ", broken.Take(5).Select(b => b.Item3 + " -> " + b.Item4)),
                    "Back up and remove orphaned startup registry entries.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("STARTUP_BROKEN_ENTRIES", "Remove broken startup entries");
                        int removed = 0;
                        foreach (var b in broken)
                        {
                            RollbackManager.CaptureRegistryValue(snap, b.Item1, b.Item2, b.Item3);
                            RegistryKey root = b.Item1 ? Registry.LocalMachine : Registry.CurrentUser;
                            using (RegistryKey k = root.OpenSubKey(b.Item2, true))
                            {
                                if (k != null)
                                {
                                    k.DeleteValue(b.Item3, false);
                                    removed++;
                                }
                            }
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok(string.Format("Removed {0} broken startup entry(ies).", removed), rbId);
                    }));
            }
        }

        static string ExtractExecutablePath(string command)
        {
            if (string.IsNullOrWhiteSpace(command)) return string.Empty;
            string s = command.Trim();
            if (s.StartsWith("\"", StringComparison.Ordinal))
            {
                int end = s.IndexOf('"', 1);
                return end > 1 ? s.Substring(1, end - 1).Trim() : string.Empty;
            }
            string[] exts = { ".exe", ".bat", ".cmd", ".vbs", ".msc", ".com" };
            foreach (string ext in exts)
            {
                int idx = s.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
                if (idx > 0) return s.Substring(0, idx + ext.Length).Trim();
            }
            return string.Empty;
        }

        static void ProbeCriticalServices(List<FaultFinding> findings, CancellationToken ct)
        {
            List<string> stopped = PlatformManager.Adapter.GetFailedServices(ct).ToList();

            if (stopped.Count > 0)
            {
                findings.Add(CreateFinding(
                    "SVC_CRITICAL_STOPPED",
                    FaultCategory.WindowsServices,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    string.Format("Essential Windows service(s) not running ({0})", stopped.Count),
                    "Core Windows services required for networking, logging, security, or hardware queries are stopped.",
                    "Service crash, accidental disabling, or dependency failure.",
                    "Stopped services: " + string.Join(", ", stopped),
                    "Ensure automatic startup type and restart the stopped critical services.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("SVC_CRITICAL_STOPPED", "Start critical services");
                        int started = 0;
                        foreach (string name in stopped)
                        {
                            RollbackManager.CaptureServiceState(snap, name, "demand", false);
                            PlatformManager.Adapter.SetServiceStartMode(name, "auto", token);
                            if (PlatformManager.Adapter.RestartService(name, token)) started++;
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return started == stopped.Count
                            ? FixOutcome.Ok(string.Format("Successfully started {0} critical service(s).", started), rbId)
                            : FixOutcome.Fail(string.Format("Started {0} of {1} service(s); check Event Viewer for remaining errors.", started, stopped.Count));
                    }));
            }

            if (OptionsHelper.CurrentOptions == null || !OptionsHelper.CurrentOptions.DisablePrintService)
            {
                string spoolDir = Path.Combine(CleanHelper.System32Folder, "spool", "PRINTERS");
                try
                {
                    if (Directory.Exists(spoolDir))
                    {
                        string[] stuckJobs = Directory.GetFiles(spoolDir);
                        if (stuckJobs.Length > 0)
                        {
                            findings.Add(CreateFinding(
                                "SVC_SPOOLER_STUCK",
                                FaultCategory.WindowsServices,
                                FaultSeverity.Warning,
                                FixSafety.SafeAuto,
                                string.Format("Print Spooler has {0} stuck job file(s)", stuckJobs.Length),
                                "Stale files in the Print Spooler queue can freeze printing or consume high CPU.",
                                "Interrupted print job or crashed printer driver.",
                                spoolDir + " (" + stuckJobs.Length + " file(s))",
                                "Stop Print Spooler, clear stale spool files, and restart the service.",
                                token =>
                                {
                                    Utilities.StopService("Spooler");
                                    int cleared = 0;
                                    foreach (string file in Directory.GetFiles(spoolDir))
                                    {
                                        try { File.Delete(file); cleared++; } catch { }
                                    }
                                    Utilities.StartService("Spooler");
                                    return FixOutcome.Ok(string.Format("Cleared {0} stuck print job(s) and restarted Spooler.", cleared));
                                }));
                        }
                    }
                }
                catch { }
            }
        }

        static void ProbeWindowsUpdateHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            if (OptionsHelper.CurrentOptions != null && OptionsHelper.CurrentOptions.DisableAutomaticUpdates) return;

            List<string> disabledWu = new List<string>();
            string[] wuServices = { "wuauserv", "BITS" };
            foreach (string svc in wuServices)
            {
                try
                {
                    using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + svc, false))
                    {
                        object start = key == null ? null : key.GetValue("Start");
                        if (start is int && (int)start == 4) disabledWu.Add(svc);
                    }
                }
                catch { }
            }

            if (disabledWu.Count > 0)
            {
                findings.Add(CreateFinding(
                    "WIN_UPDATE_DISABLED_STACK",
                    FaultCategory.WindowsServices,
                    FaultSeverity.Warning,
                    FixSafety.Moderate,
                    "Windows Update services are disabled while Automatic Updates tweak is OFF",
                    "Windows Update or BITS is disabled in the registry, which can break security updates and Microsoft Store installs.",
                    "Leftover tweak or external utility disabled update services.",
                    "Disabled services: " + string.Join(", ", disabledWu),
                    "Restore demand/manual startup for Windows Update (wuauserv) and BITS, then start them.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("WIN_UPDATE_DISABLED_STACK", "Restore Windows Update services");
                        foreach (string svc in disabledWu)
                        {
                            string path = @"SYSTEM\CurrentControlSet\Services\" + svc;
                            RollbackManager.CaptureRegistryValue(snap, true, path, "Start");
                            PlatformManager.Adapter.SetServiceStartMode(svc, "demand", token);
                            Utilities.StartService(svc);
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok("Restored Windows Update service configuration.", rbId);
                    }));
            }
        }

        static bool TestProxyReachable(string proxySpec)
        {
            try
            {
                string first = proxySpec.Split(';')[0].Trim();
                int eq = first.IndexOf('=');
                if (eq >= 0) first = first.Substring(eq + 1).Trim();
                if (first.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) first = first.Substring(7);
                if (first.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) first = first.Substring(8);

                string host = first;
                int port = 80;
                int colon = first.LastIndexOf(':');
                if (colon > 0 && int.TryParse(first.Substring(colon + 1), out int parsedPort))
                {
                    host = first.Substring(0, colon);
                    port = parsedPort;
                }

                using (var client = new System.Net.Sockets.TcpClient())
                {
                    IAsyncResult ar = client.BeginConnect(host, port, null, null);
                    bool connected = ar.AsyncWaitHandle.WaitOne(800, false);
                    if (!connected) return false;
                    client.EndConnect(ar);
                    return true;
                }
            }
            catch
            {
                return false;
            }
        }

        static void ProbePendingFileRenames(List<FaultFinding> findings, CancellationToken ct)
        {
            const string smPath = @"SYSTEM\CurrentControlSet\Control\Session Manager";
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(smPath, false))
                {
                    string[] ops = key == null ? null : key.GetValue("PendingFileRenameOperations") as string[];
                    if (ops != null && ops.Length > 20)
                    {
                        findings.Add(CreateFinding(
                            "SYS_PENDING_FILE_RENAMES",
                            FaultCategory.SystemIntegrity,
                            FaultSeverity.Warning,
                            FixSafety.Moderate,
                            string.Format("Large queue of stuck PendingFileRenameOperations ({0} entries)", ops.Length / 2),
                            "Stuck pending reboot file operations can block software installers, drivers, and Windows Updates.",
                            "Failed installer cleanup or repeated deferred file deletions.",
                            "HKLM\\" + smPath + "\\PendingFileRenameOperations (" + ops.Length + " strings)",
                            "Back up and clear stuck PendingFileRenameOperations (or reboot Windows first).",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SYS_PENDING_FILE_RENAMES", "Clear PendingFileRenameOperations");
                                RollbackManager.CaptureRegistryValue(snap, true, smPath, "PendingFileRenameOperations");
                                using (RegistryKey wKey = Registry.LocalMachine.OpenSubKey(smPath, true))
                                {
                                    if (wKey != null) wKey.DeleteValue("PendingFileRenameOperations", false);
                                }
                                string rbId = RollbackManager.CommitSnapshot(snap);
                                return FixOutcome.Ok("Cleared stuck PendingFileRenameOperations queue.", rbId);
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbeWmiRepository(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!Utilities.IsAdmin()) return;
            CommandResult res = Utilities.RunCommandWithOutput("winmgmt /verifyrepository", 20000, ct);
            if (res.TimedOut || res.ExitCode == 5) return;

            string combined = (res.StdOut + " " + res.StdErr).ToLowerInvariant();
            if (combined.Contains("access is denied") || combined.Contains("acesso negado")) return;

            bool inconsistent = res.ExitCode != 0
                || combined.Contains("inconsistent")
                || combined.Contains("inconsistente");

            if (inconsistent)
            {
                findings.Add(CreateFinding(
                    "SYS_WMI_INCONSISTENT",
                    FaultCategory.SystemIntegrity,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    "WMI Repository inconsistency detected",
                    "The Windows Management Instrumentation repository failed consistency verification, which breaks Hardware Info and system utilities.",
                    "Improper shutdown, corrupted WBEM database, or broken driver MOF registration.",
                    string.IsNullOrWhiteSpace(res.StdOut) ? res.StdErr : res.StdOut,
                    "Run automated WMI repository salvage (winmgmt /salvagerepository).",
                    token =>
                    {
                        CommandResult fix = Utilities.RunCommandWithOutput("winmgmt /salvagerepository", 60000, token);
                        if (fix.Succeeded) return FixOutcome.Ok("WMI repository salvaged successfully: " + fix.StdOut);
                        return FixOutcome.Fail("WMI salvage returned code " + fix.ExitCode + ": " + (string.IsNullOrEmpty(fix.StdErr) ? fix.StdOut : fix.StdErr));
                    }));
            }
        }

        static void ProbeWindowsCrashEvents(List<FaultFinding> findings, CancellationToken ct)
        {
            DateTime cutoff = DateTime.Now.AddHours(-48);
            int appCrashes = 0;
            int unexpectedShutdowns = 0;
            Dictionary<string, int> crashingApps = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (EventLog appLog = new EventLog("Application"))
                {
                    int inspected = 0;
                    for (int i = appLog.Entries.Count - 1; i >= 0 && inspected < 400; i--, inspected++)
                    {
                        if (ct.IsCancellationRequested) break;
                        EventLogEntry entry = appLog.Entries[i];
                        if (entry.TimeGenerated < cutoff) break;
                        if (entry.EntryType == EventLogEntryType.Error &&
                            string.Equals(entry.Source, "Application Error", StringComparison.OrdinalIgnoreCase))
                        {
                            appCrashes++;
                            string appName = ExtractFaultingAppName(entry.Message);
                            if (!string.IsNullOrEmpty(appName))
                            {
                                int count;
                                crashingApps[appName] = crashingApps.TryGetValue(appName, out count) ? count + 1 : 1;
                            }
                        }
                    }
                }
            }
            catch { }

            try
            {
                using (EventLog sysLog = new EventLog("System"))
                {
                    int inspected = 0;
                    for (int i = sysLog.Entries.Count - 1; i >= 0 && inspected < 400; i--, inspected++)
                    {
                        if (ct.IsCancellationRequested) break;
                        EventLogEntry entry = sysLog.Entries[i];
                        if (entry.TimeGenerated < cutoff) break;
                        long id = entry.InstanceId & 0xFFFF;
                        if (id == 41 && string.Equals(entry.Source, "Microsoft-Windows-Kernel-Power", StringComparison.OrdinalIgnoreCase))
                        {
                            unexpectedShutdowns++;
                        }
                        else if (id == 1001 && string.Equals(entry.Source, "Microsoft-Windows-WER-SystemErrorReporting", StringComparison.OrdinalIgnoreCase))
                        {
                            unexpectedShutdowns++;
                        }
                    }
                }
            }
            catch { }

            if (unexpectedShutdowns > 0)
            {
                findings.Add(CreateFinding(
                    "SYS_UNEXPECTED_CRASHES",
                    FaultCategory.SystemIntegrity,
                    FaultSeverity.Critical,
                    FixSafety.Moderate,
                    string.Format("Detected {0} unexpected system crash / BSOD event(s) in the last 48h", unexpectedShutdowns),
                    "Windows System Event Log recorded Kernel-Power 41 or BugCheck events recently.",
                    "Unstable driver, hardware power fault, corrupted system files, or aggressive overclock.",
                    string.Format("{0} critical shutdown/BSOD event(s) in System log", unexpectedShutdowns),
                    "Run automated System File Checker (sfc /scannow) to verify and repair OS files.",
                    token =>
                    {
                        CommandResult sfc = Utilities.RunCommandWithOutput("sfc /scannow", 300000, token);
                        if (sfc.TimedOut) return FixOutcome.Fail("SFC timed out before completing.");
                        return sfc.Succeeded
                            ? FixOutcome.Ok("System File Checker completed cleanly.", null, requiresRestart: true)
                            : FixOutcome.Fail("SFC exited with code " + sfc.ExitCode + ". Run DISM RestoreHealth if corruption persists.");
                    }));
            }

            if (appCrashes >= 5)
            {
                string top = string.Join(", ", crashingApps.OrderByDescending(kv => kv.Value).Take(3).Select(kv => kv.Key + " (" + kv.Value + "x)"));
                findings.Add(CreateFinding(
                    "SYS_REPEATED_APP_CRASHES",
                    FaultCategory.SystemIntegrity,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    string.Format("Repeated application crashes detected ({0} in last 48h)", appCrashes),
                    "Multiple application faults were logged in the Windows Application Event Log.",
                    "Corrupted app caches, outdated runtimes, or accumulated WER crash artifacts.",
                    string.IsNullOrEmpty(top) ? appCrashes + " Application Error events" : "Top faulting apps: " + top,
                    "Clean Windows Error Reporting queues and stale temporary files.",
                    token =>
                    {
                        int deleted = CleanWerAndTemp(includeTemp: false);
                        return FixOutcome.Ok(string.Format("Cleaned {0} crash report file(s) from WER queues.", deleted));
                    }));
            }
        }

        static string ExtractFaultingAppName(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return string.Empty;
            Match m = Regex.Match(message, @"([A-Za-z0-9_\-\.]+\.exe)", RegexOptions.IgnoreCase);
            return m.Success ? m.Groups[1].Value : string.Empty;
        }

        static int CleanWerAndTemp(bool includeTemp)
        {
            List<string> folders = new List<string>();
            if (PlatformManager.IsWindows)
            {
                folders.Add(Path.Combine(CleanHelper.ProfileAppDataLocal, "Microsoft", "Windows", "WER", "ReportArchive"));
                folders.Add(Path.Combine(CleanHelper.ProfileAppDataLocal, "Microsoft", "Windows", "WER", "ReportQueue"));
                folders.Add(Path.Combine(CleanHelper.ProgramData, "Microsoft", "Windows", "WER", "ReportArchive"));
                folders.Add(Path.Combine(CleanHelper.ProgramData, "Microsoft", "Windows", "WER", "ReportQueue"));
            }
            if (includeTemp) folders.Add(PlatformManager.Current.TempDirectory);

            int removed = 0;
            foreach (string folder in folders)
            {
                if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
                try
                {
                    foreach (string file in Directory.EnumerateFiles(folder, "*", SearchOption.TopDirectoryOnly))
                    {
                        try { File.Delete(file); removed++; } catch { }
                    }
                    foreach (string dir in Directory.EnumerateDirectories(folder))
                    {
                        try { Directory.Delete(dir, true); removed++; } catch { }
                    }
                }
                catch { }
            }
            return removed;
        }

        static void ProbeIconCacheHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                string explorerCacheDir = Path.Combine(CleanHelper.ProfileAppDataLocal, "Microsoft", "Windows", "Explorer");
                if (!Directory.Exists(explorerCacheDir)) return;

                string[] dbFiles = Directory.GetFiles(explorerCacheDir, "iconcache_*.db");
                long totalSize = 0;
                foreach (string f in dbFiles)
                {
                    try { totalSize += new FileInfo(f).Length; } catch { }
                }

                if (totalSize > 150L * 1024L * 1024L)
                {
                    findings.Add(CreateFinding(
                        "SHELL_ICON_CACHE_BLOAT",
                        FaultCategory.StorageAndCache,
                        FaultSeverity.Info,
                        FixSafety.Moderate,
                        string.Format("Explorer icon cache database is oversized ({0})", ByteSize.FromBytes(totalSize)),
                        "Oversized icon cache files can cause blank/corrupted desktop icons and Explorer slowdowns.",
                        "Long-term icon cache fragmentation across updates.",
                        string.Format("{0} iconcache_*.db file(s) in {1}", dbFiles.Length, explorerCacheDir),
                        "Restart Explorer and clear iconcache_*.db so Windows rebuilds a fresh cache.",
                        token =>
                        {
                            Utilities.RunCommandWithOutput("taskkill /f /im explorer.exe", 10000, token);
                            Thread.Sleep(400);
                            int cleared = 0;
                            foreach (string f in Directory.GetFiles(explorerCacheDir, "iconcache_*.db"))
                            {
                                try { File.Delete(f); cleared++; } catch { }
                            }
                            Process.Start("explorer.exe");
                            return FixOutcome.Ok(string.Format("Rebuilt Explorer icon cache ({0} file(s) cleared).", cleared));
                        }));
                }
            }
            catch { }
        }

        static void ProbeComponentStoreHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!Utilities.IsAdmin()) return;
            CommandResult res = Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /CheckHealth", 25000, ct);
            if (res.TimedOut || res.ExitCode == 740) return;

            string text = (res.StdOut + " " + res.StdErr).ToLowerInvariant();
            bool repairable = text.Contains("repairable") || text.Contains("reparável") || text.Contains("corrupt") || text.Contains("corrompid");

            if (repairable)
            {
                findings.Add(CreateFinding(
                    "SYS_DISM_CORRUPTION",
                    FaultCategory.SystemIntegrity,
                    FaultSeverity.Critical,
                    FixSafety.Moderate,
                    "Windows Component Store corruption detected by DISM",
                    "DISM flagged the Windows image component store as corrupted/repairable.",
                    "Incomplete Windows Update, disk sector error, or interrupted power loss.",
                    res.StdOut,
                    "Run automated DISM /RestoreHealth followed by SFC /scannow to repair system files.",
                    token =>
                    {
                        CommandResult dism = Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /RestoreHealth", 600000, token);
                        if (!dism.Succeeded)
                            return FixOutcome.Fail("DISM RestoreHealth failed (code " + dism.ExitCode + "): " + (string.IsNullOrEmpty(dism.StdErr) ? dism.StdOut : dism.StdErr));

                        CommandResult sfc = Utilities.RunCommandWithOutput("sfc /scannow", 300000, token);
                        return FixOutcome.Ok("DISM RestoreHealth and SFC completed (SFC exit code " + sfc.ExitCode + ").", null, requiresRestart: true);
                    }));
            }
        }

        static void ProbeClockSanity(List<FaultFinding> findings, CancellationToken ct)
        {
            int year = DateTime.UtcNow.Year;
            if (year < 2024 || year > 2040)
            {
                findings.Add(CreateFinding(
                    "SYS_CLOCK_SKEW",
                    FaultCategory.SystemIntegrity,
                    FaultSeverity.Critical,
                    FixSafety.ManualGuided,
                    string.Format(CultureInfo.InvariantCulture, "System clock is severely out of range (year {0})", year),
                    "An invalid system clock breaks TLS/HTTPS certificates, OAuth authentication, Windows Update, and package signatures.",
                    "BIOS/CMOS battery failure or disabled NTP time synchronization.",
                    "UTC timestamp: " + DateTime.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                    "Synchronize system clock via NTP (w32tm /resync or timedatectl).",
                    null));
            }
        }

        static void ProbeProxyEnvironment(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] vars = new[] { "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy" };
            foreach (string varName in vars)
            {
                string val = Environment.GetEnvironmentVariable(varName);
                if (string.IsNullOrWhiteSpace(val)) continue;
                Uri parsed;
                bool ok = Uri.TryCreate(val.Trim(), UriKind.Absolute, out parsed)
                    && (string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
                        || string.Equals(parsed.Scheme, "socks5", StringComparison.OrdinalIgnoreCase));
                if (!ok)
                {
                    findings.Add(CreateFinding(
                        "NET_PROXY_ENV_INVALID",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Warning,
                        FixSafety.ManualGuided,
                        string.Format("Malformed proxy environment variable '{0}'", varName),
                        "An invalid HTTP_PROXY/HTTPS_PROXY variable causes CLI tools, git, curl, and package managers to fail connecting.",
                        "Stale or mistyped proxy configuration in user/system environment.",
                        varName + "=" + val,
                        "Correct or remove the malformed proxy environment variable.",
                        null));
                    break;
                }
            }
        }

        static void ProbeWindowsTlsHardening(List<FaultFinding> findings, CancellationToken ct)
        {
            const string subKey = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(subKey, false))
                {
                    if (key == null) return;
                    object enabledObj = key.GetValue("Enabled");
                    if (enabledObj != null && Convert.ToInt32(enabledObj, CultureInfo.InvariantCulture) == 0)
                    {
                        findings.Add(CreateFinding(
                            "SEC_WIN_TLS12_DISABLED",
                            FaultCategory.SystemPolicies,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            "Windows SCHANNEL TLS 1.2 Client is explicitly disabled",
                            "Disabling TLS 1.2 breaks HTTPS connections, Windows Update, winget, and modern secure APIs.",
                            "Legacy hardening script or corrupted SCHANNEL registry policy.",
                            @"HKLM\" + subKey + @"\Enabled = 0",
                            "Re-enable SCHANNEL TLS 1.2 Client (Enabled=1, DisabledByDefault=0) with automatic rollback.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SEC_WIN_TLS12_DISABLED", "Re-enable SCHANNEL TLS 1.2 Client");
                                RollbackManager.CaptureRegistryValue(snap, true, subKey, "Enabled");
                                RollbackManager.CaptureRegistryValue(snap, true, subKey, "DisabledByDefault");
                                RollbackManager.CommitSnapshot(snap);

                                using (RegistryKey w = Registry.LocalMachine.CreateSubKey(subKey))
                                {
                                    w.SetValue("Enabled", 1, RegistryValueKind.DWord);
                                    w.SetValue("DisabledByDefault", 0, RegistryValueKind.DWord);
                                }
                                return FixOutcome.Ok("Re-enabled Windows SCHANNEL TLS 1.2 Client.", snap.Id, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbeMissingOsEssentials(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                OsEssentialsReport report = OsEssentialsAdvisor.AnalyzeCurrentOs();
                List<OsEssentialApp> missingCrit = report.Apps
                    .Where(a => !a.Installed && a.Priority == EssentialPriority.Critical)
                    .ToList();
                foreach (OsEssentialApp app in missingCrit.Take(3))
                {
                    OsEssentialApp current = app;
                    bool canAuto = !string.IsNullOrWhiteSpace(current.InstallCommand) && !current.InstallCommand.StartsWith("Manual", StringComparison.OrdinalIgnoreCase);
                    findings.Add(CreateFinding(
                        "OS_ESSENTIAL_MISSING_" + current.Id,
                        FaultCategory.SystemIntegrity,
                        FaultSeverity.Warning,
                        canAuto ? FixSafety.Moderate : FixSafety.ManualGuided,
                        "Missing critical OS essential: " + current.Name,
                        current.WhyNeeded,
                        "Essential runtime or system utility is absent on " + report.PlatformFamily + ".",
                        "Expected via " + current.PackageManager + " | Command: " + current.InstallCommand,
                        canAuto ? ("Install via " + current.PackageManager + ": " + current.InstallCommand) : ("Install manually: " + current.FallbackUrl),
                        canAuto ? (Func<CancellationToken, FixOutcome>)(token => OsEssentialsAdvisor.InstallEssentialAsync(current, false, token).GetAwaiter().GetResult()) : null));
                }
            }
            catch { }
        }

        static void ProbePortAndSocketConflicts(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                IPGlobalProperties props = IPGlobalProperties.GetIPGlobalProperties();
                TcpConnectionInformation[] conns = props.GetActiveTcpConnections();
                int closeWait = conns.Count(c => c.State == TcpState.CloseWait);
                if (closeWait > 80)
                {
                    findings.Add(CreateFinding(
                        "NET_SOCKET_CLOSE_WAIT_LEAK",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Warning,
                        FixSafety.SafeAuto,
                        string.Format(CultureInfo.InvariantCulture, "High TCP CLOSE_WAIT socket accumulation ({0} sockets)", closeWait),
                        "Accumulated CLOSE_WAIT sockets indicate applications failing to close half-open network handles, risking port exhaustion.",
                        "Hung network client/service or stale DNS/TCP connection pool.",
                        string.Format(CultureInfo.InvariantCulture, "Active TCP: {0}, CLOSE_WAIT: {1}", conns.Length, closeWait),
                        "Flush OS DNS cache and refresh network stack state.",
                        token => PlatformManager.Adapter.FlushDnsCache()
                            ? FixOutcome.Ok("Flushed DNS cache to relieve stale TCP/DNS socket pools.")
                            : FixOutcome.Fail("DNS cache flush requires elevated privileges.")));
                }
            }
            catch { }
        }

        static void ProbeSoftwareAndPathConflicts(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
                if (string.IsNullOrWhiteSpace(pathEnv)) return;

                char sep = PlatformManager.Current.PathSeparator;
                bool isWin = PlatformManager.IsWindows;
                string[] dirs = pathEnv.Split(sep)
                    .Select(d => d.Trim().Trim('"'))
                    .Where(d => !string.IsNullOrEmpty(d) && Directory.Exists(d))
                    .Distinct(PlatformManager.Current.PathComparer)
                    .ToArray();

                string[] criticalBins = isWin
                    ? new[] { "openssl.exe", "python.exe", "node.exe", "git.exe" }
                    : new[] { "openssl", "python3", "node", "git", "curl" };

                List<string> shadowed = new List<string>();
                foreach (string bin in criticalBins)
                {
                    List<string> hits = new List<string>();
                    foreach (string dir in dirs)
                    {
                        try
                        {
                            string candidate = Path.Combine(dir, bin);
                            if (File.Exists(candidate)) hits.Add(candidate);
                        }
                        catch { }
                    }
                    if (hits.Count >= 3)
                    {
                        shadowed.Add(string.Format(CultureInfo.InvariantCulture, "{0} ({1} copies: {2})", bin, hits.Count, string.Join(", ", hits.Take(3))));
                    }
                }

                if (shadowed.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "SOFT_PATH_BINARY_CONFLICT",
                        FaultCategory.AppRuntime,
                        FaultSeverity.Info,
                        FixSafety.ManualGuided,
                        string.Format(CultureInfo.InvariantCulture, "Multiple shadowed software binaries detected in PATH ({0} tool(s))", shadowed.Count),
                        "Having 3+ copies of the same runtime/tool on PATH causes version conflicts, DLL mismatches, and broken CLI automation.",
                        "Overlapping package managers or leftover uninstalled toolchains on PATH.",
                        string.Join(" | ", shadowed.Take(3)),
                        "Keep only one canonical installation directory in PATH for each runtime/tool.",
                        null));
                }
            }
            catch { }
        }

        static void ProbePackageManagerLocks(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                if (PlatformManager.IsWindows)
                {
                    const string inProgressKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\InProgress";
                    using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(inProgressKey, false))
                    {
                        if (rk != null)
                        {
                            Process[] msiProcs = Process.GetProcessesByName("msiexec");
                            bool msiRunning = msiProcs.Length > 0;
                            foreach (Process mp in msiProcs) { try { mp.Dispose(); } catch { } }
                            if (!msiRunning)
                            {
                                findings.Add(CreateFinding(
                                    "PKG_WIN_MSI_STALE_LOCK",
                                    FaultCategory.RegistryAndShell,
                                    FaultSeverity.Warning,
                                    FixSafety.SafeAuto,
                                    "Stale Windows Installer (MSI) InProgress lock detected",
                                    "A leftover Installer\\InProgress registry lock blocks all new software installations and updates with Error 1618.",
                                    "Previous MSI installer crashed or was interrupted before releasing its registry lock.",
                                    @"HKLM\" + inProgressKey + " exists while no msiexec.exe process is running",
                                    "Remove stale Installer\\InProgress lock key so software installations can proceed.",
                                    token =>
                                    {
                                        try
                                        {
                                            Registry.LocalMachine.DeleteSubKeyTree(inProgressKey, false);
                                            return FixOutcome.Ok("Cleared stale Windows Installer InProgress lock.");
                                        }
                                        catch (Exception ex)
                                        {
                                            return FixOutcome.Fail("Failed to clear Installer lock: " + ex.Message);
                                        }
                                    }));
                            }
                        }
                    }
                }
                else
                {
                    string[] lockFiles = new[] { "/var/lib/dpkg/lock-frontend", "/var/lib/pacman/db.lck", "/var/cache/dnf/metadata_lock.pid" };
                    foreach (string lf in lockFiles)
                    {
                        if (!File.Exists(lf)) continue;
                        DateTime lastWrite = File.GetLastWriteTimeUtc(lf);
                        if ((DateTime.UtcNow - lastWrite).TotalMinutes >= 30)
                        {
                            string targetLock = lf;
                            findings.Add(CreateFinding(
                                "PKG_POSIX_STALE_LOCK",
                                FaultCategory.PosixSystem,
                                FaultSeverity.Warning,
                                FixSafety.Moderate,
                                "Stale package manager lock file detected: " + Path.GetFileName(targetLock),
                                "An abandoned lock file older than 30 minutes prevents OS updates and software installations.",
                                "Interrupted apt/dpkg/pacman/dnf transaction.",
                                targetLock + " (last modified " + lastWrite.ToString("u", CultureInfo.InvariantCulture) + ")",
                                "Back up and remove stale lock file, then reconcile package state.",
                                token =>
                                {
                                    RollbackSnapshot snap = RollbackManager.BeginSnapshot("PKG_POSIX_STALE_LOCK", "Remove stale package lock " + targetLock);
                                    RollbackManager.CaptureFile(snap, targetLock);
                                    RollbackManager.CommitSnapshot(snap);
                                    File.Delete(targetLock);
                                    return FixOutcome.Ok("Removed stale package lock " + targetLock + ".", snap.Id);
                                }));
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeZombieAndHungProcesses(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                if (!PlatformManager.IsWindows)
                {
                    CommandResult ps = Utilities.RunCommandWithOutput("ps -eo stat=", 5000, ct);
                    if (!ps.TimedOut && ps.Succeeded && !string.IsNullOrWhiteSpace(ps.StdOut))
                    {
                        int zombies = ps.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                            .Count(l => l.Trim().StartsWith("Z", StringComparison.Ordinal));
                        if (zombies >= 10)
                        {
                            findings.Add(CreateFinding(
                                "PROC_POSIX_ZOMBIES",
                                FaultCategory.PosixSystem,
                                FaultSeverity.Warning,
                                FixSafety.ManualGuided,
                                string.Format(CultureInfo.InvariantCulture, "High count of zombie/defunct processes ({0})", zombies),
                                "Accumulated zombie processes indicate a parent service failing to reap child processes, exhausting PID tables.",
                                "Misbehaving daemon or container entrypoint without init reaping.",
                                zombies + " defunct (Z) processes detected via ps",
                                "Inspect parent PIDs (`ps -eo pid,ppid,stat,comm | grep Z`) and restart the offending parent service.",
                                null));
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbePosixConfigAndLibraryConflicts(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                if (PlatformManager.IsWindows) return;
                if (Directory.Exists("/usr/local/bin"))
                {
                    CommandResult cr = Utilities.RunCommandWithOutput("find /usr/local/bin -maxdepth 1 -xtype l 2>/dev/null", 5000, ct);
                    if (!cr.TimedOut && !string.IsNullOrWhiteSpace(cr.StdOut))
                    {
                        string[] broken = cr.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        if (broken.Length > 0)
                        {
                            findings.Add(CreateFinding(
                                "POSIX_BROKEN_SYMLINKS",
                                FaultCategory.PosixSystem,
                                FaultSeverity.Warning,
                                FixSafety.SafeAuto,
                                string.Format(CultureInfo.InvariantCulture, "{0} broken executable symlink(s) in /usr/local/bin", broken.Length),
                                "Broken symlinks in /usr/local/bin cause 'command not found' or 'No such file or directory' conflicts.",
                                "Removed software leaving dangling symlinks behind.",
                                string.Join(", ", broken.Take(5)),
                                "Remove dangling symlinks in /usr/local/bin.",
                                token =>
                                {
                                    int removed = 0;
                                    foreach (string p in broken)
                                    {
                                        try { File.Delete(p.Trim()); removed++; } catch { }
                                    }
                                    return removed > 0
                                        ? FixOutcome.Ok("Removed " + removed + " broken symlink(s) from /usr/local/bin.")
                                        : FixOutcome.Fail("Root privileges required to remove broken symlinks in /usr/local/bin.");
                                }));
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeRegistryConflictsAndOrphans(List<FaultFinding> findings, CancellationToken ct)
        {
            // 1. Verify .exe shell open association integrity (malware/tweak hijacks break running all apps)
            try
            {
                const string exeCmdPath = @"exefile\shell\open\command";
                using (RegistryKey rk = Registry.ClassesRoot.OpenSubKey(exeCmdPath, false))
                {
                    string cmd = rk != null ? (rk.GetValue(string.Empty) as string) : null;
                    if (!string.IsNullOrWhiteSpace(cmd) && !string.Equals(cmd.Trim(), "\"%1\" %*", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(CreateFinding(
                            "REG_EXE_ASSOCIATION_CORRUPT",
                            FaultCategory.RegistryAndShell,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            "Corrupted or hijacked .exe file association in Registry",
                            "HKCR\\exefile\\shell\\open\\command does not match '\"%1\" %*', which can prevent executable files from launching or route them through hijackers.",
                            "Malware persistence or broken registry cleaner modification.",
                            "Current value: " + cmd,
                            "Restore default '\"%1\" %*' executable open command with rollback checkpoint.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_EXE_ASSOCIATION_CORRUPT", "Restore .exe Registry association");
                                RollbackManager.CaptureRegistryValue(snap, true, @"SOFTWARE\Classes\" + exeCmdPath, string.Empty);
                                RollbackManager.CommitSnapshot(snap);
                                using (RegistryKey w = Registry.ClassesRoot.CreateSubKey(exeCmdPath))
                                {
                                    w.SetValue(string.Empty, "\"%1\" %*", RegistryValueKind.String);
                                }
                                return FixOutcome.Ok("Restored default HKCR\\exefile\\shell\\open\\command value.", snap.Id);
                            }));
                    }
                }
            }
            catch { }

            // 2. Detect conflicting/suspicious AppInit_DLLs entries (inject into every user32 process and cause crashes)
            try
            {
                const string winKeyPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(winKeyPath, false))
                {
                    if (rk != null)
                    {
                        string appInit = (rk.GetValue("AppInit_DLLs") as string ?? string.Empty).Trim();
                        object loadObj = rk.GetValue("LoadAppInit_DLLs");
                        bool loadEnabled = loadObj != null && Convert.ToInt32(loadObj, CultureInfo.InvariantCulture) != 0;
                        if (loadEnabled && !string.IsNullOrEmpty(appInit))
                        {
                            findings.Add(CreateFinding(
                                "REG_APPINIT_DLL_CONFLICT",
                                FaultCategory.RegistryAndShell,
                                FaultSeverity.Warning,
                                FixSafety.SafeAuto,
                                "Active AppInit_DLLs global DLL injection detected",
                                "AppInit_DLLs injects DLLs into every desktop application process, frequently causing app crashes, conflicts, and security risks.",
                                "Legacy overlay/hook utility or adware registered in AppInit_DLLs.",
                                "AppInit_DLLs = " + appInit,
                                "Disable LoadAppInit_DLLs and clear AppInit_DLLs with atomic rollback.",
                                token =>
                                {
                                    RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_APPINIT_DLL_CONFLICT", "Disable AppInit_DLLs injection");
                                    RollbackManager.CaptureRegistryValue(snap, true, winKeyPath, "LoadAppInit_DLLs");
                                    RollbackManager.CaptureRegistryValue(snap, true, winKeyPath, "AppInit_DLLs");
                                    RollbackManager.CommitSnapshot(snap);
                                    using (RegistryKey w = Registry.LocalMachine.OpenSubKey(winKeyPath, true))
                                    {
                                        w.SetValue("LoadAppInit_DLLs", 0, RegistryValueKind.DWord);
                                        w.SetValue("AppInit_DLLs", string.Empty, RegistryValueKind.String);
                                    }
                                    return FixOutcome.Ok("Disabled AppInit_DLLs global injection.", snap.Id, requiresRestart: true);
                                }));
                        }
                    }
                }
            }
            catch { }

            // 3. Detect orphaned App Paths entries pointing to deleted executables
            try
            {
                const string appPathsRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
                List<string> orphaned = new List<string>();
                using (RegistryKey root = Registry.LocalMachine.OpenSubKey(appPathsRoot, false))
                {
                    if (root != null)
                    {
                        foreach (string sub in root.GetSubKeyNames())
                        {
                            if (ct.IsCancellationRequested) break;
                            try
                            {
                                using (RegistryKey sk = root.OpenSubKey(sub, false))
                                {
                                    string target = sk != null ? (sk.GetValue(string.Empty) as string) : null;
                                    if (string.IsNullOrWhiteSpace(target)) continue;
                                    string expanded = Environment.ExpandEnvironmentVariables(target.Trim().Trim('"'));
                                    if (expanded.Length >= 3 && expanded[1] == ':' && !File.Exists(expanded))
                                    {
                                        orphaned.Add(sub);
                                    }
                                }
                            }
                            catch { }
                        }
                    }
                }

                if (orphaned.Count >= 3)
                {
                    List<string> targets = orphaned.Take(25).ToList();
                    findings.Add(CreateFinding(
                        "REG_ORPHANED_APP_PATHS",
                        FaultCategory.RegistryAndShell,
                        FaultSeverity.Info,
                        FixSafety.SafeAuto,
                        string.Format(CultureInfo.InvariantCulture, "{0} orphaned App Paths registry entry(ies) pointing to deleted executables", orphaned.Count),
                        "Stale App Paths entries cause broken Win+R / ShellExecute launches and software lookup conflicts.",
                        "Uninstalled applications left dead registration keys behind.",
                        string.Join(", ", targets.Take(8)),
                        "Clean orphaned App Paths entries whose target executables no longer exist.",
                        token =>
                        {
                            int cleaned = 0;
                            using (RegistryKey rootW = Registry.LocalMachine.OpenSubKey(appPathsRoot, true))
                            {
                                if (rootW == null) return FixOutcome.Fail("Administrator privileges required to clean App Paths.");
                                foreach (string sub in targets)
                                {
                                    try { rootW.DeleteSubKeyTree(sub, false); cleaned++; } catch { }
                                }
                            }
                            return FixOutcome.Ok(string.Format(CultureInfo.InvariantCulture, "Cleaned {0} orphaned App Paths registry entry(ies).", cleaned));
                        }));
                }
            }
            catch { }
        }

        static void ProbeMissingSystemFiles(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                if (PlatformManager.IsWindows)
                {
                    string sysRoot = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
                    string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
                    if (string.IsNullOrEmpty(sys32)) return;

                    string[] criticalOsFiles = new[]
                    {
                        Path.Combine(sys32, "cmd.exe"),
                        Path.Combine(sys32, "svchost.exe"),
                        Path.Combine(sys32, "dism.exe"),
                        Path.Combine(sys32, "sfc.exe"),
                        Path.Combine(sys32, "netsh.exe"),
                        Path.Combine(sys32, "ipconfig.exe"),
                        Path.Combine(sys32, "msiexec.exe"),
                        Path.Combine(sys32, "ws2_32.dll"),
                        Path.Combine(sys32, "kernel32.dll"),
                        Path.Combine(sys32, "ntdll.dll"),
                        Path.Combine(sys32, "user32.dll"),
                        Path.Combine(sys32, "advapi32.dll"),
                        Path.Combine(sysRoot, "explorer.exe")
                    };

                    List<string> damagedOs = new List<string>();
                    foreach (string path in criticalOsFiles)
                    {
                        if (!File.Exists(path) || new FileInfo(path).Length == 0)
                        {
                            damagedOs.Add(Path.GetFileName(path));
                        }
                    }

                    if (damagedOs.Count > 0)
                    {
                        findings.Add(CreateFinding(
                            "SYS_MISSING_CRITICAL_BINARIES",
                            FaultCategory.SystemIntegrity,
                            FaultSeverity.Critical,
                            FixSafety.Moderate,
                            string.Format(CultureInfo.InvariantCulture, "{0} critical Windows system file(s) missing or 0-byte corrupted", damagedOs.Count),
                            "Missing or zero-byte core Windows binaries cause boot failures, broken apps, BSODs, and shell crashes.",
                            "Disk corruption, aborted OS update, or accidental deletion/malware damage.",
                            string.Join(", ", damagedOs),
                            "Run definitive DISM /RestoreHealth followed by SFC /scannow to restore missing OS binaries.",
                            token =>
                            {
                                CommandResult dism = Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /RestoreHealth", 600000, token);
                                CommandResult sfc = Utilities.RunCommandWithOutput("sfc /scannow", 300000, token);
                                return (dism.Succeeded || sfc.Succeeded)
                                    ? FixOutcome.Ok("Completed DISM RestoreHealth + SFC /scannow restoration.", null, requiresRestart: true)
                                    : FixOutcome.Fail("DISM/SFC failed (codes " + dism.ExitCode + "/" + sfc.ExitCode + ").");
                            }));
                    }

                    // Check critical Visual C++ runtime DLLs (very common missing-DLL app crash symptom!)
                    string[] vcDlls = new[] { Path.Combine(sys32, "vcruntime140.dll"), Path.Combine(sys32, "msvcp140.dll") };
                    List<string> missingVc = vcDlls.Where(p => !File.Exists(p) || new FileInfo(p).Length == 0).Select(Path.GetFileName).ToList();
                    if (missingVc.Count > 0)
                    {
                        findings.Add(CreateFinding(
                            "SYS_MISSING_VCRUNTIME_DLL",
                            FaultCategory.AppRuntime,
                            FaultSeverity.Warning,
                            FixSafety.Moderate,
                            "Missing Visual C++ runtime DLL(s): " + string.Join(", ", missingVc),
                            "Apps and games fail to start with 'VCRUNTIME140.dll / MSVCP140.dll was not found' errors.",
                            "Microsoft Visual C++ 2015-2022 Redistributable (x64) is missing or damaged.",
                            string.Join(", ", missingVc),
                            "Install/repair Microsoft Visual C++ 2015-2022 Redistributable via winget.",
                            token =>
                            {
                                CommandResult r = Utilities.RunCommandWithOutput("winget install --id Microsoft.VCRedist.2015+.x64 --exact --accept-package-agreements --accept-source-agreements", 180000, token);
                                return r.Succeeded
                                    ? FixOutcome.Ok("Installed Microsoft Visual C++ 2015-2022 Redistributable (x64).")
                                    : FixOutcome.Fail("winget VCRedist install failed (code " + r.ExitCode + ").");
                            }));
                    }

                    // Check missing network config files (hosts / services)
                    string etcDir = Path.Combine(sys32, "drivers", "etc");
                    string hostsPath = Path.Combine(etcDir, "hosts");
                    if (!File.Exists(hostsPath))
                    {
                        findings.Add(CreateFinding(
                            "SYS_MISSING_HOSTS_FILE",
                            FaultCategory.NetworkStack,
                            FaultSeverity.Warning,
                            FixSafety.SafeAuto,
                            "System hosts file is missing",
                            "Missing drivers\\etc\\hosts breaks local hostname resolution and hosts-based ad/malware blocking.",
                            "Deleted by malware, cleaner tool, or disk error.",
                            hostsPath,
                            "Recreate a clean RFC-compliant Windows hosts file with localhost loopback.",
                            token =>
                            {
                                Directory.CreateDirectory(etcDir);
                                string content = "# Restored by Optimizer Universal Definitive Repair\r\n127.0.0.1       localhost\r\n::1             localhost\r\n";
                                RollbackManager.WriteFileAtomically(hostsPath, new UTF8Encoding(false).GetBytes(content));
                                return FixOutcome.Ok("Recreated clean system hosts file at " + hostsPath + ".");
                            }));
                    }
                }
                else
                {
                    // POSIX missing critical system files
                    string[] posixFiles = new[] { "/etc/hosts", "/etc/resolv.conf", "/bin/sh" };
                    List<string> missingPosix = posixFiles.Where(p => !File.Exists(p) || new FileInfo(p).Length == 0).ToList();
                    if (missingPosix.Count > 0)
                    {
                        findings.Add(CreateFinding(
                            "SYS_MISSING_POSIX_FILES",
                            FaultCategory.PosixSystem,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            "Missing or empty critical POSIX system file(s): " + string.Join(", ", missingPosix),
                            "Missing /etc/hosts or /etc/resolv.conf breaks DNS, package managers, and local service resolution.",
                            "Corrupted container/OS image or failed system update.",
                            string.Join(", ", missingPosix),
                            "Recreate missing /etc/hosts and /etc/resolv.conf with safe defaults.",
                            token =>
                            {
                                int restored = 0;
                                if (!File.Exists("/etc/hosts") || new FileInfo("/etc/hosts").Length == 0)
                                {
                                    RollbackManager.WriteFileAtomically("/etc/hosts", new UTF8Encoding(false).GetBytes("127.0.0.1 localhost\n::1 localhost\n"));
                                    restored++;
                                }
                                if (!File.Exists("/etc/resolv.conf") || new FileInfo("/etc/resolv.conf").Length == 0)
                                {
                                    RollbackManager.WriteFileAtomically("/etc/resolv.conf", new UTF8Encoding(false).GetBytes("nameserver 1.1.1.1\nnameserver 9.9.9.9\n"));
                                    restored++;
                                }
                                return restored > 0
                                    ? FixOutcome.Ok("Restored " + restored + " missing POSIX network config file(s).")
                                    : FixOutcome.Fail("Root permissions required or binary /bin/sh requires package manager reinstall.");
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbeNetworkStackSymptoms(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                // Symptom 1: APIPA 169.254.x.x self-assigned address on an active interface (DHCP failure symptom)
                List<string> apipaNics = new List<string>();
                foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    IPInterfaceProperties ipProps = nic.GetIPProperties();
                    foreach (UnicastIPAddressInformation uni in ipProps.UnicastAddresses)
                    {
                        if (uni.Address != null && uni.Address.ToString().StartsWith("169.254.", StringComparison.Ordinal))
                        {
                            apipaNics.Add(nic.Name + " (" + uni.Address + ")");
                        }
                    }
                }
                if (apipaNics.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "NET_APIPA_DHCP_FAILURE",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Warning,
                        FixSafety.SafeAuto,
                        "Active network adapter stuck on APIPA self-assigned IP (169.254.x.x)",
                        "An APIPA address indicates DHCP failure — the classic symptom of 'No Internet / Unidentified Network'.",
                        "Stale DHCP lease, stopped Dhcp client service, or Winsock/TCP-IP stack glitch.",
                        string.Join(", ", apipaNics),
                        "Reset DNS cache, start Dhcp service, and renew DHCP IP lease.",
                        token =>
                        {
                            if (PlatformManager.IsWindows)
                            {
                                Utilities.RunCommandWithOutput("ipconfig /flushdns", 10000, token);
                                Utilities.RunCommandWithOutput("ipconfig /release", 15000, token);
                                Utilities.RunCommandWithOutput("ipconfig /renew", 20000, token);
                                return FixOutcome.Ok("Flushed DNS and renewed DHCP IP leases.");
                            }
                            PlatformManager.Adapter.FlushDnsCache();
                            return FixOutcome.Ok("Flushed POSIX DNS cache.");
                        }));
                }

                // Symptom 2: Windows WinHTTP proxy hijack (breaks Windows Update, winget, .NET apps while browser works!)
                if (PlatformManager.IsWindows)
                {
                    CommandResult wh = Utilities.RunCommandWithOutput("netsh winhttp show proxy", 6000, ct);
                    if (!wh.TimedOut && wh.Succeeded && !string.IsNullOrWhiteSpace(wh.StdOut))
                    {
                        string low = wh.StdOut.ToLowerInvariant();
                        if ((low.Contains("127.0.0.1") || low.Contains("localhost")) && !low.Contains("direct access"))
                        {
                            findings.Add(CreateFinding(
                                "NET_WINHTTP_PROXY_HIJACK",
                                FaultCategory.NetworkStack,
                                FaultSeverity.Warning,
                                FixSafety.SafeAuto,
                                "WinHTTP system proxy is forced to localhost/127.0.0.1",
                                "A stale WinHTTP loopback proxy breaks Windows Update, Microsoft Store, winget, and .NET HTTP calls even when browsers work.",
                                "Leftover VPN/Fiddler/proxy debugger or adware WinHTTP configuration.",
                                wh.StdOut.Trim(),
                                "Reset WinHTTP proxy to Direct Access (`netsh winhttp reset proxy`).",
                                token =>
                                {
                                    CommandResult rst = Utilities.RunCommandWithOutput("netsh winhttp reset proxy", 10000, token);
                                    return rst.Succeeded
                                        ? FixOutcome.Ok("Reset WinHTTP proxy to Direct Access.")
                                        : FixOutcome.Fail("Failed to reset WinHTTP proxy (code " + rst.ExitCode + ").");
                                }));
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeShellAssociationsAndAudio(List<FaultFinding> findings, CancellationToken ct)
        {
            // 1. Verify .bat / .cmd / .lnk / .msi file associations
            var assocChecks = new[]
            {
                Tuple.Create("batfile\\shell\\open\\command", "\"%1\" %*", "Batch (.bat) script association"),
                Tuple.Create("cmdfile\\shell\\open\\command", "\"%1\" %*", "Command (.cmd) script association")
            };
            foreach (var chk in assocChecks)
            {
                try
                {
                    using (RegistryKey rk = Registry.ClassesRoot.OpenSubKey(chk.Item1, false))
                    {
                        string val = rk != null ? (rk.GetValue(string.Empty) as string) : null;
                        if (!string.IsNullOrWhiteSpace(val) && !string.Equals(val.Trim(), chk.Item2, StringComparison.OrdinalIgnoreCase))
                        {
                            string keyPath = chk.Item1;
                            string expected = chk.Item2;
                            string label = chk.Item3;
                            findings.Add(CreateFinding(
                                "REG_SHELL_ASSOC_" + keyPath.Substring(0, 3).ToUpperInvariant(),
                                FaultCategory.RegistryAndShell,
                                FaultSeverity.Critical,
                                FixSafety.SafeAuto,
                                "Corrupted " + label + " in Registry",
                                "Broken script associations prevent installers, repair scripts, and system tools from running.",
                                "Malware hijack or defective registry cleaner.",
                                "HKCR\\" + keyPath + " = " + val,
                                "Restore default '" + expected + "' handler with rollback snapshot.",
                                token =>
                                {
                                    RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_SHELL_ASSOC", "Restore " + label);
                                    RollbackManager.CaptureRegistryValue(snap, true, @"SOFTWARE\Classes\" + keyPath, string.Empty);
                                    RollbackManager.CommitSnapshot(snap);
                                    using (RegistryKey w = Registry.ClassesRoot.CreateSubKey(keyPath))
                                    {
                                        w.SetValue(string.Empty, expected, RegistryValueKind.String);
                                    }
                                    return FixOutcome.Ok("Restored default " + label + ".", snap.Id);
                                }));
                        }
                    }
                }
                catch { }
            }

            // 2. Verify Winlogon Userinit includes userinit.exe (missing userinit causes instant logoff loop symptom!)
            try
            {
                const string wlPath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(wlPath, false))
                {
                    string userinit = rk != null ? (rk.GetValue("Userinit") as string) : null;
                    if (!string.IsNullOrWhiteSpace(userinit) && userinit.IndexOf("userinit.exe", StringComparison.OrdinalIgnoreCase) < 0)
                    {
                        string expectedUi = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "userinit.exe") + ",";
                        findings.Add(CreateFinding(
                            "REG_WINLOGON_USERINIT_CORRUPT",
                            FaultCategory.RegistryAndShell,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            "Corrupted Winlogon Userinit value (sign-in loop risk)",
                            "Missing userinit.exe in Winlogon\\Userinit causes Windows to immediately sign users back out upon login.",
                            "Malware tampering or broken shell replacement.",
                            "Userinit = " + userinit,
                            "Restore default Userinit path (" + expectedUi + ") with rollback checkpoint.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("REG_WINLOGON_USERINIT_CORRUPT", "Restore Winlogon Userinit");
                                RollbackManager.CaptureRegistryValue(snap, true, wlPath, "Userinit");
                                RollbackManager.CommitSnapshot(snap);
                                using (RegistryKey w = Registry.LocalMachine.OpenSubKey(wlPath, true))
                                {
                                    w.SetValue("Userinit", expectedUi, RegistryValueKind.String);
                                }
                                return FixOutcome.Ok("Restored Winlogon Userinit to " + expectedUi + ".", snap.Id, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }

            // 3. Audio Stack Symptom ("Red X on Volume icon / No Audio Service running")
            try
            {
                using (ServiceController sc = new ServiceController("Audiosrv"))
                {
                    if (sc.Status == ServiceControllerStatus.Stopped)
                    {
                        using (RegistryKey sk = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Audiosrv", false))
                        {
                            int start = sk != null ? Convert.ToInt32(sk.GetValue("Start") ?? 2, CultureInfo.InvariantCulture) : 2;
                            if (start == 4) // Explicitly disabled
                            {
                                findings.Add(CreateFinding(
                                    "SVC_AUDIO_DISABLED",
                                    FaultCategory.WindowsServices,
                                    FaultSeverity.Warning,
                                    FixSafety.SafeAuto,
                                    "Windows Audio service (Audiosrv) is disabled (No Sound symptom)",
                                    "Disabling Audiosrv causes the 'Audio Service is not running' red X error and disables all sound devices.",
                                    "Aggressive tweak script or driver crash disabled Audiosrv.",
                                    "Audiosrv Start=4 (Disabled), Status=Stopped",
                                    "Re-enable Audiosrv (Automatic) and start the Windows Audio service.",
                                    token =>
                                    {
                                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("SVC_AUDIO_DISABLED", "Re-enable Audiosrv");
                                        RollbackManager.CaptureRegistryValue(snap, true, @"SYSTEM\CurrentControlSet\Services\Audiosrv", "Start");
                                        RollbackManager.CommitSnapshot(snap);
                                        Utilities.RunCommandWithOutput("sc config AudioEndpointBuilder start= auto", 8000, token);
                                        Utilities.RunCommandWithOutput("sc config Audiosrv start= auto", 8000, token);
                                        Utilities.RunCommandWithOutput("net start AudioEndpointBuilder", 10000, token);
                                        Utilities.RunCommandWithOutput("net start Audiosrv", 10000, token);
                                        return FixOutcome.Ok("Re-enabled and started Windows Audio services.", snap.Id);
                                    }));
                            }
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeDiskDirtyAndBsodSymptoms(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!Utilities.IsAdmin()) return;
            try
            {
                string sysDrive = Path.GetPathRoot(Environment.SystemDirectory);
                if (!string.IsNullOrEmpty(sysDrive) && sysDrive.Length >= 2)
                {
                    string driveSpec = sysDrive.Substring(0, 2);
                    CommandResult dirty = Utilities.RunCommandWithOutput("fsutil dirty query " + driveSpec, 8000, ct);
                    if (!dirty.TimedOut && dirty.Succeeded && !string.IsNullOrWhiteSpace(dirty.StdOut))
                    {
                        string low = dirty.StdOut.ToLowerInvariant();
                        if ((low.Contains("is dirty") || low.Contains("está sujo") || low.Contains("sujo")) &&
                            !low.Contains("not dirty") && !low.Contains("não está sujo"))
                        {
                            findings.Add(CreateFinding(
                                "SYS_NTFS_VOLUME_DIRTY",
                                FaultCategory.SystemIntegrity,
                                FaultSeverity.Critical,
                                FixSafety.Moderate,
                                "System drive " + driveSpec + " NTFS Dirty Bit is set (filesystem corruption symptom)",
                                "Windows flagged " + driveSpec + " as dirty due to unclean shutdown or NTFS metadata corruption.",
                                "Power loss, bad sectors, or storage driver crash.",
                                dirty.StdOut.Trim(),
                                "Schedule offline CHKDSK /F on next reboot to definitively repair NTFS structures.",
                                token =>
                                {
                                    CommandResult chk = Utilities.RunCommandWithOutput("cmd.exe /c echo Y | chkdsk " + driveSpec + " /f", 15000, token);
                                    return FixOutcome.Ok("Scheduled CHKDSK /F on " + driveSpec + " for next reboot (exit " + chk.ExitCode + ").", null, requiresRestart: true);
                                }));
                        }
                    }
                }

                // Check recent BSOD minidumps (last 14 days)
                string minidumpDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Minidump");
                if (Directory.Exists(minidumpDir))
                {
                    DateTime cutoff = DateTime.UtcNow.AddDays(-14);
                    List<FileInfo> recentDumps = new DirectoryInfo(minidumpDir)
                        .GetFiles("*.dmp")
                        .Where(f => f.LastWriteTimeUtc >= cutoff)
                        .OrderByDescending(f => f.LastWriteTimeUtc)
                        .ToList();
                    if (recentDumps.Count >= 2)
                    {
                        findings.Add(CreateFinding(
                            "SYS_RECENT_BSOD_CRASHES",
                            FaultCategory.SystemIntegrity,
                            FaultSeverity.Warning,
                            FixSafety.Moderate,
                            string.Format(CultureInfo.InvariantCulture, "{0} recent BSOD kernel crash dump(s) detected in last 14 days", recentDumps.Count),
                            "Repeated Blue Screen crashes indicate corrupted system files, unstable drivers, or memory/disk faults.",
                            "Faulty kernel driver, corrupted system binary, or RAM/storage instability.",
                            "Latest dump: " + recentDumps[0].Name + " (" + recentDumps[0].LastWriteTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) + ")",
                            "Run DISM /RestoreHealth + SFC /scannow to repair any damaged OS/driver image files.",
                            token =>
                            {
                                CommandResult dism = Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /RestoreHealth", 600000, token);
                                CommandResult sfc = Utilities.RunCommandWithOutput("sfc /scannow", 300000, token);
                                return FixOutcome.Ok("Completed DISM + SFC post-BSOD system file integrity repair (codes " + dism.ExitCode + "/" + sfc.ExitCode + ").", null, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbeSecurityUacAndCoreServices(List<FaultFinding> findings, CancellationToken ct)
        {
            // 1. Broken UAC (EnableLUA = 0 breaks Store apps, Settings, Edge sandboxing & Windows Security)
            try
            {
                const string uacKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(uacKey, false))
                {
                    object luaObj = rk != null ? rk.GetValue("EnableLUA") : null;
                    if (luaObj != null && Convert.ToInt32(luaObj, CultureInfo.InvariantCulture) == 0)
                    {
                        findings.Add(CreateFinding(
                            "SEC_UAC_DISABLED",
                            FaultCategory.SystemPolicies,
                            FaultSeverity.Warning,
                            FixSafety.Moderate,
                            "User Account Control (EnableLUA) is completely disabled",
                            "Disabling EnableLUA breaks UWP/Microsoft Store apps, modern Windows Settings, and privilege isolation.",
                            "Legacy tweak disabled EnableLUA instead of adjusting consent prompt level.",
                            @"HKLM\" + uacKey + @"\EnableLUA = 0",
                            "Re-enable EnableLUA=1 with atomic rollback checkpoint.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SEC_UAC_DISABLED", "Re-enable UAC EnableLUA");
                                RollbackManager.CaptureRegistryValue(snap, true, uacKey, "EnableLUA");
                                RollbackManager.CommitSnapshot(snap);
                                using (RegistryKey w = Registry.LocalMachine.OpenSubKey(uacKey, true))
                                {
                                    w.SetValue("EnableLUA", 1, RegistryValueKind.DWord);
                                }
                                return FixOutcome.Ok("Re-enabled UAC (EnableLUA=1).", snap.Id, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }

            // 2. Disabled Windows Time (W32Time) service (breaks TLS certs & Windows Update sync)
            try
            {
                const string w32Key = @"SYSTEM\CurrentControlSet\Services\W32Time";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(w32Key, false))
                {
                    if (rk != null && Convert.ToInt32(rk.GetValue("Start") ?? 3, CultureInfo.InvariantCulture) == 4)
                    {
                        findings.Add(CreateFinding(
                            "SVC_W32TIME_DISABLED",
                            FaultCategory.WindowsServices,
                            FaultSeverity.Warning,
                            FixSafety.SafeAuto,
                            "Windows Time synchronization service (W32Time) is disabled",
                            "Disabled NTP time sync causes clock drift that breaks HTTPS/TLS certificates, OAuth, and Windows Update.",
                            "Service was manually disabled or altered by a hardening script.",
                            @"HKLM\" + w32Key + @"\Start = 4 (Disabled)",
                            "Restore W32Time to Manual/Auto start and trigger NTP resync.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SVC_W32TIME_DISABLED", "Re-enable W32Time");
                                RollbackManager.CaptureRegistryValue(snap, true, w32Key, "Start");
                                RollbackManager.CommitSnapshot(snap);
                                Utilities.RunCommandWithOutput("sc config W32Time start= auto", 8000, token);
                                Utilities.RunCommandWithOutput("net start W32Time", 10000, token);
                                Utilities.RunCommandWithOutput("w32tm /resync /force", 10000, token);
                                return FixOutcome.Ok("Re-enabled W32Time and triggered NTP clock synchronization.", snap.Id);
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbePosixDeepDamage(List<FaultFinding> findings, CancellationToken ct)
        {
            if (PlatformManager.IsWindows) return;
            try
            {
                // Symptom 1: Root filesystem remounted Read-Only (ext4/xfs journal corruption symptom)
                CommandResult mnt = Utilities.RunCommandWithOutput("mount 2>/dev/null", 5000, ct);
                if (!mnt.TimedOut && mnt.Succeeded && !string.IsNullOrWhiteSpace(mnt.StdOut))
                {
                    foreach (string line in mnt.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        if (line.Contains(" on / ") && (line.Contains("(ro,") || line.Contains(",ro)") || line.Contains("(ro)")))
                        {
                            findings.Add(CreateFinding(
                                "POSIX_ROOT_READONLY",
                                FaultCategory.PosixSystem,
                                FaultSeverity.Critical,
                                FixSafety.ManualGuided,
                                "Root filesystem (/) is mounted Read-Only (corruption symptom)",
                                "Linux/UNIX kernels remount '/' read-only when filesystem errors or I/O failures occur.",
                                "Filesystem journal error, disk bad block, or failed storage controller.",
                                line.Trim(),
                                "Schedule fsck on reboot (`sudo touch /forcefsck`) and inspect `dmesg` / `smartctl -H`.",
                                null));
                            break;
                        }
                    }
                }

                // Symptom 2: Oversized systemd journal logs (> 1 GB)
                CommandResult jdu = Utilities.RunCommandWithOutput("journalctl --disk-usage 2>/dev/null", 5000, ct);
                if (!jdu.TimedOut && jdu.Succeeded && !string.IsNullOrWhiteSpace(jdu.StdOut))
                {
                    Match m = Regex.Match(jdu.StdOut, @"(\d+(?:\.\d+)?)\s*G", RegexOptions.IgnoreCase);
                    if (m.Success && double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out double gb) && gb >= 1.0)
                    {
                        findings.Add(CreateFinding(
                            "POSIX_JOURNAL_BLOAT",
                            FaultCategory.StorageAndCache,
                            FaultSeverity.Warning,
                            FixSafety.SafeAuto,
                            string.Format(CultureInfo.InvariantCulture, "Systemd journal logs are oversized ({0:0.0} GB)", gb),
                            "Excessive systemd journal files consume root partition space and slow down log queries.",
                            "Missing SystemMaxUse cap in /etc/systemd/journald.conf.",
                            jdu.StdOut.Trim(),
                            "Vacuum systemd journal down to 200 MB (`journalctl --vacuum-size=200M`).",
                            token =>
                            {
                                CommandResult vac = Utilities.RunCommandWithOutput("journalctl --vacuum-size=200M 2>&1", 20000, token);
                                return vac.Succeeded
                                    ? FixOutcome.Ok("Vacuumed systemd journal to 200 MB.")
                                    : FixOutcome.Fail("journalctl vacuum failed (root privileges required).");
                            }));
                    }
                }
            }
            catch { }
        }

        static void ProbePnpDriverErrors(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!PlatformManager.IsWindows) return;
            try
            {
                List<string> brokenDevices = new List<string>();
                using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher(
                    "SELECT Name, ConfigManagerErrorCode, PNPDeviceID FROM Win32_PnPEntity WHERE ConfigManagerErrorCode != 0"))
                using (System.Management.ManagementObjectCollection results = s.Get())
                {
                    foreach (System.Management.ManagementBaseObject mo in results)
                    {
                        if (ct.IsCancellationRequested) break;
                        int code = Convert.ToInt32(mo["ConfigManagerErrorCode"] ?? 0, CultureInfo.InvariantCulture);
                        if (code == 22) continue; // Code 22 = manually disabled by user (intentional)
                        string name = Convert.ToString(mo["Name"] ?? "Unknown Device", CultureInfo.InvariantCulture);
                        brokenDevices.Add(string.Format(CultureInfo.InvariantCulture, "{0} (Code {1})", name, code));
                    }
                }

                if (brokenDevices.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "HW_PNP_DRIVER_ERRORS",
                        FaultCategory.SystemIntegrity,
                        FaultSeverity.Warning,
                        FixSafety.Moderate,
                        string.Format(CultureInfo.InvariantCulture, "{0} hardware device(s) reporting missing or failing drivers", brokenDevices.Count),
                        "Device Manager reports hardware with error codes (e.g. Code 10/28/43), causing missing audio, Wi-Fi, GPU, or USB instability.",
                        "Missing driver package, corrupted INF, or failed Windows Update driver install.",
                        string.Join(" | ", brokenDevices.Take(6)),
                        "Trigger PnP hardware rescan (`pnputil /scan-devices`) and inspect vendor drivers (Intel/AMD/NVIDIA/Realtek).",
                        token =>
                        {
                            CommandResult r = Utilities.RunCommandWithOutput("pnputil /scan-devices", 30000, token);
                            return r.Succeeded
                                ? FixOutcome.Ok("Triggered PnP hardware device driver rescan (`pnputil /scan-devices`).")
                                : FixOutcome.Fail("pnputil scan failed (code " + r.ExitCode + ").");
                        }));
                }
            }
            catch { }
        }

        static void ProbeDiskSmartHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                if (PlatformManager.IsWindows)
                {
                    List<string> failingDisks = new List<string>();
                    using (System.Management.ManagementObjectSearcher s = new System.Management.ManagementObjectSearcher(
                        "SELECT Model, Status FROM Win32_DiskDrive"))
                    using (System.Management.ManagementObjectCollection drives = s.Get())
                    {
                        foreach (System.Management.ManagementBaseObject mo in drives)
                        {
                            string st = Convert.ToString(mo["Status"] ?? "OK", CultureInfo.InvariantCulture);
                            string model = Convert.ToString(mo["Model"] ?? "Disk", CultureInfo.InvariantCulture);
                            if (!string.Equals(st, "OK", StringComparison.OrdinalIgnoreCase))
                            {
                                failingDisks.Add(model + " (" + st + ")");
                            }
                        }
                    }

                    try
                    {
                        using (System.Management.ManagementObjectSearcher smart = new System.Management.ManagementObjectSearcher(
                            @"\\.\root\wmi", "SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus"))
                        using (System.Management.ManagementObjectCollection col = smart.Get())
                        {
                            foreach (System.Management.ManagementBaseObject mo in col)
                            {
                                bool pred = mo["PredictFailure"] != null && Convert.ToBoolean(mo["PredictFailure"], CultureInfo.InvariantCulture);
                                if (pred)
                                {
                                    failingDisks.Add("SMART PredictFailure: " + Convert.ToString(mo["InstanceName"] ?? "StorageDrive", CultureInfo.InvariantCulture));
                                }
                            }
                        }
                    }
                    catch { }

                    if (failingDisks.Count > 0)
                    {
                        findings.Add(CreateFinding(
                            "HW_DISK_SMART_FAILURE",
                            FaultCategory.SystemIntegrity,
                            FaultSeverity.Critical,
                            FixSafety.ManualGuided,
                            "Storage drive SMART predictive failure warning detected!",
                            "One or more SSD/HDD drives reported degraded status or imminent SMART failure.",
                            "Failing NAND flash blocks, bad disk sectors, or storage controller degradation.",
                            string.Join(" | ", failingDisks.Take(4)),
                            "Back up all critical files immediately and replace the affected drive.",
                            null));
                    }
                }
                else
                {
                    CommandResult sm = Utilities.RunCommandWithOutput("smartctl --scan 2>/dev/null", 5000, ct);
                    if (!sm.TimedOut && sm.Succeeded && !string.IsNullOrWhiteSpace(sm.StdOut))
                    {
                        foreach (string line in sm.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Take(4))
                        {
                            string dev = line.Split(' ')[0].Trim();
                            if (!dev.StartsWith("/dev/", StringComparison.Ordinal)) continue;
                            CommandResult h = Utilities.RunCommandWithOutput("smartctl -H " + dev + " 2>/dev/null", 5000, ct);
                            if (!h.TimedOut && h.StdOut != null && h.StdOut.IndexOf("FAILED", StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                findings.Add(CreateFinding(
                                    "HW_DISK_SMART_FAILURE",
                                    FaultCategory.PosixSystem,
                                    FaultSeverity.Critical,
                                    FixSafety.ManualGuided,
                                    "SMART health test FAILED on " + dev,
                                    "The storage drive reported an imminent hardware failure via SMART.",
                                    "Bad blocks or SSD wear-out limit reached.",
                                    h.StdOut.Trim(),
                                    "Back up critical data immediately and replace " + dev + ".",
                                    null));
                                break;
                            }
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeBsodEventParser(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!PlatformManager.IsWindows) return;
            try
            {
                DateTime cutoff = DateTime.Now.AddDays(-30);
                List<string> stopCodes = new List<string>();
                using (EventLog sysLog = new EventLog("System"))
                {
                    int inspected = 0;
                    for (int i = sysLog.Entries.Count - 1; i >= 0 && inspected < 400; i--, inspected++)
                    {
                        if (ct.IsCancellationRequested) break;
                        EventLogEntry entry = sysLog.Entries[i];
                        if (entry.TimeGenerated < cutoff) break;
                        if ((entry.InstanceId & 0xFFFF) == 1001 &&
                            entry.Source != null &&
                            entry.Source.IndexOf("BugCheck", StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            Match m = Regex.Match(entry.Message ?? string.Empty, @"0x[0-9a-fA-F]{6,8}");
                            string code = m.Success ? m.Value : "UnknownStopCode";
                            stopCodes.Add(string.Format(CultureInfo.InvariantCulture, "{0} ({1:yyyy-MM-dd HH:mm})", code, entry.TimeGenerated));
                            if (stopCodes.Count >= 5) break;
                        }
                    }
                }

                if (stopCodes.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "SYS_BSOD_BUGCHECK_CODES",
                        FaultCategory.SystemIntegrity,
                        stopCodes.Count >= 2 ? FaultSeverity.Warning : FaultSeverity.Info,
                        FixSafety.Moderate,
                        string.Format(CultureInfo.InvariantCulture, "Parsed {0} Windows BSOD BugCheck stop code(s) in last 30 days", stopCodes.Count),
                        "Windows System Event Log recorded BugCheck 1001 kernel crashes with stop codes.",
                        "Unstable kernel driver, corrupted system files, or overclock/RAM error.",
                        string.Join(" | ", stopCodes),
                        "Run DISM /RestoreHealth + SFC /scannow and update GPU/chipset drivers.",
                        token =>
                        {
                            CommandResult d = Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /RestoreHealth", 600000, token);
                            CommandResult s = Utilities.RunCommandWithOutput("sfc /scannow", 300000, token);
                            return FixOutcome.Ok("Completed DISM + SFC kernel/system binary repair (codes " + d.ExitCode + "/" + s.ExitCode + ").", null, requiresRestart: true);
                        }));
                }
            }
            catch { }
        }

        static void ProbeSmbAndRdpHardening(List<FaultFinding> findings, CancellationToken ct)
        {
            // 1. Check legacy SMBv1 server enabled (WannaCry / EternalBlue vulnerability)
            try
            {
                const string smbKey = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(smbKey, false))
                {
                    object val = rk != null ? rk.GetValue("SMB1") : null;
                    if (val != null && Convert.ToInt32(val, CultureInfo.InvariantCulture) == 1)
                    {
                        findings.Add(CreateFinding(
                            "SEC_SMBV1_ENABLED",
                            FaultCategory.SystemPolicies,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            "Legacy insecure SMBv1 protocol is enabled",
                            "SMBv1 is deprecated and vulnerable to worm/ransomware remote code execution exploits.",
                            "Legacy network share compatibility setting left enabled.",
                            @"HKLM\" + smbKey + @"\SMB1 = 1",
                            "Disable SMBv1 (`SMB1 = 0`) with atomic rollback checkpoint.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SEC_SMBV1_ENABLED", "Disable legacy SMBv1");
                                RollbackManager.CaptureRegistryValue(snap, true, smbKey, "SMB1");
                                RollbackManager.CommitSnapshot(snap);
                                using (RegistryKey w = Registry.LocalMachine.CreateSubKey(smbKey))
                                {
                                    w.SetValue("SMB1", 0, RegistryValueKind.DWord);
                                }
                                return FixOutcome.Ok("Disabled legacy SMBv1 protocol.", snap.Id, requiresRestart: true);
                            }));
                    }
                }
            }
            catch { }

            // 2. Check RDP enabled without Network Level Authentication (NLA)
            try
            {
                const string tsKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
                const string rdpTcpKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
                bool rdpEnabled = false;
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(tsKey, false))
                {
                    object deny = rk != null ? rk.GetValue("fDenyTSConnections") : null;
                    if (deny != null && Convert.ToInt32(deny, CultureInfo.InvariantCulture) == 0) rdpEnabled = true;
                }
                if (rdpEnabled)
                {
                    using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(rdpTcpKey, false))
                    {
                        object nla = rk != null ? rk.GetValue("UserAuthentication") : null;
                        if (nla != null && Convert.ToInt32(nla, CultureInfo.InvariantCulture) == 0)
                        {
                            findings.Add(CreateFinding(
                                "SEC_RDP_NO_NLA",
                                FaultCategory.SystemPolicies,
                                FaultSeverity.Critical,
                                FixSafety.SafeAuto,
                                "Remote Desktop (RDP) is enabled without Network Level Authentication (NLA)",
                                "RDP without NLA exposes the pre-authentication login surface to brute-force and BlueKeep-style exploits.",
                                "UserAuthentication=0 on RDP-Tcp while RDP connections are allowed.",
                                @"HKLM\" + rdpTcpKey + @"\UserAuthentication = 0",
                                "Enforce RDP Network Level Authentication (`UserAuthentication = 1`) with rollback.",
                                token =>
                                {
                                    RollbackSnapshot snap = RollbackManager.BeginSnapshot("SEC_RDP_NO_NLA", "Enforce RDP NLA");
                                    RollbackManager.CaptureRegistryValue(snap, true, rdpTcpKey, "UserAuthentication");
                                    RollbackManager.CommitSnapshot(snap);
                                    using (RegistryKey w = Registry.LocalMachine.OpenSubKey(rdpTcpKey, true))
                                    {
                                        w.SetValue("UserAuthentication", 1, RegistryValueKind.DWord);
                                    }
                                    return FixOutcome.Ok("Enforced Network Level Authentication (NLA) on RDP.", snap.Id);
                                }));
                        }
                    }
                }
            }
            catch { }
        }

        static void ProbeDefenderSuspiciousExclusions(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                const string pathsKey = @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths";
                List<string> risky = new List<string>();
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(pathsKey, false))
                {
                    if (rk != null)
                    {
                        foreach (string name in rk.GetValueNames())
                        {
                            string n = (name ?? string.Empty).Trim().ToLowerInvariant();
                            if (n == "c:\\" || n == "c:" || n == "d:\\" || n.Contains("\\temp") || n.Contains("\\appdata") || n == "c:\\users" || n == "c:\\windows")
                            {
                                risky.Add(name);
                            }
                        }
                    }
                }
                if (risky.Count > 0)
                {
                    findings.Add(CreateFinding(
                        "SEC_DEFENDER_RISKY_EXCLUSIONS",
                        FaultCategory.SystemPolicies,
                        FaultSeverity.Critical,
                        FixSafety.ManualGuided,
                        string.Format(CultureInfo.InvariantCulture, "{0} overly broad/suspicious Windows Defender path exclusion(s) found", risky.Count),
                        "Broad exclusions like C:\\, Temp, or AppData disable malware scanning across sensitive locations — a very common persistence technique.",
                        "Malware tampering or overly broad manual antivirus exclusion.",
                        string.Join(", ", risky.Take(5)),
                        "Inspect and remove broad exclusions in Windows Security -> Virus & Threat Protection -> Exclusions.",
                        null));
                }
            }
            catch { }
        }

        static void ProbePowerShellSecurity(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                const string psKey = @"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(psKey, false))
                {
                    string pol = rk != null ? (rk.GetValue("ExecutionPolicy") as string) : null;
                    if (!string.IsNullOrWhiteSpace(pol) &&
                        (string.Equals(pol.Trim(), "Bypass", StringComparison.OrdinalIgnoreCase) ||
                         string.Equals(pol.Trim(), "Unrestricted", StringComparison.OrdinalIgnoreCase)))
                    {
                        findings.Add(CreateFinding(
                            "SEC_POWERSHELL_UNRESTRICTED",
                            FaultCategory.SystemPolicies,
                            FaultSeverity.Warning,
                            FixSafety.SafeAuto,
                            "System-wide PowerShell ExecutionPolicy is set to '" + pol.Trim() + "'",
                            "Leaving machine-wide PowerShell execution set to Unrestricted/Bypass allows downloaded scripts to run without signing warnings.",
                            "Previous script lowered machine execution policy permanently.",
                            @"HKLM\" + psKey + @"\ExecutionPolicy = " + pol.Trim(),
                            "Harden machine ExecutionPolicy to 'RemoteSigned' with atomic rollback.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SEC_POWERSHELL_UNRESTRICTED", "Harden PowerShell ExecutionPolicy");
                                RollbackManager.CaptureRegistryValue(snap, true, psKey, "ExecutionPolicy");
                                RollbackManager.CommitSnapshot(snap);
                                using (RegistryKey w = Registry.LocalMachine.OpenSubKey(psKey, true))
                                {
                                    w.SetValue("ExecutionPolicy", "RemoteSigned", RegistryValueKind.String);
                                }
                                return FixOutcome.Ok("Hardened PowerShell machine ExecutionPolicy to RemoteSigned.", snap.Id);
                            }));
                    }
                }
            }
            catch { }
        }
    }
}
