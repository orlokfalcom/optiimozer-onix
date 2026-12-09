using Microsoft.Win32;
using Newtonsoft.Json;
using System;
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
    /// Deep Failure Detection & Automatic Bug-Fixing Engine.
    /// Executes pluggable diagnostic probes across Optimizer internals, Windows policies,
    /// critical services, network/DNS stack, shell/registry integrity, WMI, event logs, and storage.
    /// </summary>
    internal static class FaultDetectionEngine {
        sealed class ProbeDescriptor {
            internal string Name;
            internal Action<List<FaultFinding>, CancellationToken> Run;
        }

        static readonly ProbeDescriptor[] Probes = new[]
        {
            new ProbeDescriptor { Name = "Optimizer Configuration Integrity", Run = ProbeAppConfigIntegrity },
            new ProbeDescriptor { Name = "Core Scripts & Assets Integrity", Run = ProbeCoreAssetsIntegrity },
            new ProbeDescriptor { Name = "Optimizer Runtime Error Log Analysis", Run = ProbeErrorLogAnalysis },
            new ProbeDescriptor { Name = "Windows Policy Lockouts (HKCU & HKLM)", Run = ProbeRegistryLockouts },
            new ProbeDescriptor { Name = "Windows Firewall Profile Status", Run = ProbeFirewallHealth },
            new ProbeDescriptor { Name = "IFEO Hijacks & Explorer Shell Integrity", Run = ProbeIfeoAndShell },
            new ProbeDescriptor { Name = "System PATH Environment Integrity", Run = ProbeSystemPathIntegrity },
            new ProbeDescriptor { Name = "Broken Startup Entries", Run = ProbeBrokenStartupEntries },
            new ProbeDescriptor { Name = "Critical Windows Services Health", Run = ProbeCriticalServices },
            new ProbeDescriptor { Name = "Windows Update Stack Health", Run = ProbeWindowsUpdateHealth },
            new ProbeDescriptor { Name = "Hosts File Integrity & Permissions", Run = ProbeHostsFileIntegrity },
            new ProbeDescriptor { Name = "DNS, Proxy & Network Stack Faults", Run = ProbeNetworkAndProxy },
            new ProbeDescriptor { Name = "Pending File Rename Operations Lock", Run = ProbePendingFileRenames },
            new ProbeDescriptor { Name = "WMI Repository Consistency", Run = ProbeWmiRepository },
            new ProbeDescriptor { Name = "Windows Event Log Crash Patterns", Run = ProbeWindowsCrashEvents },
            new ProbeDescriptor { Name = "System Drive, Temp & WER Dump Health", Run = ProbeStorageAndTemp },
            new ProbeDescriptor { Name = "Explorer Icon Cache Health", Run = ProbeIconCacheHealth },
            new ProbeDescriptor { Name = "Windows Component Store (DISM/SFC)", Run = ProbeComponentStoreHealth }
        };

        internal static Task<DiagnosticReport> ScanAllAsync(IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() => ScanAll(progress, cancellationToken), cancellationToken);
        }

        internal static DiagnosticReport ScanAll(IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken))
        {
            Stopwatch sw = Stopwatch.StartNew();
            List<FaultFinding> findings = new List<FaultFinding>();

            for (int i = 0; i < Probes.Length; i++)
            {
                if (cancellationToken.IsCancellationRequested) break;
                ProbeDescriptor probe = Probes[i];
                progress?.Report(new DiagnosticProgress
                {
                    CurrentStep = i + 1,
                    TotalSteps = Probes.Length,
                    CurrentProbe = probe.Name,
                    StatusMessage = string.Format("Scanning ({0}/{1}): {2}", i + 1, Probes.Length, probe.Name)
                });

                try
                {
                    probe.Run(findings, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    Logger.LogError("FaultDetectionEngine." + probe.Name, ex.Message, ex.StackTrace);
                    SelfHealingEngine.CaptureException("FaultDetectionEngine." + probe.Name, ex);
                }
            }

            sw.Stop();
            return BuildReport(findings, sw.ElapsedMilliseconds);
        }

        internal static Task<FixOutcome> FixFindingAsync(FaultFinding finding, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Task.Run(() => FixFinding(finding, cancellationToken), cancellationToken);
        }

        internal static FixOutcome FixFinding(FaultFinding finding, CancellationToken cancellationToken = default(CancellationToken))
        {
            if (finding == null) return FixOutcome.Fail("No finding selected.");
            if (finding.FixAction == null) return FixOutcome.Fail("This item requires manual inspection.");
            if (finding.Status == FaultStatus.Fixed) return FixOutcome.Ok("Already fixed.");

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

        internal static Task<int> AutoFixAllSafeAsync(IEnumerable<FaultFinding> findings, IProgress<DiagnosticProgress> progress = null, CancellationToken cancellationToken = default(CancellationToken))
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
                        StatusMessage = string.Format("Auto-fixing ({0}/{1}): {2}", i + 1, targets.Count, item.Title)
                    });

                    FixOutcome outcome = FixFinding(item, cancellationToken);
                    if (outcome.Succeeded) fixedCount++;
                }
                return fixedCount;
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

            return new DiagnosticReport
            {
                GeneratedAt = DateTime.Now,
                OptimizerVersion = Program.GetCurrentVersionTostring(),
                OsDetails = Utilities.GetWindowsDetails(),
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

        internal static string ExportReport(DiagnosticReport report, string targetPath)
        {
            if (report == null) throw new ArgumentNullException(nameof(report));

            if (targetPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
            {
                File.WriteAllText(targetPath, JsonConvert.SerializeObject(report, Formatting.Indented), new UTF8Encoding(false));
                return targetPath;
            }

            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# Optimizer Failure Detection & Auto-Repair Report");
            sb.AppendLine();
            sb.AppendLine("- **Generated:** " + report.GeneratedAt.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture));
            sb.AppendLine("- **Optimizer Version:** " + report.OptimizerVersion);
            sb.AppendLine("- **OS:** " + report.OsDetails);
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

            File.WriteAllText(targetPath, sb.ToString(), new UTF8Encoding(false));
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
        // PROBE 1: Optimizer Configuration Integrity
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

        // =====================================================================
        // PROBE 2: Core Scripts & Assets Integrity
        // =====================================================================
        static void ProbeCoreAssetsIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] expectedFolders =
            {
                CoreHelper.CoreFolder,
                CoreHelper.ReadyMadeMenusFolder,
                CoreHelper.ScriptsFolder,
                CoreHelper.ExtractedIconsFolder,
                CoreHelper.FavIconsFolder,
                CoreHelper.StartupItemsBackupFolder,
                CoreHelper.RepairBackupsFolder
            };

            string[] expectedScripts =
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
            };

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
                    "Some deployed helper scripts or folders required by tweaks are absent or empty.",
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

        // =====================================================================
        // PROBE 3: Optimizer Error Log Analysis
        // =====================================================================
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

        // =====================================================================
        // PROBE 4: Windows Policy Lockouts (HKCU & HKLM)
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

        // =====================================================================
        // PROBE 5: Windows Firewall Profile Status
        // =====================================================================
        static void ProbeFirewallHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            List<string> offProfiles = new List<string>();
            var profiles = new[]
            {
                new { Key = "DomainProfile", Label = "Domain", Netsh = "domainprofile" },
                new { Key = "StandardProfile", Label = "Private", Netsh = "privateprofile" },
                new { Key = "PublicProfile", Label = "Public", Netsh = "publicprofile" }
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

        // =====================================================================
        // PROBE 6: IFEO Hijacks & Explorer Shell Integrity
        // =====================================================================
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
                                    // Allow Process Explorer / Process Hacker if legitimately installed & file exists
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

            // Check Winlogon Shell value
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

        // =====================================================================
        // PROBE 7: System PATH Environment Integrity
        // =====================================================================
        static void ProbeSystemPathIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            const string envSubKey = @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
            string rawPath = null;
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(envSubKey, false))
                {
                    if (key == null) return;
                    rawPath = key.GetValue("Path", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                }
            }
            catch { return; }

            if (string.IsNullOrWhiteSpace(rawPath)) return;

            string[] parts = rawPath.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries);
            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> duplicates = new List<string>();
            List<string> missingDirs = new List<string>();
            List<string> cleaned = new List<string>();

            foreach (string rawSegment in parts)
            {
                string seg = rawSegment.Trim();
                if (seg.Length == 0) continue;

                string expanded = Environment.ExpandEnvironmentVariables(seg).Trim('"');
                if (!seen.Add(expanded))
                {
                    duplicates.Add(seg);
                    continue;
                }

                // Only flag local drive paths that no longer exist (never remove network/UNC or unexpanded custom vars)
                bool hasUnexpandedVar = expanded.Contains("%");
                bool isLocalPath = expanded.Length >= 3 && char.IsLetter(expanded[0]) && expanded[1] == ':' && (expanded[2] == '\\' || expanded[2] == '/');
                if (!hasUnexpandedVar && isLocalPath && !Directory.Exists(expanded))
                {
                    missingDirs.Add(seg);
                    continue;
                }

                cleaned.Add(seg);
            }

            if (duplicates.Count > 0 || missingDirs.Count > 0)
            {
                findings.Add(CreateFinding(
                    "ENV_PATH_CORRUPT",
                    FaultCategory.RegistryAndShell,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    string.Format("System PATH contains {0} duplicate(s) and {1} dead folder(s)", duplicates.Count, missingDirs.Count),
                    "Invalid or duplicated entries in the system PATH slow down command resolution and can break CLI tools.",
                    "Uninstalled software leaving stale paths or repeated installer appends.",
                    "Examples: " + string.Join("; ", missingDirs.Concat(duplicates).Take(5)),
                    "Clean dead/duplicate PATH entries while preserving %SystemRoot% variables and saving a rollback backup.",
                    token =>
                    {
                        RollbackSnapshot snap = RollbackManager.BeginSnapshot("ENV_PATH_CORRUPT", "System PATH cleanup");
                        RollbackManager.CaptureRegistryValue(snap, true, envSubKey, "Path");
                        IntegratorHelper.UpdatePathSystemVariables(cleaned.ToArray());
                        IntegratorHelper.ApplyPathSystemVariables();
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok(string.Format("Cleaned System PATH (removed {0} duplicate(s) and {1} missing path(s)).", duplicates.Count, missingDirs.Count), rbId);
                    }));
            }
        }

        // =====================================================================
        // PROBE 8: Broken Startup Entries
        // =====================================================================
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

                            // Only flag explicit drive-letter paths whose target binary no longer exists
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

        // =====================================================================
        // PROBE 9: Critical Windows Services Health
        // =====================================================================
        static void ProbeCriticalServices(List<FaultFinding> findings, CancellationToken ct)
        {
            var critical = new[]
            {
                new { Name = "EventLog", Label = "Windows Event Log" },
                new { Name = "Dnscache", Label = "DNS Client" },
                new { Name = "Dhcp", Label = "DHCP Client" },
                new { Name = "Winmgmt", Label = "Windows Management Instrumentation (WMI)" },
                new { Name = "CryptSvc", Label = "Cryptographic Services" }
            };

            List<string> stopped = new List<string>();
            foreach (var svc in critical)
            {
                if (!Utilities.ServiceExists(svc.Name)) continue;
                try
                {
                    using (ServiceController sc = new ServiceController(svc.Name))
                    {
                        if (sc.Status != ServiceControllerStatus.Running && sc.Status != ServiceControllerStatus.StartPending)
                        {
                            stopped.Add(svc.Name);
                        }
                    }
                }
                catch { }
            }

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
                        int started = 0;
                        foreach (string name in stopped)
                        {
                            Utilities.RunCommandWithOutput("sc.exe config " + name + " start= auto", 10000, token);
                            Utilities.StartService(name);
                            try
                            {
                                using (ServiceController sc = new ServiceController(name))
                                {
                                    if (sc.Status == ServiceControllerStatus.Running) started++;
                                }
                            }
                            catch { }
                        }
                        return started == stopped.Count
                            ? FixOutcome.Ok(string.Format("Successfully started {0} critical service(s).", started))
                            : FixOutcome.Fail(string.Format("Started {0} of {1} service(s); check Event Viewer for remaining errors.", started, stopped.Count));
                    }));
            }

            // Check Print Spooler stuck queue (only if user didn't intentionally disable Print Service)
            if (OptionsHelper.CurrentOptions == null || !OptionsHelper.CurrentOptions.DisablePrintService)
            {
                string spoolDir = Path.Combine(CleanHelper.System32Folder, @"spool\PRINTERS");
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

        // =====================================================================
        // PROBE 10: Windows Update Stack Health
        // =====================================================================
        static void ProbeWindowsUpdateHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            // Respect user preference if they intentionally disabled Windows Updates in Optimizer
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
                            Utilities.RunCommandWithOutput("sc.exe config " + svc + " start= demand", 10000, token);
                            Utilities.StartService(svc);
                        }
                        string rbId = RollbackManager.CommitSnapshot(snap);
                        return FixOutcome.Ok("Restored Windows Update service configuration.", rbId);
                    }));
            }
        }

        // =====================================================================
        // PROBE 11: Hosts File Integrity & Permissions
        // =====================================================================
        static void ProbeHostsFileIntegrity(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!File.Exists(HostsHelper.HostsFile))
            {
                findings.Add(CreateFinding(
                    "NET_HOSTS_MISSING",
                    FaultCategory.NetworkStack,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    "Windows hosts file is missing",
                    "The system hosts file does not exist at System32\\drivers\\etc\\hosts.",
                    "Accidental deletion or security software cleanup.",
                    HostsHelper.HostsFile,
                    "Restore the default Windows hosts file.",
                    token =>
                    {
                        HostsHelper.RestoreDefaultHosts();
                        return FixOutcome.Ok("Restored default Windows hosts file.");
                    }));
                return;
            }

            try
            {
                string[] lines = File.ReadAllLines(HostsHelper.HostsFile);
                List<string> malformed = new List<string>();
                for (int i = 0; i < lines.Length; i++)
                {
                    string trimmed = lines[i].Trim();
                    if (trimmed.Length == 0 || trimmed.StartsWith("#", StringComparison.Ordinal)) continue;

                    int commentIdx = trimmed.IndexOf('#');
                    string body = commentIdx >= 0 ? trimmed.Substring(0, commentIdx).Trim() : trimmed;
                    string[] tokens = Regex.Split(body, @"\s+");
                    if (tokens.Length < 2 || !IPAddress.TryParse(tokens[0], out IPAddress _))
                    {
                        malformed.Add(string.Format("Line {0}: {1}", i + 1, trimmed));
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
                        "Back up hosts and comment out malformed lines safely.",
                        token =>
                        {
                            RollbackSnapshot snap = RollbackManager.BeginSnapshot("NET_HOSTS_MALFORMED", "Sanitize malformed hosts lines");
                            RollbackManager.CaptureFile(snap, HostsHelper.HostsFile);
                            string[] currentLines = File.ReadAllLines(HostsHelper.HostsFile);
                            for (int i = 0; i < currentLines.Length; i++)
                            {
                                string t = currentLines[i].Trim();
                                if (t.Length == 0 || t.StartsWith("#", StringComparison.Ordinal)) continue;
                                int cIdx = t.IndexOf('#');
                                string b = cIdx >= 0 ? t.Substring(0, cIdx).Trim() : t;
                                string[] toks = Regex.Split(b, @"\s+");
                                if (toks.Length < 2 || !IPAddress.TryParse(toks[0], out IPAddress _))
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

        // =====================================================================
        // PROBE 12: DNS, Proxy & Network Stack Faults
        // =====================================================================
        static void ProbeNetworkAndProxy(List<FaultFinding> findings, CancellationToken ct)
        {
            // Check for dead/broken local proxy hijack in Internet Settings
            const string inetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(inetKey, false))
                {
                    object enabledObj = key == null ? null : key.GetValue("ProxyEnable");
                    string proxyServer = key == null ? null : key.GetValue("ProxyServer") as string;
                    if (enabledObj is int && (int)enabledObj == 1 && !string.IsNullOrWhiteSpace(proxyServer))
                    {
                        bool reachable = TestProxyReachable(proxyServer);
                        if (!reachable)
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

            // Check DNS resolution when network adapters are up
            try
            {
                NetworkInterface[] active = PingerHelper.GetActiveNetworkAdapters();
                if (active != null && active.Length > 0)
                {
                    bool dnsOk = false;
                    try
                    {
                        IPAddress[] resolved = Dns.GetHostAddresses("one.one.one.one");
                        dnsOk = resolved != null && resolved.Length > 0;
                    }
                    catch { dnsOk = false; }

                    if (!dnsOk)
                    {
                        bool rawIpOk = PingerHelper.IsInternetAvailable();
                        if (rawIpOk)
                        {
                            findings.Add(CreateFinding(
                                "NET_DNS_RESOLUTION_BROKEN",
                                FaultCategory.NetworkStack,
                                FaultSeverity.Critical,
                                FixSafety.SafeAuto,
                                "DNS name resolution failed while raw IP connectivity works",
                                "Internet IP packets succeed, but domain names fail to resolve.",
                                "Corrupted DNS cache, misconfigured custom DNS server, or stalled DNS Client.",
                                "Ping to " + (OptionsHelper.CurrentOptions.InternalDNS ?? Constants.INTERNAL_DNS) + " succeeded, DNS lookup failed.",
                                "Flush Windows DNS cache and restart DNS Client / refresh IP leases.",
                                token =>
                                {
                                    Utilities.RunCommandWithOutput("ipconfig /flushdns", 15000, token);
                                    Utilities.RunCommandWithOutput("ipconfig /registerdns", 15000, token);
                                    return FixOutcome.Ok("Flushed and re-registered DNS cache.");
                                }));
                        }
                    }
                }
            }
            catch { }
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

        // =====================================================================
        // PROBE 13: Pending File Rename Operations Lock
        // =====================================================================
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

        // =====================================================================
        // PROBE 14: WMI Repository Consistency
        // =====================================================================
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

        // =====================================================================
        // PROBE 15: Windows Event Log Crash Patterns (Last 48h)
        // =====================================================================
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

        // =====================================================================
        // PROBE 16: System Drive, Temp & WER Dump Health
        // =====================================================================
        static void ProbeStorageAndTemp(List<FaultFinding> findings, CancellationToken ct)
        {
            // Low free disk space on OS drive
            try
            {
                string sysRoot = Path.GetPathRoot(CleanHelper.OSDriveWindows);
                if (!string.IsNullOrEmpty(sysRoot))
                {
                    DriveInfo drive = new DriveInfo(sysRoot);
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
                                string.Format("Low free disk space on {0} ({1:0.0} GB remaining)", sysRoot, freeGb),
                                "Low free space on the Windows system drive causes update failures, crashes, and severe slowdown.",
                                "Accumulated temporary files, crash dumps, or large caches.",
                                string.Format("{0} has {1:0.0} GB free ({2:0.0}%)", sysRoot, freeGb, freePct),
                                "Automatically clean safe temporary files and Windows Error Reporting dumps.",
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

            // Check bloated Temp + WER folders (> 500 MB)
            try
            {
                long tempBytes = (long)CleanHelper.CalculateSize(CleanHelper.TempFolder).Bytes;
                long werBytes = (long)CleanHelper.CalculateSize(Path.Combine(CleanHelper.ProgramData, @"Microsoft\Windows\WER\ReportArchive")).Bytes
                    + (long)CleanHelper.CalculateSize(Path.Combine(CleanHelper.ProfileAppDataLocal, @"Microsoft\Windows\WER\ReportArchive")).Bytes;
                long total = tempBytes + werBytes;

                if (total > 500L * 1024L * 1024L)
                {
                    findings.Add(CreateFinding(
                        "DISK_TEMP_BLOAT",
                        FaultCategory.StorageAndCache,
                        FaultSeverity.Info,
                        FixSafety.SafeAuto,
                        string.Format("Temporary & crash report folders are bloated ({0})", ByteSize.FromBytes(total)),
                        "Over 500 MB of temporary and Windows Error Reporting files have accumulated.",
                        "Unfinished installers, app caches, and historical crash dumps.",
                        string.Format("Temp: {0}, WER: {1}", ByteSize.FromBytes(tempBytes), ByteSize.FromBytes(werBytes)),
                        "Safely delete unlocked files in %TEMP% and Windows Error Reporting archives.",
                        token =>
                        {
                            int count = CleanWerAndTemp(includeTemp: true);
                            return FixOutcome.Ok(string.Format("Removed {0} temporary/WER file(s).", count));
                        }));
                }
            }
            catch { }
        }

        static int CleanWerAndTemp(bool includeTemp)
        {
            List<string> folders = new List<string>
            {
                Path.Combine(CleanHelper.ProfileAppDataLocal, @"Microsoft\Windows\WER\ReportArchive"),
                Path.Combine(CleanHelper.ProfileAppDataLocal, @"Microsoft\Windows\WER\ReportQueue"),
                Path.Combine(CleanHelper.ProgramData, @"Microsoft\Windows\WER\ReportArchive"),
                Path.Combine(CleanHelper.ProgramData, @"Microsoft\Windows\WER\ReportQueue")
            };
            if (includeTemp) folders.Add(CleanHelper.TempFolder);

            int removed = 0;
            foreach (string folder in folders)
            {
                if (!Directory.Exists(folder)) continue;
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

        // =====================================================================
        // PROBE 17: Explorer Icon Cache Health
        // =====================================================================
        static void ProbeIconCacheHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            try
            {
                string explorerCacheDir = Path.Combine(CleanHelper.ProfileAppDataLocal, @"Microsoft\Windows\Explorer");
                if (!Directory.Exists(explorerCacheDir)) return;

                string[] dbFiles = Directory.GetFiles(explorerCacheDir, "iconcache_*.db");
                long totalSize = 0;
                foreach (string f in dbFiles)
                {
                    try { totalSize += new FileInfo(f).Length; } catch { }
                }

                // Flag if icon cache exceeds 150 MB (common symptom of corrupted/bloated Explorer icon database)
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

        // =====================================================================
        // PROBE 18: Windows Component Store (DISM / CBS)
        // =====================================================================
        static void ProbeComponentStoreHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            if (!Utilities.IsAdmin()) return;
            // Fast non-invasive check using DISM /CheckHealth (reads existing CBS corruption flags in ~1-2s)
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
    }
}
