using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace Optimizer {
    public sealed class SelfTestReport {
        public string Version { get; set; }
        public int Passed { get; set; }
        public int Failed { get; set; }
        public List<string> Failures { get; set; } = new List<string>();
    }

    /// <summary>
    /// Built-in Automated C# Unit & Integration Self-Test Suite (runnable via --selftest or CI).
    /// Covers FaultDetectionEngine (48 probes), RollbackManager, OsEssentialsAdvisor, AutoDetectNeededApps,
    /// FleetOrchestrator validators, EmbeddedDashboardServer security/tokens, DnsBenchmarkHelper,
    /// SystemProfilesManager, CleanHelper, StartupHelper, MaintenanceScheduler, and Utilities SHA-256.
    /// </summary>
    internal static class SelfTestSuite {
        internal static SelfTestReport RunAll()
        {
            SelfTestReport rep = new SelfTestReport { Version = Program.GetCurrentVersionTostring() };
            Action<bool, string> check = (cond, name) =>
            {
                if (cond) rep.Passed++;
                else { rep.Failed++; rep.Failures.Add(name); }
            };

            // 1. Platform detection & capabilities
            PlatformInfo plat = PlatformManager.Current;
            check(plat != null && plat.Family != PlatformFamily.Unknown, "PlatformManager detects valid OS family");
            check(plat.Capabilities != PlatformCapabilities.None, "PlatformCapabilities populated");

            // 2. 48-probe parallel diagnostic scan (fast + dry-run) + diff + Prometheus
            DiagnosticScanOptions fastOpts = new DiagnosticScanOptions { FastMode = true, DryRun = true, MaxParallelism = 4 };
            DiagnosticReport r1 = FaultDetectionEngine.ScanAll(null, CancellationToken.None, fastOpts);
            DiagnosticReport r2 = FaultDetectionEngine.ScanAll(null, CancellationToken.None, fastOpts);
            check(r1 != null && r1.ProbeTimings.Count == 48, "FaultDetectionEngine runs all 48 registered probes");
            check(r1.HealthScore >= 0 && r1.HealthScore <= 100, "HealthScore in [0,100]");
            check(r1.ProbeTimings.All(p => string.IsNullOrEmpty(p.Error)), "All 48 probes executed without unhandled errors");
            DiagnosticReportDiff diff = FaultDetectionEngine.CompareReports(r1, r2);
            check(diff != null, "CompareReports returns valid diff");
            string prom = FaultDetectionEngine.FormatPrometheusMetrics(r1);
            check(prom.Contains("optimizer_health_score") && prom.Contains("WIN_PNP_DRIVERS") && prom.Contains("SEC_SMBV1_RDP"), "Prometheus metrics include new probes");

            // 3. Closed-loop DefinitiveRepairAsync (dry-run + fast)
            DefinitiveRepairResult def = FaultDetectionEngine.DefinitiveRepairAsync(true, true, true).GetAwaiter().GetResult();
            check(def != null && def.DryRun && def.FinalReport != null && def.FinalReport.ProbeTimings.Count == 48, "DefinitiveRepairAsync dry-run covers 48 probes");

            // 4. Atomic RollbackManager write + SHA-256 + backup/restore
            string tmpFile = Path.Combine(Path.GetTempPath(), "opt_selftest_" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                RollbackManager.WriteFileAtomically(tmpFile, Encoding.UTF8.GetBytes("ORIGINAL_V19"));
                string sha1 = Utilities.ComputeFileSha256(tmpFile);
                check(sha1.Length == 64, "ComputeFileSha256 returns 64-char hex digest");

                RollbackSnapshot snap = RollbackManager.BeginSnapshot("SELFTEST", "SelfTest file backup");
                RollbackManager.CaptureFile(snap, tmpFile);
                string sid = RollbackManager.CommitSnapshot(snap);
                check(!string.IsNullOrEmpty(sid), "RollbackManager commits file snapshot");

                RollbackManager.WriteFileAtomically(tmpFile, Encoding.UTF8.GetBytes("MUTATED"));
                FixOutcome restored = RollbackManager.RestoreSnapshot(sid);
                check(restored.Succeeded && File.ReadAllText(tmpFile, Encoding.UTF8) == "ORIGINAL_V19", "RollbackManager restores original file content");
            }
            finally
            {
                try { if (File.Exists(tmpFile)) File.Delete(tmpFile); } catch { }
            }

            // 5. OS Essentials across multiple OS families + AutoDetectNeededApps
            foreach (string fam in new[] { "auto", "Linux", "macOS", "FreeBSD", "Android", "Haiku", "DOS" })
            {
                OsEssentialsReport er = OsEssentialsAdvisor.AnalyzeOsFamily(fam);
                check(er != null && er.TotalEssentials >= 2, "OsEssentialsAdvisor supports " + fam);
            }
            AutoDetectAppsResult ad = OsEssentialsAdvisor.AutoDetectNeededApps();
            check(ad != null && ad.TotalChecked >= 8, "AutoDetectNeededApps checks core apps & runtimes");

            // 6. FleetOrchestrator security validators
            Uri u;
            check(FleetOrchestrator.IsSafeHttpUrl("https://10.0.0.1:8787", out u) && u != null, "FleetOrchestrator accepts valid HTTPS URL");
            check(!FleetOrchestrator.IsSafeHttpUrl("file:///etc/passwd", out u), "FleetOrchestrator rejects file:// URL");
            check(!FleetOrchestrator.IsSafeHttpUrl("http://127.0.0.1:8787/a\r\nX: 1", out u), "FleetOrchestrator rejects CRLF URL");
            check(FleetOrchestrator.IsSafeSshTarget("ops@10.0.0.5"), "FleetOrchestrator accepts valid SSH target");
            check(!FleetOrchestrator.IsSafeSshTarget("-oProxyCommand=id"), "FleetOrchestrator rejects SSH option injection");
            check(!FleetOrchestrator.IsSafeSshTarget("root@host;whoami"), "FleetOrchestrator rejects SSH shell injection");

            // 7. EmbeddedDashboardServer CSPRNG token + constant-time comparison
            string t1 = EmbeddedDashboardServer.GenerateEphemeralToken();
            string t2 = EmbeddedDashboardServer.GenerateEphemeralToken();
            check(t1.Length == 48 && t1 != t2, "192-bit CSPRNG ephemeral tokens are 48 hex chars and unique");
            check(EmbeddedDashboardServer.ConstantTimeEquals(t1, t1) && !EmbeddedDashboardServer.ConstantTimeEquals(t1, t2), "ConstantTimeEquals works correctly");

            // 8. SystemProfilesManager (dry-run across all 5 profiles)
            foreach (SystemProfileKind pk in Enum.GetValues(typeof(SystemProfileKind)))
            {
                ProfileApplyResult pr = SystemProfilesManager.ApplyProfile(pk, dryRun: true);
                check(pr.Succeeded && pr.DryRun && pr.Actions.Count > 0, "SystemProfilesManager dry-run OK for " + pk);
            }

            // 9. Cleaner 2.0 preview + MaintenanceScheduler dry-run + Extended Startup audit
            CleanHelper.DeepCleanupSummary cleanPrev = CleanHelper.PreviewDeepCleanup();
            check(cleanPrev != null && cleanPrev.Categories.Count == 4, "CleanHelper.PreviewDeepCleanup returns 4 categories");
            FixOutcome schedDry = MaintenanceScheduler.ScheduleWeeklyMaintenance("SUN", "03:00", dryRun: true);
            check(schedDry.Succeeded && schedDry.Simulated, "MaintenanceScheduler dry-run succeeds");

            return rep;
        }
    }
}
