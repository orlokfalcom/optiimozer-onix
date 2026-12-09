using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Executes Schema v2 UniversalConfig templates across any supported OS family
    /// with dry-run simulation, parallel diagnostics, rollback checkpoints, and structured output.
    /// </summary>
    internal static class UniversalRunner {
        internal static int ExecuteTemplate(string configPath, bool dryRunOverride = false)
        {
            if (string.IsNullOrWhiteSpace(configPath) || !File.Exists(configPath)) return 1;

            UniversalConfig cfg = JsonConvert.DeserializeObject<UniversalConfig>(File.ReadAllText(configPath, Encoding.UTF8));
            if (cfg == null) return 1;

            bool dryRun = dryRunOverride || cfg.DryRun;
            if (cfg.Target != null && !string.IsNullOrWhiteSpace(cfg.Target.OsFamily) &&
                !string.Equals(cfg.Target.OsFamily, "Any", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(cfg.Target.OsFamily, PlatformManager.Family.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                Logger.LogInfoSilent("Skipped template due to OS mismatch: target=" + cfg.Target.OsFamily + ", host=" + PlatformManager.Family);
                return 3;
            }

            if (cfg.Hosts != null && PlatformManager.HasCapability(PlatformCapabilities.HostsFile))
            {
                if (cfg.Hosts.BlockDomains != null)
                {
                    foreach (string domain in cfg.Hosts.BlockDomains)
                    {
                        if (!dryRun && !string.IsNullOrWhiteSpace(domain))
                            HostsHelper.AddEntry("0.0.0.0 " + domain.Trim());
                    }
                }
                if (cfg.Hosts.UnblockDomains != null)
                {
                    foreach (string domain in cfg.Hosts.UnblockDomains)
                    {
                        if (!dryRun && !string.IsNullOrWhiteSpace(domain))
                            HostsHelper.RemoveEntryFromTemplate(domain.Trim());
                    }
                }
            }

            if (cfg.Dns != null && PlatformManager.HasCapability(PlatformCapabilities.DnsConfiguration))
            {
                if (!dryRun && ((cfg.Dns.IPv4 != null && cfg.Dns.IPv4.Length > 0) || (cfg.Dns.IPv6 != null && cfg.Dns.IPv6.Length > 0)))
                {
                    PlatformManager.Adapter.SetDnsServers(cfg.Dns.InterfaceName, cfg.Dns.IPv4, cfg.Dns.IPv6, CancellationToken.None);
                }
                if (!dryRun && cfg.Dns.FlushCache)
                {
                    PlatformManager.FlushDnsCache(CancellationToken.None);
                }
            }

            if (cfg.Services != null && PlatformManager.HasCapability(PlatformCapabilities.ServiceManagement))
            {
                RollbackSnapshot snap = RollbackManager.BeginSnapshot("UNIVERSAL_SERVICES", "Universal template service updates");
                foreach (UniversalServiceAction svc in cfg.Services)
                {
                    if (svc == null || string.IsNullOrWhiteSpace(svc.Name)) continue;
                    bool start = string.Equals(svc.Action, "start", StringComparison.OrdinalIgnoreCase);
                    if (!dryRun)
                    {
                        RollbackManager.CaptureServiceState(snap, svc.Name);
                        PlatformManager.SetServiceState(svc.Name, start, CancellationToken.None);
                    }
                }
                if (!dryRun) RollbackManager.CommitSnapshot(snap);
            }

            if (cfg.Sysctl != null && PlatformManager.HasCapability(PlatformCapabilities.SysctlTuning))
            {
                RollbackSnapshot snap = RollbackManager.BeginSnapshot("UNIVERSAL_SYSCTL", "Universal template sysctl tuning");
                foreach (KeyValuePair<string, string> kv in cfg.Sysctl)
                {
                    if (string.IsNullOrWhiteSpace(kv.Key)) continue;
                    if (!dryRun)
                    {
                        string prev;
                        if (PlatformManager.SetSysctlValue(kv.Key, kv.Value, out prev, CancellationToken.None))
                        {
                            RollbackManager.CaptureSysctlValue(snap, kv.Key, prev);
                        }
                    }
                }
                if (!dryRun) RollbackManager.CommitSnapshot(snap);
            }

            if (cfg.Diagnostics != null && cfg.Diagnostics.RunScan)
            {
                DiagnosticScanOptions opts = DiagnosticScanOptions.CreateDefault();
                if (cfg.Diagnostics.MaxConcurrency > 0) opts.MaxConcurrency = cfg.Diagnostics.MaxConcurrency;
                opts.IncludeHeavyProbes = cfg.Diagnostics.IncludeHeavyProbes;

                DiagnosticReport report = FaultDetectionEngine.ScanAll(null, CancellationToken.None, opts);
                if (cfg.Diagnostics.AutoFixSafe)
                {
                    FaultDetectionEngine.AutoFixAllSafeAsync(report.Findings, null, CancellationToken.None, dryRun).GetAwaiter().GetResult();
                    report = FaultDetectionEngine.BuildReport(report.Findings, report.ScanDurationMs, report.ProbeTelemetry, report.ParallelWorkers);
                }
                if (!string.IsNullOrWhiteSpace(cfg.Diagnostics.ExportReportPath))
                {
                    FaultDetectionEngine.ExportReport(report, cfg.Diagnostics.ExportReportPath);
                }
                return report.CriticalCount > 0 ? 2 : 0;
            }

            return 0;
        }
    }
}
