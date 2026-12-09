using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Optimizer {
    /// <summary>
    /// Universal Multi-OS Automation Template Schema v2.
    /// Supports Windows, Linux, macOS, BSD, Solaris, AIX, Haiku, QNX, and Generic POSIX targets.
    /// </summary>
    public sealed class UniversalConfig {
        [JsonProperty("SchemaVersion")]
        public int SchemaVersion { get; set; } = 2;

        [JsonProperty("Target")]
        public UniversalTarget Target { get; set; } = new UniversalTarget();

        [JsonProperty("DryRun")]
        public bool DryRun { get; set; }

        [JsonProperty("Diagnostics")]
        public UniversalDiagnosticsSection Diagnostics { get; set; }

        [JsonProperty("Hosts")]
        public UniversalHostsSection Hosts { get; set; }

        [JsonProperty("Dns")]
        public UniversalDnsSection Dns { get; set; }

        [JsonProperty("Services")]
        public List<UniversalServiceAction> Services { get; set; }

        [JsonProperty("Sysctl")]
        public Dictionary<string, string> Sysctl { get; set; }
    }

    public sealed class UniversalTarget {
        [JsonProperty("OsFamily")]
        public string OsFamily { get; set; } = "Any";
    }

    public sealed class UniversalDiagnosticsSection {
        [JsonProperty("RunScan")]
        public bool RunScan { get; set; } = true;

        [JsonProperty("FastMode")]
        public bool FastMode { get; set; }

        [JsonProperty("MaxParallelism")]
        public int MaxParallelism { get; set; }

        [JsonProperty("AutoFixSafe")]
        public bool AutoFixSafe { get; set; }

        [JsonProperty("ExportPath")]
        public string ExportPath { get; set; }
    }

    public sealed class UniversalHostsSection {
        [JsonProperty("Add")]
        public List<AddHostsEntry> Add { get; set; }

        [JsonProperty("Block")]
        public List<string> Block { get; set; }

        [JsonProperty("Remove")]
        public List<string> Remove { get; set; }
    }

    public sealed class UniversalDnsSection {
        [JsonProperty("FlushCache")]
        public bool FlushCache { get; set; }

        [JsonProperty("Provider")]
        public string Provider { get; set; }
    }

    public sealed class UniversalServiceAction {
        [JsonProperty("Name")]
        public string Name { get; set; }

        [JsonProperty("Action")]
        public string Action { get; set; } // "restart", "enable", "disable"
    }

    internal static class UniversalConfigRunner {
        internal static bool ApplyFile(string filePath, bool forceDryRun = false)
        {
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return false;

            UniversalConfig cfg = JsonConvert.DeserializeObject<UniversalConfig>(File.ReadAllText(filePath));
            if (cfg == null) return false;

            string targetFamily = cfg.Target?.OsFamily ?? "Any";
            if (!string.Equals(targetFamily, "Any", StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(targetFamily, PlatformManager.Current.Family.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                Logger.LogInfoSilent("Skipped universal template: target OS " + targetFamily + " does not match " + PlatformManager.Current.Family);
                return false;
            }

            bool dryRun = cfg.DryRun || forceDryRun;

            if (cfg.Hosts != null && PlatformManager.HasCapability(PlatformCapabilities.HostsFile))
            {
                if (!dryRun)
                {
                    if (cfg.Hosts.Add != null)
                    {
                        foreach (AddHostsEntry e in cfg.Hosts.Add.Where(x => x != null && !string.IsNullOrWhiteSpace(x.IpAddress) && !string.IsNullOrWhiteSpace(x.Domain)))
                            HostsHelper.AddEntry(HostsHelper.SanitizeEntry(e.IpAddress) + " " + HostsHelper.SanitizeEntry(e.Domain));
                    }
                    if (cfg.Hosts.Block != null)
                    {
                        foreach (string domain in cfg.Hosts.Block.Where(x => !string.IsNullOrWhiteSpace(x)))
                            HostsHelper.AddEntry("0.0.0.0 " + HostsHelper.SanitizeEntry(domain));
                    }
                    if (cfg.Hosts.Remove != null)
                    {
                        foreach (string domain in cfg.Hosts.Remove.Where(x => !string.IsNullOrWhiteSpace(x)))
                            HostsHelper.RemoveEntryFromTemplate(domain);
                    }
                }
            }

            if (cfg.Dns != null && cfg.Dns.FlushCache && !dryRun)
            {
                PlatformManager.Adapter.FlushDnsCache();
            }

            if (cfg.Services != null && PlatformManager.HasCapability(PlatformCapabilities.ServiceManagement))
            {
                foreach (UniversalServiceAction svc in cfg.Services.Where(s => s != null && !string.IsNullOrWhiteSpace(s.Name)))
                {
                    if (dryRun) continue;
                    string act = (svc.Action ?? string.Empty).Trim().ToLowerInvariant();
                    if (act == "restart") PlatformManager.Adapter.RestartService(svc.Name);
                    else if (act == "disable") PlatformManager.Adapter.SetServiceStartMode(svc.Name, "disabled");
                    else if (act == "enable") PlatformManager.Adapter.SetServiceStartMode(svc.Name, "auto");
                }
            }

            if (cfg.Sysctl != null && PlatformManager.HasCapability(PlatformCapabilities.Sysctl))
            {
                RollbackSnapshot snap = RollbackManager.BeginSnapshot("UNIVERSAL_SYSCTL", "Universal template sysctl changes");
                foreach (var kv in cfg.Sysctl)
                {
                    if (dryRun) continue;
                    string prev = PlatformManager.Adapter.ReadSysctl(kv.Key);
                    if (prev != null) RollbackManager.CaptureSysctl(snap, kv.Key, prev);
                    PlatformManager.Adapter.WriteSysctl(kv.Key, kv.Value);
                }
                RollbackManager.CommitSnapshot(snap);
            }

            if (cfg.Diagnostics != null && cfg.Diagnostics.RunScan)
            {
                DiagnosticScanOptions opts = new DiagnosticScanOptions
                {
                    FastMode = cfg.Diagnostics.FastMode,
                    MaxParallelism = cfg.Diagnostics.MaxParallelism,
                    DryRun = dryRun
                };
                DiagnosticReport report = FaultDetectionEngine.ScanAll(null, default(System.Threading.CancellationToken), opts);
                if (cfg.Diagnostics.AutoFixSafe)
                {
                    FaultDetectionEngine.AutoFixAllSafeAsync(report.Findings, null, default(System.Threading.CancellationToken), dryRun).GetAwaiter().GetResult();
                    report = FaultDetectionEngine.BuildReport(report.Findings, report.ScanDurationMs);
                    report.FastMode = opts.FastMode;
                    report.DryRun = dryRun;
                }
                if (!string.IsNullOrWhiteSpace(cfg.Diagnostics.ExportPath))
                {
                    FaultDetectionEngine.ExportReport(report, cfg.Diagnostics.ExportPath);
                }
            }

            return true;
        }
    }
}
