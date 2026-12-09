using System.Collections.Generic;

namespace Optimizer {
    public sealed class UniversalConfig {
        public int SchemaVersion { get; set; } = 2;
        public UniversalTarget Target { get; set; } = new UniversalTarget();
        public bool DryRun { get; set; }
        public UniversalDiagnosticsConfig Diagnostics { get; set; }
        public UniversalHostsConfig Hosts { get; set; }
        public UniversalDnsConfig Dns { get; set; }
        public List<UniversalServiceAction> Services { get; set; }
        public Dictionary<string, string> Sysctl { get; set; }
    }

    public sealed class UniversalTarget {
        public string OsFamily { get; set; } = "Any"; // Any, Windows, Linux, MacOS, FreeBSD, OpenBSD, NetBSD, Solaris, Aix, Haiku, PosixGeneric
        public string Architecture { get; set; } = "Any";
    }

    public sealed class UniversalDiagnosticsConfig {
        public bool RunScan { get; set; } = true;
        public bool AutoFixSafe { get; set; }
        public bool IncludeHeavyProbes { get; set; } = true;
        public int MaxConcurrency { get; set; } = 0;
        public string ExportReportPath { get; set; }
    }

    public sealed class UniversalHostsConfig {
        public List<string> BlockDomains { get; set; }
        public List<string> UnblockDomains { get; set; }
    }

    public sealed class UniversalDnsConfig {
        public string InterfaceName { get; set; }
        public string[] IPv4 { get; set; }
        public string[] IPv6 { get; set; }
        public bool FlushCache { get; set; }
    }

    public sealed class UniversalServiceAction {
        public string Name { get; set; }
        public string Action { get; set; } // "start" or "stop"
    }
}
