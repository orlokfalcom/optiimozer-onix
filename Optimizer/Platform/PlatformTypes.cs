using System;
using System.Collections.Generic;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Broad operating system family classification used across Optimizer.
    /// </summary>
    public enum PlatformFamily {
        Unknown = 0,
        Windows = 1,
        Linux = 2,
        MacOS = 3,
        FreeBSD = 4,
        OpenBSD = 5,
        NetBSD = 6,
        Solaris = 7,
        AIX = 8,
        HPUX = 9,
        Haiku = 10,
        QNX = 11,
        Android = 12,
        iOS = 13,
        DOS = 14,
        OS2 = 15,
        AmigaOS = 16,
        ZOS = 17,
        WASI = 18,
        GenericPosix = 19
    }

    /// <summary>
    /// Feature capability flags that probes and modules query before invoking OS-specific operations.
    /// </summary>
    [Flags]
    public enum PlatformCapabilities : ulong {
        None = 0,
        FileSystem = 1UL << 0,
        EnvironmentPath = 1UL << 1,
        HostsFile = 1UL << 2,
        ProcessExecution = 1UL << 3,
        NetworkSockets = 1UL << 4,
        DnsResolution = 1UL << 5,
        ServiceManagement = 1UL << 6,
        PackageManagement = 1UL << 7,
        Registry = 1UL << 8,
        WindowsFirewall = 1UL << 9,
        WindowsWmi = 1UL << 10,
        WindowsEventLog = 1UL << 11,
        WindowsDismSfc = 1UL << 12,
        WindowsWin32Gui = 1UL << 13,
        PosixPermissions = 1UL << 14,
        PosixInodes = 1UL << 15,
        PosixProcFs = 1UL << 16,
        PosixResolvConf = 1UL << 17,
        Sysctl = 1UL << 18,
        StartupManagement = 1UL << 19
    }

    public sealed class PlatformInfo {
        public PlatformFamily Family { get; set; }
        public string OsName { get; set; }
        public string OsVersion { get; set; }
        public string Architecture { get; set; }
        public string InitSystem { get; set; }
        public string PackageManager { get; set; }
        public bool IsElevated { get; set; }
        public bool CaseSensitiveFileSystem { get; set; }
        public char PathSeparator { get; set; }
        public string ConfigDirectory { get; set; }
        public string TempDirectory { get; set; }
        public string HostsFilePath { get; set; }
        public PlatformCapabilities Capabilities { get; set; }

        public bool HasCapability(PlatformCapabilities cap)
        {
            return (Capabilities & cap) == cap;
        }

        public StringComparison PathComparison
        {
            get { return CaseSensitiveFileSystem ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase; }
        }

        public StringComparer PathComparer
        {
            get { return CaseSensitiveFileSystem ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase; }
        }
    }

    public sealed class ServiceStatusInfo {
        public string Name { get; set; }
        public string State { get; set; }
        public bool IsRunning { get; set; }
        public bool IsFailed { get; set; }
    }

    public sealed class MemoryPressureInfo {
        public long TotalMemoryBytes { get; set; }
        public long AvailableMemoryBytes { get; set; }
        public double UsedPercent { get; set; }
    }

    public sealed class ProcessHandleMetrics {
        public long WorkingSetMb { get; set; }
        public int OpenHandlesOrFds { get; set; }
        public int GdiHandles { get; set; }
        public int UserHandles { get; set; }
        public int ThreadCount { get; set; }
    }

    /// <summary>
    /// Capability-driven OS adapter contract implemented by Windows and POSIX backends.
    /// </summary>
    internal interface IPlatformAdapter {
        PlatformInfo GetInfo();
        CommandResult RunShellCommand(string command, int timeoutMs = 60000, CancellationToken ct = default(CancellationToken));
        bool FlushDnsCache(CancellationToken ct = default(CancellationToken));
        ServiceStatusInfo QueryService(string serviceName, CancellationToken ct = default(CancellationToken));
        bool RestartService(string serviceName, CancellationToken ct = default(CancellationToken));
        bool SetServiceStartMode(string serviceName, string mode, CancellationToken ct = default(CancellationToken));
        string ReadSysctl(string key, CancellationToken ct = default(CancellationToken));
        bool WriteSysctl(string key, string value, CancellationToken ct = default(CancellationToken));
        MemoryPressureInfo GetMemoryPressure();
        ProcessHandleMetrics GetProcessHandleMetrics();
        IEnumerable<string> GetFailedServices(CancellationToken ct = default(CancellationToken));
    }
}
