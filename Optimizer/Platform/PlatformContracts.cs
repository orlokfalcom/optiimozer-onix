using System;
using System.Collections.Generic;
using System.Threading;

namespace Optimizer {
    public enum PlatformFamily {
        Unknown = 0,
        Windows = 1,
        Linux = 2,
        MacOS = 3,
        FreeBSD = 4,
        OpenBSD = 5,
        NetBSD = 6,
        Solaris = 7,
        Aix = 8,
        Haiku = 9,
        Android = 10,
        Ios = 11,
        PosixGeneric = 12
    }

    [Flags]
    public enum PlatformCapabilities : ulong {
        None                 = 0,
        FileSystem           = 1UL << 0,
        HostsFile            = 1UL << 1,
        EnvironmentVariables = 1UL << 2,
        ProcessControl       = 1UL << 3,
        ShellExecution       = 1UL << 4,
        NetworkDiagnostics   = 1UL << 5,
        DnsConfiguration     = 1UL << 6,
        ServiceManagement    = 1UL << 7,
        StartupManagement    = 1UL << 8,
        HardwareInspection   = 1UL << 9,
        FileLockInspection   = 1UL << 10,
        DiskCleanup          = 1UL << 11,
        PackageManagement    = 1UL << 12,
        SysctlTuning         = 1UL << 13,
        WindowsRegistry      = 1UL << 14,
        WindowsWmi           = 1UL << 15,
        WindowsUwp           = 1UL << 16,
        WindowsFirewall      = 1UL << 17,
        WindowsEventLog      = 1UL << 18,
        WindowsComponentStore= 1UL << 19,
        PosixPermissions     = 1UL << 20,
        Systemd              = 1UL << 21,
        Launchd              = 1UL << 22,
        BsdRc                = 1UL << 23,
        GuiDesktop           = 1UL << 24
    }

    public sealed class PlatformInfo {
        public PlatformFamily Family { get; set; }
        public string OsName { get; set; }
        public string OsVersion { get; set; }
        public string KernelVersion { get; set; }
        public string Architecture { get; set; }
        public string HostName { get; set; }
        public bool Is64Bit { get; set; }
        public bool IsElevated { get; set; }
        public bool IsContainer { get; set; }
        public bool IsCaseSensitiveFileSystem { get; set; }
        public string DefaultShell { get; set; }
        public string PackageManager { get; set; }
        public string InitSystem { get; set; }
        public string HostsFilePath { get; set; }
        public string ConfigDirectory { get; set; }
        public string TempDirectory { get; set; }
        public PlatformCapabilities Capabilities { get; set; }

        public List<string> CapabilityNames
        {
            get
            {
                List<string> list = new List<string>();
                foreach (PlatformCapabilities flag in Enum.GetValues(typeof(PlatformCapabilities)))
                {
                    if (flag != PlatformCapabilities.None && (Capabilities & flag) == flag)
                    {
                        list.Add(flag.ToString());
                    }
                }
                return list;
            }
        }
    }

    public sealed class UniversalServiceInfo {
        public string Name { get; set; }
        public string DisplayName { get; set; }
        public string Status { get; set; }
        public string StartMode { get; set; }
        public bool IsFailed { get; set; }
    }

    internal interface IPlatformAdapter {
        PlatformFamily Family { get; }
        PlatformInfo DetectPlatform();
        bool IsElevated();
        string GetHostsFilePath();
        string GetDataDirectory();
        string GetTempDirectory();
        string GetSystemRootPath();
        CommandResult RunShellCommand(string command, int timeoutMs, CancellationToken cancellationToken);
        bool FlushDnsCache(CancellationToken cancellationToken);
        bool SetDnsServers(string interfaceName, string[] ipv4, string[] ipv6, CancellationToken cancellationToken);
        bool ResetDnsToAutomatic(string interfaceName, CancellationToken cancellationToken);
        bool SetServiceState(string serviceName, bool start, CancellationToken cancellationToken);
        string GetServiceState(string serviceName);
        bool SetSysctlValue(string key, string value, out string previousValue, CancellationToken cancellationToken);
        string GetSysctlValue(string key);
        List<int> GetProcessIdsLockingFile(string path);
        bool RebootSystem(bool safeMode);
    }
}
