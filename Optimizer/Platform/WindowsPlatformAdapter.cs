using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Windows native platform adapter backed by Win32, Registry, SCM, WMI, and System32 tools.
    /// </summary>
    internal sealed class WindowsPlatformAdapter : IPlatformAdapter {
        const uint GR_GDIOBJECTS = 0;
        const uint GR_USEROBJECTS = 1;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
        struct MEMORYSTATUSEX {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Auto, SetLastError = true)]
        static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        [DllImport("user32.dll")]
        static extern uint GetGuiResources(IntPtr hProcess, uint uiFlags);

        static readonly Regex SafeServiceNameRegex = new Regex(@"^[A-Za-z0-9_\-\.\$]{1,128}$", RegexOptions.Compiled);

        readonly PlatformInfo _info;

        internal WindowsPlatformAdapter()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData)) programData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

            string pkgMgr = DetectPackageManager();
            PlatformCapabilities caps =
                PlatformCapabilities.FileSystem |
                PlatformCapabilities.EnvironmentPath |
                PlatformCapabilities.HostsFile |
                PlatformCapabilities.ProcessExecution |
                PlatformCapabilities.NetworkSockets |
                PlatformCapabilities.DnsResolution |
                PlatformCapabilities.ServiceManagement |
                PlatformCapabilities.Registry |
                PlatformCapabilities.WindowsFirewall |
                PlatformCapabilities.WindowsWmi |
                PlatformCapabilities.WindowsEventLog |
                PlatformCapabilities.WindowsDismSfc |
                PlatformCapabilities.WindowsWin32Gui |
                PlatformCapabilities.StartupManagement;

            if (!string.Equals(pkgMgr, "none", StringComparison.OrdinalIgnoreCase))
                caps |= PlatformCapabilities.PackageManagement;

            _info = new PlatformInfo
            {
                Family = PlatformFamily.Windows,
                OsName = Utilities.GetOS(),
                OsVersion = Utilities.GetWindowsDetails(),
                Architecture = Environment.Is64BitOperatingSystem ? "x64" : "x86",
                InitSystem = "Windows SCM",
                PackageManager = pkgMgr,
                IsElevated = Utilities.IsAdmin(),
                CaseSensitiveFileSystem = false,
                PathSeparator = ';',
                ConfigDirectory = Path.Combine(programData, "Optimizer"),
                TempDirectory = Path.GetTempPath(),
                HostsFilePath = Path.Combine(sys32, "drivers", "etc", "hosts"),
                Capabilities = caps
            };
        }

        static string DetectPackageManager()
        {
            try
            {
                string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
                if (!string.IsNullOrEmpty(localAppData) && File.Exists(Path.Combine(localAppData, "Microsoft", "WindowsApps", "winget.exe")))
                    return "winget";
                string choco = Environment.GetEnvironmentVariable("ChocolateyInstall");
                if (!string.IsNullOrEmpty(choco) && File.Exists(Path.Combine(choco, "bin", "choco.exe")))
                    return "choco";
            }
            catch { }
            return "winget";
        }

        public PlatformInfo GetInfo()
        {
            return _info;
        }

        public CommandResult RunShellCommand(string command, int timeoutMs = 60000, CancellationToken ct = default(CancellationToken))
        {
            return Utilities.RunCommandWithOutput(command, timeoutMs, ct);
        }

        public bool FlushDnsCache(CancellationToken ct = default(CancellationToken))
        {
            CommandResult res = Utilities.RunCommandWithOutput("ipconfig /flushdns", 15000, ct);
            return res.Succeeded;
        }

        public ServiceStatusInfo QueryService(string serviceName, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeServiceNameRegex.IsMatch(serviceName)) return null;
            if (!Utilities.ServiceExists(serviceName)) return null;
            try
            {
                using (ServiceController sc = new ServiceController(serviceName))
                {
                    return new ServiceStatusInfo
                    {
                        Name = sc.ServiceName,
                        State = sc.Status.ToString(),
                        IsRunning = sc.Status == ServiceControllerStatus.Running || sc.Status == ServiceControllerStatus.StartPending,
                        IsFailed = sc.Status == ServiceControllerStatus.Stopped
                    };
                }
            }
            catch
            {
                return null;
            }
        }

        public bool RestartService(string serviceName, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeServiceNameRegex.IsMatch(serviceName)) return false;
            Utilities.StopService(serviceName);
            Utilities.StartService(serviceName);
            ServiceStatusInfo status = QueryService(serviceName, ct);
            return status != null && status.IsRunning;
        }

        public bool SetServiceStartMode(string serviceName, string mode, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeServiceNameRegex.IsMatch(serviceName)) return false;
            string safeMode = NormalizeScMode(mode);
            if (safeMode == null) return false;
            CommandResult res = Utilities.RunCommandWithOutput("sc.exe config " + serviceName + " start= " + safeMode, 15000, ct);
            return res.Succeeded;
        }

        static string NormalizeScMode(string mode)
        {
            if (string.IsNullOrWhiteSpace(mode)) return null;
            switch (mode.Trim().ToLowerInvariant())
            {
                case "auto":
                case "automatic": return "auto";
                case "demand":
                case "manual": return "demand";
                case "disabled": return "disabled";
                case "delayed-auto": return "delayed-auto";
                default: return null;
            }
        }

        public string ReadSysctl(string key, CancellationToken ct = default(CancellationToken))
        {
            return null;
        }

        public bool WriteSysctl(string key, string value, CancellationToken ct = default(CancellationToken))
        {
            return false;
        }

        public MemoryPressureInfo GetMemoryPressure()
        {
            MemoryPressureInfo info = new MemoryPressureInfo();
            try
            {
                MEMORYSTATUSEX mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX)) };
                if (GlobalMemoryStatusEx(ref mem))
                {
                    info.TotalMemoryBytes = (long)mem.ullTotalPhys;
                    info.AvailableMemoryBytes = (long)mem.ullAvailPhys;
                    info.UsedPercent = mem.dwMemoryLoad;
                }
            }
            catch { }
            return info;
        }

        public ProcessHandleMetrics GetProcessHandleMetrics()
        {
            ProcessHandleMetrics metrics = new ProcessHandleMetrics();
            try
            {
                using (Process p = Process.GetCurrentProcess())
                {
                    metrics.WorkingSetMb = p.WorkingSet64 / (1024L * 1024L);
                    metrics.OpenHandlesOrFds = p.HandleCount;
                    metrics.GdiHandles = (int)GetGuiResources(p.Handle, GR_GDIOBJECTS);
                    metrics.UserHandles = (int)GetGuiResources(p.Handle, GR_USEROBJECTS);
                    metrics.ThreadCount = p.Threads.Count;
                }
            }
            catch { }
            return metrics;
        }

        public IEnumerable<string> GetFailedServices(CancellationToken ct = default(CancellationToken))
        {
            List<string> stopped = new List<string>();
            string[] critical = { "EventLog", "Dnscache", "Dhcp", "Winmgmt", "CryptSvc" };
            foreach (string svc in critical)
            {
                if (ct.IsCancellationRequested) break;
                ServiceStatusInfo status = QueryService(svc, ct);
                if (status != null && !status.IsRunning) stopped.Add(svc);
            }
            return stopped;
        }
    }
}
