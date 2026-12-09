using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

namespace Optimizer {
    internal sealed class WindowsPlatformAdapter : IPlatformAdapter {
        public PlatformFamily Family { get { return PlatformFamily.Windows; } }

        public PlatformInfo DetectPlatform()
        {
            string osDetails = Utilities.GetWindowsDetails();
            if (string.IsNullOrWhiteSpace(osDetails)) osDetails = Environment.OSVersion.VersionString;

            PlatformCapabilities caps =
                PlatformCapabilities.FileSystem |
                PlatformCapabilities.HostsFile |
                PlatformCapabilities.EnvironmentVariables |
                PlatformCapabilities.ProcessControl |
                PlatformCapabilities.ShellExecution |
                PlatformCapabilities.NetworkDiagnostics |
                PlatformCapabilities.DnsConfiguration |
                PlatformCapabilities.ServiceManagement |
                PlatformCapabilities.StartupManagement |
                PlatformCapabilities.HardwareInspection |
                PlatformCapabilities.FileLockInspection |
                PlatformCapabilities.DiskCleanup |
                PlatformCapabilities.PackageManagement |
                PlatformCapabilities.WindowsRegistry |
                PlatformCapabilities.WindowsWmi |
                PlatformCapabilities.WindowsUwp |
                PlatformCapabilities.WindowsFirewall |
                PlatformCapabilities.WindowsEventLog |
                PlatformCapabilities.WindowsComponentStore |
                PlatformCapabilities.GuiDesktop;

            return new PlatformInfo
            {
                Family = PlatformFamily.Windows,
                OsName = osDetails,
                OsVersion = Environment.OSVersion.Version.ToString(),
                KernelVersion = WindowChrome.OSVersion != null ? WindowChrome.OSVersion.ToString() : Environment.OSVersion.Version.ToString(),
                Architecture = Environment.Is64BitOperatingSystem ? "x86_64" : "x86",
                HostName = SafeHostName(),
                Is64Bit = Environment.Is64BitOperatingSystem,
                IsElevated = IsElevated(),
                IsContainer = false,
                IsCaseSensitiveFileSystem = false,
                DefaultShell = Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe",
                PackageManager = DetectWindowsPackageManager(),
                InitSystem = "Windows SCM",
                HostsFilePath = GetHostsFilePath(),
                ConfigDirectory = GetDataDirectory(),
                TempDirectory = GetTempDirectory(),
                Capabilities = caps
            };
        }

        public bool IsElevated()
        {
            try { return Utilities.IsAdmin(); }
            catch { return false; }
        }

        public string GetHostsFilePath()
        {
            string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
            if (string.IsNullOrWhiteSpace(sys32)) sys32 = @"C:\Windows\System32";
            return Path.Combine(sys32, "drivers", "etc", "hosts");
        }

        public string GetDataDirectory()
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            if (string.IsNullOrWhiteSpace(programData)) programData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            return Path.Combine(programData, "Optimizer");
        }

        public string GetTempDirectory()
        {
            return Path.GetTempPath();
        }

        public string GetSystemRootPath()
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (!string.IsNullOrWhiteSpace(win))
            {
                string root = Path.GetPathRoot(win);
                if (!string.IsNullOrWhiteSpace(root)) return root;
            }
            return @"C:\";
        }

        public CommandResult RunShellCommand(string command, int timeoutMs, CancellationToken cancellationToken)
        {
            return Utilities.RunCommandWithOutput(command, timeoutMs, cancellationToken);
        }

        public bool FlushDnsCache(CancellationToken cancellationToken)
        {
            return Utilities.RunCommandWithOutput("ipconfig /flushdns", 15000, cancellationToken).Succeeded;
        }

        public bool SetDnsServers(string interfaceName, string[] ipv4, string[] ipv6, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(interfaceName))
            {
                PingerHelper.SetDNSForAllNICs(ipv4, ipv6);
                return true;
            }
            PingerHelper.SetDNS(interfaceName, ipv4, ipv6);
            return true;
        }

        public bool ResetDnsToAutomatic(string interfaceName, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(interfaceName))
            {
                PingerHelper.ResetDefaultDNSForAllNICs();
                return true;
            }
            PingerHelper.ResetDefaultDNS(interfaceName);
            return true;
        }

        public bool SetServiceState(string serviceName, bool start, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !Utilities.ServiceExists(serviceName)) return false;
            if (start) Utilities.StartService(serviceName);
            else Utilities.StopService(serviceName);
            return true;
        }

        public string GetServiceState(string serviceName)
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !Utilities.ServiceExists(serviceName)) return "Missing";
            try
            {
                using (ServiceController sc = new ServiceController(serviceName))
                {
                    return sc.Status.ToString();
                }
            }
            catch
            {
                return "Unknown";
            }
        }

        public bool SetSysctlValue(string key, string value, out string previousValue, CancellationToken cancellationToken)
        {
            previousValue = null;
            return false;
        }

        public string GetSysctlValue(string key)
        {
            return null;
        }

        public List<int> GetProcessIdsLockingFile(string path)
        {
            List<int> pids = new List<int>();
            List<Process> procs = FileHandleHelper.GetProcessesLockingFile(path);
            if (procs == null) return pids;
            foreach (Process p in procs)
            {
                try { pids.Add(p.Id); }
                catch { }
                finally { try { p.Dispose(); } catch { } }
            }
            return pids;
        }

        public bool RebootSystem(bool safeMode)
        {
            if (safeMode) Program.RestartInSafeMode();
            else Utilities.Reboot();
            return true;
        }

        static string SafeHostName()
        {
            try { return Environment.MachineName; }
            catch { return "unknown"; }
        }

        static string DetectWindowsPackageManager()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData) && File.Exists(Path.Combine(localAppData, "Microsoft", "WindowsApps", "winget.exe")))
                return "winget";
            if (File.Exists(@"C:\ProgramData\chocolatey\bin\choco.exe"))
                return "choco";
            return "direct-installer";
        }
    }
}
