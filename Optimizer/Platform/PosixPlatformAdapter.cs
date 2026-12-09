using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// POSIX/UNIX platform adapter supporting Linux, macOS, FreeBSD, OpenBSD, NetBSD, Solaris, AIX, HP-UX, Haiku, QNX, Android, and Generic POSIX.
    /// Uses strict argument validation and safe POSIX single-quote escaping to prevent command injection.
    /// </summary>
    internal sealed class PosixPlatformAdapter : IPlatformAdapter {
        static readonly Regex SafeIdentifierRegex = new Regex(@"^[A-Za-z0-9_\-\.@:]{1,128}$", RegexOptions.Compiled);
        static readonly Regex SafeSysctlKeyRegex = new Regex(@"^[A-Za-z0-9_\-\.]{1,128}$", RegexOptions.Compiled);
        static readonly Regex SafeSysctlValueRegex = new Regex(@"^[A-Za-z0-9_\-\.\s,/]{1,256}$", RegexOptions.Compiled);

        readonly PlatformInfo _info;

        internal PosixPlatformAdapter(PlatformFamily family, string unameSys, string unameRelease, string unameArch)
        {
            string home = Environment.GetEnvironmentVariable("HOME");
            if (string.IsNullOrWhiteSpace(home)) home = "/tmp";
            string xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            string configDir = !string.IsNullOrWhiteSpace(xdg)
                ? Path.Combine(xdg, "optimizer")
                : Path.Combine(home, ".config", "optimizer");

            string initSystem = DetectInitSystem(family);
            string pkgManager = DetectPackageManager();
            bool isMac = family == PlatformFamily.MacOS;
            bool isLinux = family == PlatformFamily.Linux || family == PlatformFamily.Android;

            PlatformCapabilities caps =
                PlatformCapabilities.FileSystem |
                PlatformCapabilities.EnvironmentPath |
                PlatformCapabilities.HostsFile |
                PlatformCapabilities.ProcessExecution |
                PlatformCapabilities.NetworkSockets |
                PlatformCapabilities.DnsResolution |
                PlatformCapabilities.PosixPermissions |
                PlatformCapabilities.PosixInodes |
                PlatformCapabilities.PosixResolvConf |
                PlatformCapabilities.StartupManagement;

            if (isLinux && Directory.Exists("/proc")) caps |= PlatformCapabilities.PosixProcFs;
            if (!string.Equals(initSystem, "unknown", StringComparison.OrdinalIgnoreCase)) caps |= PlatformCapabilities.ServiceManagement;
            if (!string.Equals(pkgManager, "none", StringComparison.OrdinalIgnoreCase)) caps |= PlatformCapabilities.PackageManagement;
            if (CommandExists("sysctl")) caps |= PlatformCapabilities.Sysctl;

            _info = new PlatformInfo
            {
                Family = family,
                OsName = string.IsNullOrWhiteSpace(unameSys) ? family.ToString() : unameSys,
                OsVersion = string.IsNullOrWhiteSpace(unameRelease) ? Environment.OSVersion.VersionString : unameSys + " " + unameRelease,
                Architecture = string.IsNullOrWhiteSpace(unameArch) ? (Environment.Is64BitOperatingSystem ? "x86_64" : "x86") : unameArch,
                InitSystem = initSystem,
                PackageManager = pkgManager,
                IsElevated = CheckIsRoot(),
                CaseSensitiveFileSystem = !isMac,
                PathSeparator = ':',
                ConfigDirectory = configDir,
                TempDirectory = Path.GetTempPath(),
                HostsFilePath = "/etc/hosts",
                Capabilities = caps
            };
        }

        internal static string EscapeShellSingleQuoted(string value)
        {
            if (string.IsNullOrEmpty(value)) return "''";
            return "'" + value.Replace("'", "'\"'\"'") + "'";
        }

        static bool CommandExists(string name)
        {
            if (string.IsNullOrWhiteSpace(name) || !SafeIdentifierRegex.IsMatch(name)) return false;
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            foreach (string dir in pathEnv.Split(':'))
            {
                if (string.IsNullOrWhiteSpace(dir)) continue;
                try
                {
                    if (File.Exists(Path.Combine(dir.Trim(), name))) return true;
                }
                catch { }
            }
            return false;
        }

        static string DetectInitSystem(PlatformFamily family)
        {
            if (Directory.Exists("/run/systemd/system") || CommandExists("systemctl")) return "systemd";
            if (family == PlatformFamily.MacOS || CommandExists("launchctl")) return "launchd";
            if (CommandExists("rc-service")) return "openrc";
            if (CommandExists("sv")) return "runit";
            if (CommandExists("service") || Directory.Exists("/etc/rc.d")) return "rc.d";
            if (CommandExists("svcadm")) return "smf";
            return "unknown";
        }

        static string DetectPackageManager()
        {
            string[] candidates = { "apt-get", "dnf", "yum", "pacman", "zypper", "apk", "brew", "pkg", "pkg_add", "pkgin", "pkgman", "nix-env" };
            foreach (string c in candidates)
            {
                if (CommandExists(c)) return c;
            }
            return "none";
        }

        static bool CheckIsRoot()
        {
            try
            {
                CommandResult res = RunPosixCommand("id -u", 5000, CancellationToken.None);
                return res.Succeeded && string.Equals(res.StdOut.Trim(), "0", StringComparison.Ordinal);
            }
            catch { return false; }
        }

        public PlatformInfo GetInfo()
        {
            return _info;
        }

        public CommandResult RunShellCommand(string command, int timeoutMs = 60000, CancellationToken ct = default(CancellationToken))
        {
            return RunPosixCommand(command, timeoutMs, ct);
        }

        internal static CommandResult RunPosixCommand(string command, int timeoutMs, CancellationToken ct)
        {
            CommandResult result = new CommandResult { ExitCode = -1, StdOut = string.Empty, StdErr = string.Empty };
            if (string.IsNullOrWhiteSpace(command)) return result;

            using (Process p = new Process())
            {
                p.StartInfo.FileName = "/bin/sh";
                p.StartInfo.Arguments = "-c " + EscapeShellSingleQuoted(command);
                p.StartInfo.CreateNoWindow = true;
                p.StartInfo.UseShellExecute = false;
                p.StartInfo.RedirectStandardOutput = true;
                p.StartInfo.RedirectStandardError = true;

                StringBuilder stdout = new StringBuilder();
                StringBuilder stderr = new StringBuilder();
                p.OutputDataReceived += (s, e) => { if (e.Data != null) stdout.AppendLine(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (e.Data != null) stderr.AppendLine(e.Data); };

                try
                {
                    if (!p.Start()) return result;
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();

                    int elapsed = 0;
                    const int slice = 200;
                    while (!p.WaitForExit(slice))
                    {
                        elapsed += slice;
                        if (ct.IsCancellationRequested || (timeoutMs > 0 && elapsed >= timeoutMs))
                        {
                            result.TimedOut = !ct.IsCancellationRequested;
                            try { p.Kill(); } catch { }
                            break;
                        }
                    }

                    if (!result.TimedOut && !ct.IsCancellationRequested)
                    {
                        p.WaitForExit();
                        result.ExitCode = p.ExitCode;
                    }
                    result.StdOut = stdout.ToString().Trim();
                    result.StdErr = stderr.ToString().Trim();
                }
                catch (Exception ex)
                {
                    result.StdErr = ex.Message;
                }
            }

            return result;
        }

        public bool FlushDnsCache(CancellationToken ct = default(CancellationToken))
        {
            if (_info.Family == PlatformFamily.MacOS)
            {
                return RunPosixCommand("dscacheutil -flushcache && killall -HUP mDNSResponder", 15000, ct).Succeeded;
            }
            if (CommandExists("resolvectl"))
            {
                return RunPosixCommand("resolvectl flush-caches", 15000, ct).Succeeded;
            }
            if (CommandExists("systemd-resolve"))
            {
                return RunPosixCommand("systemd-resolve --flush-caches", 15000, ct).Succeeded;
            }
            if (CommandExists("nscd"))
            {
                return RunPosixCommand("nscd -i hosts", 15000, ct).Succeeded;
            }
            return false;
        }

        public ServiceStatusInfo QueryService(string serviceName, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeIdentifierRegex.IsMatch(serviceName)) return null;
            string q = EscapeShellSingleQuoted(serviceName);
            if (_info.InitSystem == "systemd")
            {
                CommandResult res = RunPosixCommand("systemctl is-active -- " + q, 10000, ct);
                string state = (res.StdOut ?? string.Empty).Trim();
                return new ServiceStatusInfo
                {
                    Name = serviceName,
                    State = state,
                    IsRunning = string.Equals(state, "active", StringComparison.OrdinalIgnoreCase),
                    IsFailed = string.Equals(state, "failed", StringComparison.OrdinalIgnoreCase)
                };
            }
            if (_info.InitSystem == "rc.d")
            {
                CommandResult res = RunPosixCommand("service " + q + " status", 10000, ct);
                return new ServiceStatusInfo
                {
                    Name = serviceName,
                    State = res.Succeeded ? "running" : "stopped",
                    IsRunning = res.Succeeded,
                    IsFailed = !res.Succeeded
                };
            }
            return null;
        }

        public bool RestartService(string serviceName, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeIdentifierRegex.IsMatch(serviceName)) return false;
            string q = EscapeShellSingleQuoted(serviceName);
            if (_info.InitSystem == "systemd") return RunPosixCommand("systemctl restart -- " + q, 20000, ct).Succeeded;
            if (_info.InitSystem == "openrc") return RunPosixCommand("rc-service " + q + " restart", 20000, ct).Succeeded;
            if (_info.InitSystem == "rc.d") return RunPosixCommand("service " + q + " restart", 20000, ct).Succeeded;
            return false;
        }

        public bool SetServiceStartMode(string serviceName, string mode, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(serviceName) || !SafeIdentifierRegex.IsMatch(serviceName)) return false;
            if (_info.InitSystem != "systemd") return false;
            string action = string.Equals(mode, "disabled", StringComparison.OrdinalIgnoreCase) ? "disable" : "enable";
            return RunPosixCommand("systemctl " + action + " -- " + EscapeShellSingleQuoted(serviceName), 15000, ct).Succeeded;
        }

        public string ReadSysctl(string key, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(key) || !SafeSysctlKeyRegex.IsMatch(key)) return null;
            CommandResult res = RunPosixCommand("sysctl -n " + EscapeShellSingleQuoted(key), 10000, ct);
            return res.Succeeded ? res.StdOut.Trim() : null;
        }

        public bool WriteSysctl(string key, string value, CancellationToken ct = default(CancellationToken))
        {
            if (string.IsNullOrWhiteSpace(key) || !SafeSysctlKeyRegex.IsMatch(key)) return false;
            if (string.IsNullOrWhiteSpace(value) || !SafeSysctlValueRegex.IsMatch(value)) return false;
            CommandResult res = RunPosixCommand("sysctl -w " + EscapeShellSingleQuoted(key + "=" + value.Trim()), 10000, ct);
            return res.Succeeded;
        }

        public MemoryPressureInfo GetMemoryPressure()
        {
            MemoryPressureInfo info = new MemoryPressureInfo();
            try
            {
                if (File.Exists("/proc/meminfo"))
                {
                    long totalKb = 0, availKb = 0;
                    foreach (string line in File.ReadLines("/proc/meminfo"))
                    {
                        if (line.StartsWith("MemTotal:", StringComparison.Ordinal)) totalKb = ParseLeadingLong(line);
                        else if (line.StartsWith("MemAvailable:", StringComparison.Ordinal)) availKb = ParseLeadingLong(line);
                    }
                    if (totalKb > 0)
                    {
                        info.TotalMemoryBytes = totalKb * 1024L;
                        info.AvailableMemoryBytes = availKb * 1024L;
                        info.UsedPercent = Math.Max(0, Math.Min(100, (1.0 - (double)availKb / totalKb) * 100.0));
                    }
                }
            }
            catch { }
            return info;
        }

        static long ParseLeadingLong(string line)
        {
            Match m = Regex.Match(line ?? string.Empty, @"\d+");
            long val;
            return m.Success && long.TryParse(m.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out val) ? val : 0;
        }

        public ProcessHandleMetrics GetProcessHandleMetrics()
        {
            ProcessHandleMetrics metrics = new ProcessHandleMetrics();
            try
            {
                using (Process p = Process.GetCurrentProcess())
                {
                    metrics.WorkingSetMb = p.WorkingSet64 / (1024L * 1024L);
                    metrics.ThreadCount = p.Threads.Count;
                }
                if (Directory.Exists("/proc/self/fd"))
                {
                    metrics.OpenHandlesOrFds = Directory.GetFileSystemEntries("/proc/self/fd").Length;
                }
            }
            catch { }
            return metrics;
        }

        public IEnumerable<string> GetFailedServices(CancellationToken ct = default(CancellationToken))
        {
            List<string> failed = new List<string>();
            if (_info.InitSystem == "systemd")
            {
                CommandResult res = RunPosixCommand("systemctl --failed --no-legend --plain", 15000, ct);
                if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut))
                {
                    foreach (string line in res.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string unit = line.Trim().Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                        if (!string.IsNullOrWhiteSpace(unit)) failed.Add(unit);
                    }
                }
            }
            else if (_info.InitSystem == "launchd")
            {
                CommandResult res = RunPosixCommand("launchctl list", 15000, ct);
                if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut))
                {
                    foreach (string line in res.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Skip(1))
                    {
                        string[] cols = line.Trim().Split(new[] { '\t', ' ' }, StringSplitOptions.RemoveEmptyEntries);
                        if (cols.Length >= 3 && cols[0] == "-" && cols[1] != "0")
                        {
                            failed.Add(cols[2] + " (exit " + cols[1] + ")");
                        }
                    }
                }
            }
            return failed;
        }
    }
}
