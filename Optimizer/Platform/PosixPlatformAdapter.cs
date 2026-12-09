using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Universal POSIX / UNIX-family platform adapter covering Linux, macOS, FreeBSD, OpenBSD,
    /// NetBSD, Solaris/illumos, AIX, Haiku, Android/Termux, and generic POSIX environments.
    /// </summary>
    internal sealed class PosixPlatformAdapter : IPlatformAdapter {
        readonly PlatformFamily _family;

        internal PosixPlatformAdapter(PlatformFamily family)
        {
            _family = family;
        }

        public PlatformFamily Family { get { return _family; } }

        public PlatformInfo DetectPlatform()
        {
            string unameS = RunQuick("uname -s");
            string unameR = RunQuick("uname -r");
            string unameM = RunQuick("uname -m");
            string osPretty = DetectPrettyOsName(unameS, unameR);
            string initSys = DetectInitSystem();
            string pkgMgr = DetectPackageManager();
            bool isContainer = File.Exists("/.dockerenv") || File.Exists("/run/.containerenv");

            PlatformCapabilities caps =
                PlatformCapabilities.FileSystem |
                PlatformCapabilities.HostsFile |
                PlatformCapabilities.EnvironmentVariables |
                PlatformCapabilities.ProcessControl |
                PlatformCapabilities.ShellExecution |
                PlatformCapabilities.NetworkDiagnostics |
                PlatformCapabilities.DiskCleanup |
                PlatformCapabilities.PosixPermissions;

            if (_family == PlatformFamily.Linux || _family == PlatformFamily.MacOS ||
                _family == PlatformFamily.FreeBSD || _family == PlatformFamily.OpenBSD ||
                _family == PlatformFamily.NetBSD)
            {
                caps |= PlatformCapabilities.HardwareInspection | PlatformCapabilities.SysctlTuning |
                        PlatformCapabilities.DnsConfiguration | PlatformCapabilities.FileLockInspection |
                        PlatformCapabilities.StartupManagement;
            }

            if (initSys == "systemd") caps |= PlatformCapabilities.ServiceManagement | PlatformCapabilities.Systemd;
            else if (initSys == "launchd") caps |= PlatformCapabilities.ServiceManagement | PlatformCapabilities.Launchd;
            else if (initSys == "rc.d" || initSys == "openrc" || initSys == "sysvinit") caps |= PlatformCapabilities.ServiceManagement | PlatformCapabilities.BsdRc;

            if (!string.IsNullOrEmpty(pkgMgr) && pkgMgr != "none")
                caps |= PlatformCapabilities.PackageManagement;

            if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("DISPLAY")) ||
                !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")) ||
                _family == PlatformFamily.MacOS || _family == PlatformFamily.Haiku)
            {
                caps |= PlatformCapabilities.GuiDesktop;
            }

            return new PlatformInfo
            {
                Family = _family,
                OsName = osPretty,
                OsVersion = unameR,
                KernelVersion = (unameS + " " + unameR).Trim(),
                Architecture = string.IsNullOrWhiteSpace(unameM) ? (Environment.Is64BitOperatingSystem ? "x86_64" : "x86") : unameM,
                HostName = SafeHostName(),
                Is64Bit = Environment.Is64BitOperatingSystem,
                IsElevated = IsElevated(),
                IsContainer = isContainer,
                IsCaseSensitiveFileSystem = _family != PlatformFamily.MacOS,
                DefaultShell = File.Exists("/bin/sh") ? "/bin/sh" : "sh",
                PackageManager = pkgMgr,
                InitSystem = initSys,
                HostsFilePath = GetHostsFilePath(),
                ConfigDirectory = GetDataDirectory(),
                TempDirectory = GetTempDirectory(),
                Capabilities = caps
            };
        }

        public bool IsElevated()
        {
            string uid = RunQuick("id -u");
            return string.Equals(uid, "0", StringComparison.Ordinal);
        }

        public string GetHostsFilePath()
        {
            if (_family == PlatformFamily.Haiku) return "/boot/system/settings/network/hosts";
            return "/etc/hosts";
        }

        public string GetDataDirectory()
        {
            string xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
            if (!string.IsNullOrWhiteSpace(xdg)) return Path.Combine(xdg, "optimizer");

            string home = Environment.GetEnvironmentVariable("HOME");
            if (_family == PlatformFamily.MacOS && !string.IsNullOrWhiteSpace(home))
                return Path.Combine(home, "Library", "Application Support", "Optimizer");

            if (!string.IsNullOrWhiteSpace(home))
                return Path.Combine(home, ".config", "optimizer");

            return Path.Combine(GetTempDirectory(), "optimizer");
        }

        public string GetTempDirectory()
        {
            string tmp = Environment.GetEnvironmentVariable("TMPDIR");
            if (!string.IsNullOrWhiteSpace(tmp) && Directory.Exists(tmp)) return tmp;
            return Directory.Exists("/tmp") ? "/tmp" : Path.GetTempPath();
        }

        public string GetSystemRootPath()
        {
            return "/";
        }

        public CommandResult RunShellCommand(string command, int timeoutMs, CancellationToken cancellationToken)
        {
            CommandResult result = new CommandResult { ExitCode = -1, StdOut = string.Empty, StdErr = string.Empty };
            if (string.IsNullOrWhiteSpace(command)) return result;

            using (Process p = new Process())
            {
                p.StartInfo.FileName = File.Exists("/bin/sh") ? "/bin/sh" : "sh";
                p.StartInfo.Arguments = "-c '" + command.Replace("'", "'\\''") + "'";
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
                        if (cancellationToken.IsCancellationRequested || (timeoutMs > 0 && elapsed >= timeoutMs))
                        {
                            result.TimedOut = !cancellationToken.IsCancellationRequested;
                            try { p.Kill(); } catch { }
                            break;
                        }
                    }

                    if (!result.TimedOut && !cancellationToken.IsCancellationRequested)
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

        public bool FlushDnsCache(CancellationToken cancellationToken)
        {
            if (_family == PlatformFamily.MacOS)
                return RunShellCommand("dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true", 10000, cancellationToken).Succeeded;
            if (CommandExists("resolvectl"))
                return RunShellCommand("resolvectl flush-caches", 10000, cancellationToken).Succeeded;
            if (CommandExists("systemd-resolve"))
                return RunShellCommand("systemd-resolve --flush-caches", 10000, cancellationToken).Succeeded;
            if (CommandExists("nscd"))
                return RunShellCommand("nscd -i hosts", 10000, cancellationToken).Succeeded;
            return false;
        }

        public bool SetDnsServers(string interfaceName, string[] ipv4, string[] ipv6, CancellationToken cancellationToken)
        {
            List<string> servers = new List<string>();
            if (ipv4 != null)
            {
                foreach (string s in ipv4) if (IsValidIpToken(s)) servers.Add(s.Trim());
            }
            if (ipv6 != null)
            {
                foreach (string s in ipv6) if (IsValidIpToken(s)) servers.Add(s.Trim());
            }
            if (servers.Count == 0) return false;

            string safeIf = SanitizeInterfaceName(interfaceName);
            if (_family == PlatformFamily.MacOS && !string.IsNullOrWhiteSpace(safeIf))
            {
                string joined = string.Join(" ", servers);
                return RunShellCommand("networksetup -setdnsservers \"" + safeIf + "\" " + joined, 15000, cancellationToken).Succeeded;
            }

            if (_family == PlatformFamily.Linux && CommandExists("nmcli") && !string.IsNullOrWhiteSpace(safeIf))
            {
                string joined = string.Join(" ", servers);
                return RunShellCommand("nmcli con mod \"" + safeIf + "\" ipv4.dns \"" + joined + "\" && nmcli con up \"" + safeIf + "\"", 20000, cancellationToken).Succeeded;
            }

            // Generic POSIX /etc/resolv.conf fallback
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("# Generated by Optimizer Universal");
                foreach (string s in servers)
                {
                    if (!string.IsNullOrWhiteSpace(s)) sb.AppendLine("nameserver " + s.Trim());
                }
                File.WriteAllText("/etc/resolv.conf", sb.ToString(), new UTF8Encoding(false));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public bool ResetDnsToAutomatic(string interfaceName, CancellationToken cancellationToken)
        {
            string safeIf = SanitizeInterfaceName(interfaceName);
            if (_family == PlatformFamily.MacOS && !string.IsNullOrWhiteSpace(safeIf))
                return RunShellCommand("networksetup -setdnsservers \"" + safeIf + "\" Empty", 15000, cancellationToken).Succeeded;

            if (_family == PlatformFamily.Linux && CommandExists("nmcli") && !string.IsNullOrWhiteSpace(safeIf))
            {
                return RunShellCommand("nmcli con mod \"" + safeIf + "\" ipv4.ignore-auto-dns no ipv4.dns \"\" && nmcli con up \"" + safeIf + "\"", 20000, cancellationToken).Succeeded;
            }
            return false;
        }

        public bool SetServiceState(string serviceName, bool start, CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return false;
            string safe = SanitizeToken(serviceName);
            string action = start ? "start" : "stop";

            if (CommandExists("systemctl"))
                return RunShellCommand("systemctl " + action + " " + safe, 20000, cancellationToken).Succeeded;
            if (_family == PlatformFamily.MacOS && CommandExists("launchctl"))
                return RunShellCommand("launchctl " + (start ? "load" : "unload") + " " + safe, 20000, cancellationToken).Succeeded;
            if (CommandExists("rc-service"))
                return RunShellCommand("rc-service " + safe + " " + action, 20000, cancellationToken).Succeeded;
            if (CommandExists("service"))
                return RunShellCommand("service " + safe + " " + action, 20000, cancellationToken).Succeeded;
            return false;
        }

        public string GetServiceState(string serviceName)
        {
            if (string.IsNullOrWhiteSpace(serviceName)) return "Unknown";
            string safe = SanitizeToken(serviceName);
            if (CommandExists("systemctl"))
            {
                CommandResult res = RunShellCommand("systemctl is-active " + safe, 8000, CancellationToken.None);
                return string.IsNullOrWhiteSpace(res.StdOut) ? "unknown" : res.StdOut.Trim();
            }
            if (CommandExists("service"))
            {
                CommandResult res = RunShellCommand("service " + safe + " status", 8000, CancellationToken.None);
                return res.Succeeded ? "active" : "inactive";
            }
            return "Unknown";
        }

        public bool SetSysctlValue(string key, string value, out string previousValue, CancellationToken cancellationToken)
        {
            previousValue = GetSysctlValue(key);
            if (string.IsNullOrWhiteSpace(key) || value == null) return false;
            string safeKey = SanitizeToken(key);
            string safeVal = value.Replace("\"", string.Empty).Replace(";", string.Empty);
            return RunShellCommand("sysctl -w " + safeKey + "=" + safeVal, 10000, cancellationToken).Succeeded;
        }

        public string GetSysctlValue(string key)
        {
            if (string.IsNullOrWhiteSpace(key)) return null;
            CommandResult res = RunShellCommand("sysctl -n " + SanitizeToken(key), 5000, CancellationToken.None);
            return res.Succeeded ? res.StdOut.Trim() : null;
        }

        public List<int> GetProcessIdsLockingFile(string path)
        {
            List<int> pids = new List<int>();
            if (string.IsNullOrWhiteSpace(path)) return pids;
            string safePath = path.Replace("\"", "\\\"");

            if (CommandExists("lsof"))
            {
                CommandResult res = RunShellCommand("lsof -t -- \"" + safePath + "\"", 10000, CancellationToken.None);
                ParsePidLines(res.StdOut, pids);
                return pids;
            }
            if (CommandExists("fuser"))
            {
                CommandResult res = RunShellCommand("fuser \"" + safePath + "\"", 10000, CancellationToken.None);
                ParsePidLines(res.StdOut, pids);
            }
            return pids;
        }

        public bool RebootSystem(bool safeMode)
        {
            return RunShellCommand("shutdown -r now", 10000, CancellationToken.None).Succeeded;
        }

        string RunQuick(string cmd)
        {
            CommandResult res = RunShellCommand(cmd, 5000, CancellationToken.None);
            return res.Succeeded ? res.StdOut.Trim() : string.Empty;
        }

        bool CommandExists(string bin)
        {
            return RunShellCommand("command -v " + SanitizeToken(bin) + " >/dev/null 2>&1", 3000, CancellationToken.None).Succeeded;
        }

        string DetectPrettyOsName(string unameS, string unameR)
        {
            if (_family == PlatformFamily.Linux && File.Exists("/etc/os-release"))
            {
                try
                {
                    foreach (string line in File.ReadAllLines("/etc/os-release"))
                    {
                        if (line.StartsWith("PRETTY_NAME=", StringComparison.Ordinal))
                            return line.Substring("PRETTY_NAME=".Length).Trim('"', '\'');
                    }
                }
                catch { }
            }
            if (_family == PlatformFamily.MacOS)
            {
                string ver = RunQuick("sw_vers -productVersion");
                if (!string.IsNullOrEmpty(ver)) return "macOS " + ver;
            }
            return string.IsNullOrWhiteSpace(unameS) ? _family.ToString() : (unameS + " " + unameR).Trim();
        }

        string DetectInitSystem()
        {
            if (_family == PlatformFamily.MacOS) return "launchd";
            if (Directory.Exists("/run/systemd/system")) return "systemd";
            if (Directory.Exists("/run/openrc")) return "openrc";
            if (_family == PlatformFamily.FreeBSD || _family == PlatformFamily.OpenBSD || _family == PlatformFamily.NetBSD) return "rc.d";
            if (Directory.Exists("/etc/init.d")) return "sysvinit";
            return "unknown";
        }

        string DetectPackageManager()
        {
            string[] candidates = { "apt", "dnf", "pacman", "zypper", "apk", "xbps-install", "nix", "brew", "pkg", "pkgman", "flatpak" };
            foreach (string c in candidates)
            {
                if (CommandExists(c)) return c;
            }
            return "none";
        }

        static string SafeHostName()
        {
            try { return Environment.MachineName; }
            catch { return "unknown"; }
        }

        static string SanitizeToken(string token)
        {
            StringBuilder sb = new StringBuilder(token.Length);
            foreach (char ch in token)
            {
                if (char.IsLetterOrDigit(ch) || ch == '.' || ch == '_' || ch == '-' || ch == '@' || ch == '/' || ch == ':')
                    sb.Append(ch);
            }
            return sb.ToString();
        }

        static string SanitizeInterfaceName(string iface)
        {
            if (string.IsNullOrWhiteSpace(iface)) return string.Empty;
            StringBuilder sb = new StringBuilder(iface.Length);
            foreach (char ch in iface.Trim())
            {
                if (char.IsLetterOrDigit(ch) || ch == ' ' || ch == '-' || ch == '_' || ch == '.')
                    sb.Append(ch);
            }
            return sb.ToString();
        }

        static bool IsValidIpToken(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return false;
            System.Net.IPAddress parsed;
            return System.Net.IPAddress.TryParse(value.Trim(), out parsed);
        }

        static void ParsePidLines(string output, List<int> pids)
        {
            if (string.IsNullOrWhiteSpace(output)) return;
            string[] tokens = output.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (string t in tokens)
            {
                int pid;
                if (int.TryParse(t.Trim(), out pid) && pid > 0 && !pids.Contains(pid))
                    pids.Add(pid);
            }
        }
    }
}
