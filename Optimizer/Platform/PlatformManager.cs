using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Central cross-OS platform facade. Discovers the host OS family and capabilities once
    /// and routes system operations through the active IPlatformAdapter.
    /// </summary>
    internal static class PlatformManager {
        static readonly object _sync = new object();
        static IPlatformAdapter _adapter;
        static PlatformInfo _info;

        internal static IPlatformAdapter Adapter
        {
            get
            {
                EnsureInitialized();
                return _adapter;
            }
        }

        internal static PlatformInfo Current
        {
            get
            {
                EnsureInitialized();
                return _info;
            }
        }

        internal static PlatformFamily Family { get { return Current.Family; } }
        internal static bool IsWindows { get { return Family == PlatformFamily.Windows; } }
        internal static bool IsLinux { get { return Family == PlatformFamily.Linux; } }
        internal static bool IsMacOS { get { return Family == PlatformFamily.MacOS; } }
        internal static bool IsPosix { get { return !IsWindows && Family != PlatformFamily.Unknown; } }

        internal static string HostsFilePath { get { return Current.HostsFilePath; } }
        internal static string DataDirectory { get { return Current.ConfigDirectory; } }
        internal static string TempDirectory { get { return Current.TempDirectory; } }

        internal static StringComparer PathComparer
        {
            get { return Current.IsCaseSensitiveFileSystem ? StringComparer.Ordinal : StringComparer.OrdinalIgnoreCase; }
        }

        internal static StringComparison PathComparison
        {
            get { return Current.IsCaseSensitiveFileSystem ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase; }
        }

        internal static bool HasCapability(PlatformCapabilities capability)
        {
            return (Current.Capabilities & capability) == capability;
        }

        internal static string GetPlatformSummary()
        {
            PlatformInfo info = Current;
            return string.Format("{0} ({1}, {2}, {3})",
                info.OsName,
                info.Family,
                info.Architecture,
                info.IsElevated ? "Elevated" : "Standard");
        }

        internal static CommandResult RunCommand(string command, int timeoutMs = 60000, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Adapter.RunShellCommand(command, timeoutMs, cancellationToken);
        }

        internal static bool FlushDnsCache(CancellationToken cancellationToken = default(CancellationToken))
        {
            return Adapter.FlushDnsCache(cancellationToken);
        }

        internal static bool SetServiceState(string serviceName, bool start, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Adapter.SetServiceState(serviceName, start, cancellationToken);
        }

        internal static string GetServiceState(string serviceName)
        {
            return Adapter.GetServiceState(serviceName);
        }

        internal static bool SetSysctlValue(string key, string value, out string previousValue, CancellationToken cancellationToken = default(CancellationToken))
        {
            return Adapter.SetSysctlValue(key, value, out previousValue, cancellationToken);
        }

        internal static string GetSysctlValue(string key)
        {
            return Adapter.GetSysctlValue(key);
        }

        internal static List<int> GetProcessIdsLockingFile(string path)
        {
            return Adapter.GetProcessIdsLockingFile(path);
        }

        static void EnsureInitialized()
        {
            if (_adapter != null && _info != null) return;
            lock (_sync)
            {
                if (_adapter != null && _info != null) return;
                PlatformFamily detected = DetectFamily();
                _adapter = detected == PlatformFamily.Windows
                    ? (IPlatformAdapter)new WindowsPlatformAdapter()
                    : new PosixPlatformAdapter(detected);
                _info = _adapter.DetectPlatform();
            }
        }

        static PlatformFamily DetectFamily()
        {
            PlatformID pid = Environment.OSVersion.Platform;
            if (pid == PlatformID.Win32NT || pid == PlatformID.Win32Windows || pid == PlatformID.Win32S || pid == PlatformID.WinCE)
            {
                return PlatformFamily.Windows;
            }

            if (pid == PlatformID.MacOSX || Directory.Exists("/System/Library/CoreServices"))
            {
                return PlatformFamily.MacOS;
            }

            if (Directory.Exists("/boot/system/settings"))
            {
                return PlatformFamily.Haiku;
            }

            if (File.Exists("/system/build.prop") || !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("TERMUX_VERSION")))
            {
                return PlatformFamily.Android;
            }

            if (Directory.Exists("/proc/sys/kernel"))
            {
                return PlatformFamily.Linux;
            }

            if (File.Exists("/etc/freebsd-update.conf")) return PlatformFamily.FreeBSD;
            if (File.Exists("/etc/openbsd-release") || File.Exists("/bsd")) return PlatformFamily.OpenBSD;
            if (File.Exists("/netbsd")) return PlatformFamily.NetBSD;

            if (pid == PlatformID.Unix || Path.DirectorySeparatorChar == '/')
            {
                return PlatformFamily.PosixGeneric;
            }

            return PlatformFamily.Unknown;
        }
    }
}
