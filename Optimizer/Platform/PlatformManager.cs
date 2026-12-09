using System;
using System.IO;

namespace Optimizer {
    /// <summary>
    /// Central capability-driven platform manager. Detects the host OS family once and exposes
    /// the matching <see cref="IPlatformAdapter"/> and <see cref="PlatformInfo"/>.
    /// </summary>
    internal static class PlatformManager {
        static readonly object _sync = new object();
        static IPlatformAdapter _adapter;

        internal static IPlatformAdapter Adapter
        {
            get
            {
                if (_adapter == null)
                {
                    lock (_sync)
                    {
                        if (_adapter == null) _adapter = CreateAdapter();
                    }
                }
                return _adapter;
            }
        }

        internal static PlatformInfo Current
        {
            get { return Adapter.GetInfo(); }
        }

        internal static bool IsWindows
        {
            get { return Current.Family == PlatformFamily.Windows; }
        }

        internal static bool HasCapability(PlatformCapabilities cap)
        {
            return Current.HasCapability(cap);
        }

        static IPlatformAdapter CreateAdapter()
        {
            PlatformID pid = Environment.OSVersion.Platform;
            if (pid == PlatformID.Win32NT || pid == PlatformID.Win32Windows || pid == PlatformID.Win32S || pid == PlatformID.WinCE)
            {
                return new WindowsPlatformAdapter();
            }

            string sys = string.Empty;
            string rel = string.Empty;
            string arch = string.Empty;
            try
            {
                CommandResult res = PosixPlatformAdapter.RunPosixCommand("uname -s -r -m", 5000, default(System.Threading.CancellationToken));
                if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut))
                {
                    string[] parts = res.StdOut.Trim().Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length > 0) sys = parts[0];
                    if (parts.Length > 1) rel = parts[1];
                    if (parts.Length > 2) arch = parts[2];
                }
            }
            catch { }

            PlatformFamily family = ClassifyPosixFamily(sys);
            return new PosixPlatformAdapter(family, sys, rel, arch);
        }

        static PlatformFamily ClassifyPosixFamily(string unameSys)
        {
            string s = (unameSys ?? string.Empty).Trim().ToLowerInvariant();
            if (s.Contains("darwin")) return PlatformFamily.MacOS;
            if (s.Contains("linux"))
            {
                if (Directory.Exists("/system/app") && File.Exists("/system/build.prop")) return PlatformFamily.Android;
                return PlatformFamily.Linux;
            }
            if (s.Contains("freebsd")) return PlatformFamily.FreeBSD;
            if (s.Contains("openbsd")) return PlatformFamily.OpenBSD;
            if (s.Contains("netbsd")) return PlatformFamily.NetBSD;
            if (s.Contains("sunos") || s.Contains("solaris")) return PlatformFamily.Solaris;
            if (s.Contains("aix")) return PlatformFamily.AIX;
            if (s.Contains("hp-ux")) return PlatformFamily.HPUX;
            if (s.Contains("haiku")) return PlatformFamily.Haiku;
            if (s.Contains("qnx")) return PlatformFamily.QNX;
            if (s.Contains("os/390") || s.Contains("z/os")) return PlatformFamily.ZOS;
            if (s.Contains("wasi")) return PlatformFamily.WASI;
            if (s.Contains("amiga")) return PlatformFamily.AmigaOS;
            if (s.Contains("os/2")) return PlatformFamily.OS2;
            if (s.Contains("dos")) return PlatformFamily.DOS;
            return PlatformFamily.GenericPosix;
        }
    }
}
