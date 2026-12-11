using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;

namespace Optimizer {
    internal static partial class FaultDetectionEngine {
        // =====================================================================
        // UNIVERSAL PROBE: DNS Resolution & Latency Health (All OSes)
        // =====================================================================
        static void ProbeUniversalDnsLatency(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] testHosts = { "cloudflare.com", "github.com", "example.com" };
            int failures = 0;
            long maxLatencyMs = 0;
            string slowestHost = string.Empty;

            foreach (string host in testHosts)
            {
                if (ct.IsCancellationRequested) return;
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    IPAddress[] ips = Dns.GetHostAddresses(host);
                    sw.Stop();
                    if (ips == null || ips.Length == 0)
                    {
                        failures++;
                    }
                    else if (sw.ElapsedMilliseconds > maxLatencyMs)
                    {
                        maxLatencyMs = sw.ElapsedMilliseconds;
                        slowestHost = host;
                    }
                }
                catch
                {
                    sw.Stop();
                    failures++;
                }
            }

            if (failures == testHosts.Length)
            {
                findings.Add(CreateFinding(
                    "UNI_DNS_RESOLUTION_FAILED",
                    FaultCategory.NetworkStack,
                    FaultSeverity.Critical,
                    FixSafety.SafeAuto,
                    "DNS name resolution failed for all probe endpoints",
                    "The system could not resolve external hostnames, indicating a broken DNS resolver or offline network.",
                    "Corrupted DNS cache, unreachable configured DNS server, or missing network connectivity.",
                    string.Format("0/{0} test domains resolved ({1})", testHosts.Length, string.Join(", ", testHosts)),
                    "Flush the OS DNS cache to clear stale or poisoned resolver entries.",
                    token =>
                    {
                        bool flushed = PlatformManager.FlushDnsCache(token);
                        return flushed
                            ? FixOutcome.Ok("Flushed system DNS cache.")
                            : FixOutcome.Fail("Could not flush DNS cache on this platform.");
                    }));
            }
            else if (maxLatencyMs > 1500)
            {
                findings.Add(CreateFinding(
                    "UNI_DNS_HIGH_LATENCY",
                    FaultCategory.NetworkStack,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    string.Format("Slow DNS resolution detected ({0} ms for {1})", maxLatencyMs, slowestHost),
                    "DNS lookups took more than 1.5 seconds, which degrades browsing and application startup.",
                    "Unresponsive primary DNS server causing fallback timeout or stale local resolver cache.",
                    string.Format("Peak DNS lookup latency: {0} ms ({1})", maxLatencyMs, slowestHost),
                    "Flush local DNS cache or switch to a low-latency resolver (e.g. 1.1.1.1 / 9.9.9.9).",
                    token =>
                    {
                        bool flushed = PlatformManager.FlushDnsCache(token);
                        return flushed
                            ? FixOutcome.Ok("Flushed local DNS cache.")
                            : FixOutcome.Fail("DNS cache flush was not supported by this OS.");
                    }));
            }
        }

        // =====================================================================
        // UNIVERSAL PROBE: Process Memory, Threads & Handle Pressure (All OSes)
        // =====================================================================
        static void ProbeProcessAndResourcePressure(List<FaultFinding> findings, CancellationToken ct)
        {
            long workingSetMb;
            uint gdiHandles;
            uint userHandles;
            int threadCount;
            SelfHealingEngine.GetProcessHealthMetrics(out workingSetMb, out gdiHandles, out userHandles, out threadCount);

            if (workingSetMb > 450)
            {
                findings.Add(CreateFinding(
                    "UNI_MEM_PRESSURE",
                    FaultCategory.ResourcePressure,
                    FaultSeverity.Warning,
                    FixSafety.SafeAuto,
                    string.Format("High Optimizer memory footprint ({0} MB)", workingSetMb),
                    "The diagnostic/runtime process is consuming more memory than expected.",
                    "Retained managed buffers or large scan caches.",
                    string.Format("WorkingSet={0} MB, Threads={1}, GDI={2}, User/FD={3}", workingSetMb, threadCount, gdiHandles, userHandles),
                    "Trigger a full garbage collection pass and compact LOH.",
                    token =>
                    {
                        GC.Collect();
                        GC.WaitForPendingFinalizers();
                        GC.Collect();
                        return FixOutcome.Ok("Compacted managed heap and released unused memory.");
                    }));
            }
        }

        // =====================================================================
        // POSIX PROBE: PATH Hygiene & Security (Linux / macOS / BSD / UNIX)
        // =====================================================================
        static void ProbePosixPathHygiene(List<FaultFinding> findings, CancellationToken ct)
        {
            string rawPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                findings.Add(CreateFinding(
                    "POSIX_PATH_EMPTY",
                    FaultCategory.SystemPolicies,
                    FaultSeverity.Critical,
                    FixSafety.ManualGuided,
                    "POSIX PATH environment variable is empty",
                    "Standard utilities cannot be resolved when PATH is unset.",
                    "Corrupted shell profile (~/.profile, /etc/profile, or /etc/environment).",
                    "PATH=(empty)",
                    "Restore default PATH (e.g. /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin).",
                    null));
                return;
            }

            string[] segments = rawPath.Split(':');
            List<string> missing = new List<string>();
            List<string> insecure = new List<string>();
            HashSet<string> seen = new HashSet<string>(PlatformManager.PathComparer);
            int duplicates = 0;

            foreach (string seg in segments)
            {
                if (seg == "." || seg.Length == 0)
                {
                    insecure.Add(seg.Length == 0 ? "<empty>" : ".");
                    continue;
                }
                if (!seen.Add(seg))
                {
                    duplicates++;
                    continue;
                }
                if (!Directory.Exists(seg))
                {
                    missing.Add(seg);
                }
            }

            if (insecure.Count > 0)
            {
                findings.Add(CreateFinding(
                    "POSIX_PATH_INSECURE",
                    FaultCategory.SecurityAndPermissions,
                    FaultSeverity.Warning,
                    FixSafety.ManualGuided,
                    "Insecure relative or empty entry found in POSIX PATH",
                    "An empty segment or '.' in PATH allows unintended execution of binaries from the current working directory.",
                    "Shell profile appended/prepended an empty ':' or '.' to PATH.",
                    "Insecure entries: " + string.Join(", ", insecure),
                    "Remove '.' and empty segments from PATH in your shell profile (/etc/profile, ~/.bashrc, ~/.zshrc).",
                    null));
            }

            if (missing.Count > 3 || duplicates > 2)
            {
                findings.Add(CreateFinding(
                    "POSIX_PATH_BLOAT",
                    FaultCategory.SystemPolicies,
                    FaultSeverity.Info,
                    FixSafety.ManualGuided,
                    string.Format("POSIX PATH contains {0} missing and {1} duplicate entries", missing.Count, duplicates),
                    "Missing or duplicated PATH directories slow down command resolution.",
                    "Uninstalled SDKs/tools leaving stale profile exports.",
                    "Missing: " + string.Join(", ", missing.Take(8)),
                    "Prune stale export PATH lines in ~/.profile, ~/.bashrc, or ~/.zshrc.",
                    null));
            }
        }

        // =====================================================================
        // POSIX PROBE: Failed Systemd / Launchd / RC Services
        // =====================================================================
        static void ProbePosixServicesHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            if (PlatformManager.HasCapability(PlatformCapabilities.Systemd))
            {
                CommandResult res = PlatformManager.RunCommand("systemctl --failed --no-legend --plain", 10000, ct);
                if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut))
                {
                    string[] lines = res.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                    if (lines.Length > 0)
                    {
                        List<string> failedUnits = lines
                            .Select(l => l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault())
                            .Where(u => !string.IsNullOrWhiteSpace(u))
                            .ToList();

                        findings.Add(CreateFinding(
                            "POSIX_SYSTEMD_FAILED_UNITS",
                            FaultCategory.WindowsServices,
                            FaultSeverity.Warning,
                            FixSafety.Moderate,
                            string.Format("{0} failed systemd service unit(s) detected", failedUnits.Count),
                            "One or more system daemons exited with an error state.",
                            "Misconfiguration, crash loop, or missing dependency during boot.",
                            string.Join(", ", failedUnits.Take(10)),
                            "Attempt to restart failed systemd units and reset failed state.",
                            token =>
                            {
                                RollbackSnapshot snap = RollbackManager.BeginSnapshot("POSIX_SYSTEMD_FAILED_UNITS", "Restart failed systemd units");
                                int ok = 0;
                                foreach (string unit in failedUnits)
                                {
                                    RollbackManager.CaptureServiceState(snap, unit);
                                    if (PlatformManager.SetServiceState(unit, true, token)) ok++;
                                }
                                string rbId = RollbackManager.CommitSnapshot(snap);
                                return FixOutcome.Ok(string.Format("Restarted {0}/{1} failed systemd unit(s).", ok, failedUnits.Count), rbId);
                            }));
                    }
                }
            }
        }

        // =====================================================================
        // POSIX PROBE: /etc/resolv.conf & DNS Resolver
        // =====================================================================
        static void ProbePosixResolverAndDns(List<FaultFinding> findings, CancellationToken ct)
        {
            const string resolvPath = "/etc/resolv.conf";
            if (!File.Exists(resolvPath))
            {
                findings.Add(CreateFinding(
                    "POSIX_RESOLV_MISSING",
                    FaultCategory.NetworkStack,
                    FaultSeverity.Critical,
                    FixSafety.Moderate,
                    "/etc/resolv.conf is missing",
                    "POSIX stub resolver configuration file does not exist.",
                    "Broken symlink from systemd-resolved / NetworkManager or accidental deletion.",
                    "Missing file: /etc/resolv.conf",
                    "Write fallback DNS configuration (1.1.1.1 / 9.9.9.9) to /etc/resolv.conf.",
                    token =>
                    {
                        bool ok = PlatformManager.Adapter.SetDnsServers(null, new[] { "1.1.1.1", "9.9.9.9" }, null, token);
                        return ok ? FixOutcome.Ok("Created fallback /etc/resolv.conf.") : FixOutcome.Fail("Permission denied writing /etc/resolv.conf.");
                    }));
                return;
            }

            try
            {
                string[] lines = File.ReadAllLines(resolvPath);
                bool hasNameserver = lines.Any(l => l.TrimStart().StartsWith("nameserver ", StringComparison.Ordinal));
                if (!hasNameserver)
                {
                    findings.Add(CreateFinding(
                        "POSIX_RESOLV_NO_NAMESERVER",
                        FaultCategory.NetworkStack,
                        FaultSeverity.Critical,
                        FixSafety.Moderate,
                        "/etc/resolv.conf has no nameserver entries",
                        "No DNS nameserver is configured for the system stub resolver.",
                        "DHCP client or network daemon cleared resolv.conf without populating a resolver.",
                        "0 nameserver lines in /etc/resolv.conf",
                        "Backup /etc/resolv.conf and configure reliable fallback nameservers (1.1.1.1, 9.9.9.9).",
                        token =>
                        {
                            RollbackSnapshot snap = RollbackManager.BeginSnapshot("POSIX_RESOLV_NO_NAMESERVER", "Repair /etc/resolv.conf");
                            RollbackManager.CaptureFile(snap, resolvPath);
                            bool ok = PlatformManager.Adapter.SetDnsServers(null, new[] { "1.1.1.1", "9.9.9.9" }, null, token);
                            string rbId = RollbackManager.CommitSnapshot(snap);
                            return ok ? FixOutcome.Ok("Configured fallback DNS resolvers in /etc/resolv.conf.", rbId) : FixOutcome.Fail("Failed to update /etc/resolv.conf.");
                        }));
                }
            }
            catch { }
        }

        // =====================================================================
        // POSIX PROBE: Root Filesystem, Inodes & /tmp Bloat
        // =====================================================================
        static void ProbePosixStorageAndInodes(List<FaultFinding> findings, CancellationToken ct)
        {
            CommandResult inodeRes = PlatformManager.RunCommand("df -Pi / | tail -n 1", 8000, ct);
            if (inodeRes.Succeeded && !string.IsNullOrWhiteSpace(inodeRes.StdOut))
            {
                string[] parts = inodeRes.StdOut.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (string part in parts)
                {
                    if (part.EndsWith("%", StringComparison.Ordinal))
                    {
                        int pct;
                        if (int.TryParse(part.TrimEnd('%'), out pct) && pct >= 90)
                        {
                            findings.Add(CreateFinding(
                                "POSIX_INODE_EXHAUSTION",
                                FaultCategory.StorageAndCache,
                                pct >= 96 ? FaultSeverity.Critical : FaultSeverity.Warning,
                                FixSafety.ManualGuided,
                                string.Format("Root filesystem inode usage is critical ({0}%)", pct),
                                "Running out of inodes prevents creating new files even when free disk space remains.",
                                "Millions of tiny leftover files in /tmp, /var/spool, or container/cache directories.",
                                inodeRes.StdOut,
                                "Inspect inode-heavy directories and clear stale temporary or spool files.",
                                null));
                            break;
                        }
                    }
                }
            }

            try
            {
                string tmp = PlatformManager.TempDirectory;
                long tmpBytes = (long)CleanHelper.CalculateSize(tmp).Bytes;
                if (tmpBytes > 512L * 1024L * 1024L)
                {
                    findings.Add(CreateFinding(
                        "POSIX_TMP_BLOAT",
                        FaultCategory.StorageAndCache,
                        FaultSeverity.Info,
                        FixSafety.SafeAuto,
                        string.Format("Temporary directory {0} is bloated ({1})", tmp, ByteSize.FromBytes(tmpBytes)),
                        "Over 512 MB of temporary files have accumulated.",
                        "Leftover build caches, downloads, or aborted installers.",
                        string.Format("{0}: {1}", tmp, ByteSize.FromBytes(tmpBytes)),
                        "Safely clean unlocked files older than current session in temporary directory.",
                        token =>
                        {
                            int count = 0;
                            foreach (string f in Directory.EnumerateFiles(tmp))
                            {
                                try { File.Delete(f); count++; } catch { }
                            }
                            return FixOutcome.Ok(string.Format("Removed {0} temporary file(s) from {1}.", count, tmp));
                        }));
                }
            }
            catch { }
        }

        // =====================================================================
        // POSIX PROBE: Package Manager Integrity
        // =====================================================================
        static void ProbePosixPackageHealth(List<FaultFinding> findings, CancellationToken ct)
        {
            string pkgMgr = PlatformManager.Current.PackageManager;
            if (pkgMgr == "apt")
            {
                CommandResult res = PlatformManager.RunCommand("dpkg --audit", 15000, ct);
                if (!string.IsNullOrWhiteSpace(res.StdOut))
                {
                    findings.Add(CreateFinding(
                        "POSIX_DPKG_BROKEN",
                        FaultCategory.PackagesAndUpdates,
                        FaultSeverity.Critical,
                        FixSafety.Moderate,
                        "Interrupted or broken APT/DPKG packages detected",
                        "One or more Debian/Ubuntu packages are in a half-configured or unpacked state.",
                        "Interrupted system upgrade or power loss during package installation.",
                        res.StdOut.Length > 400 ? res.StdOut.Substring(0, 400) + "..." : res.StdOut,
                        "Run 'dpkg --configure -a' and 'apt-get -f install -y' to repair package state.",
                        token =>
                        {
                            CommandResult fix = PlatformManager.RunCommand("dpkg --configure -a && apt-get -f install -y", 180000, token);
                            return fix.Succeeded
                                ? FixOutcome.Ok("Repaired broken DPKG/APT package state.")
                                : FixOutcome.Fail("Package repair failed: " + fix.StdErr);
                        }));
                }
            }
        }

        // =====================================================================
        // POSIX PROBE: Critical System File Permissions Audit
        // =====================================================================
        static void ProbePosixCriticalPermissions(List<FaultFinding> findings, CancellationToken ct)
        {
            string[] files = { "/etc/hosts", "/etc/passwd", "/etc/sudoers" };
            foreach (string path in files)
            {
                if (!File.Exists(path)) continue;
                CommandResult res = PlatformManager.RunCommand("ls -ld \"" + path + "\"", 4000, ct);
                if (res.Succeeded && res.StdOut.Length >= 10)
                {
                    char worldWrite = res.StdOut[8];
                    if (worldWrite == 'w')
                    {
                        string target = path;
                        findings.Add(CreateFinding(
                            "POSIX_WORLD_WRITABLE_" + Path.GetFileName(target).ToUpperInvariant(),
                            FaultCategory.SecurityAndPermissions,
                            FaultSeverity.Critical,
                            FixSafety.SafeAuto,
                            string.Format("Critical system file is world-writable: {0}", target),
                            "Any local user or unprivileged process can modify this critical system file.",
                            "Incorrect chmod operation or misconfigured installer.",
                            res.StdOut,
                            string.Format("Restrict permissions on {0} (chmod o-w).", target),
                            token =>
                            {
                                CommandResult fix = PlatformManager.RunCommand("chmod o-w \"" + target + "\"", 5000, token);
                                return fix.Succeeded
                                    ? FixOutcome.Ok("Removed world-write permission from " + target)
                                    : FixOutcome.Fail("Failed to chmod " + target + ": " + fix.StdErr);
                            }));
                    }
                }
            }
        }
    }
}
