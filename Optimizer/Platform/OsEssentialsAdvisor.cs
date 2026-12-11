using Microsoft.Win32;
using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    public enum EssentialPriority {
        Critical = 0,
        Recommended = 1,
        Optional = 2
    }

    public sealed class OsEssentialApp {
        public string Id { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public EssentialPriority Priority { get; set; }
        public string WhyNeeded { get; set; }
        public bool Installed { get; set; }
        public string DetectedVia { get; set; }
        public string PackageManager { get; set; }
        public string InstallCommand { get; set; }
        public string FallbackUrl { get; set; }
    }

    public sealed class OsEssentialsReport {
        public DateTime GeneratedAt { get; set; }
        public string PlatformFamily { get; set; }
        public string OsVersion { get; set; }
        public string Architecture { get; set; }
        public string InitSystem { get; set; }
        public string PackageManager { get; set; }
        public bool LiveProbed { get; set; }
        public int TotalEssentials { get; set; }
        public int InstalledCount { get; set; }
        public int MissingCount { get; set; }
        public int MissingCriticalCount { get; set; }
        public int ReadinessScore { get; set; }
        public List<OsEssentialApp> Apps { get; set; } = new List<OsEssentialApp>();
    }

    public sealed class NeededAppRecommendation {
        public string FeedTag { get; set; }
        public string Name { get; set; }
        public string Category { get; set; }
        public EssentialPriority Priority { get; set; }
        public string Reason { get; set; }
        public bool Installed { get; set; }
        public string DetectedVia { get; set; }
    }

    public sealed class AutoDetectAppsResult {
        public DateTime GeneratedAt { get; set; }
        public string PlatformFamily { get; set; }
        public string OsVersion { get; set; }
        public bool Is64BitOs { get; set; }
        public string PackageManager { get; set; }
        public int TotalChecked { get; set; }
        public int AlreadyInstalledCount { get; set; }
        public int NeededFeedCount { get; set; }
        public int MissingSystemRuntimeCount { get; set; }
        public List<string> RecommendedFeedTags { get; set; } = new List<string>();
        public List<NeededAppRecommendation> Recommendations { get; set; } = new List<NeededAppRecommendation>();
        public List<OsEssentialApp> MissingSystemEssentials { get; set; } = new List<OsEssentialApp>();
    }

    public sealed class InstalledAppUpdate {
        public string Name { get; set; }
        public string PackageId { get; set; }
        public string CurrentVersion { get; set; }
        public string AvailableVersion { get; set; }
        public string Source { get; set; }
    }

    public sealed class AppUpdatesReport {
        public string PackageManager { get; set; }
        public bool Supported { get; set; }
        public int AvailableUpdatesCount { get; set; }
        public List<InstalledAppUpdate> Updates { get; set; } = new List<InstalledAppUpdate>();
        public string Summary { get; set; }
    }

    /// <summary>
    /// Universal OS Inspector & Essential Software Advisor.
    /// Reads ANY operating system (Windows, Linux, macOS, FreeBSD, OpenBSD, NetBSD, Solaris, AIX,
    /// HP-UX, Haiku, QNX, Android, iOS, DOS, OS/2, AmigaOS, z/OS, WASI, Generic POSIX),
    /// probes installed runtimes/tools/drivers on the live host, and lists all essential apps
    /// required for optimal efficiency, stability, security, and maintainability.
    /// </summary>
    internal static class OsEssentialsAdvisor {
        sealed class EssentialSpec {
            internal string Id;
            internal string Name;
            internal string Category;
            internal EssentialPriority Priority;
            internal string WhyNeeded;
            internal string[] ProbeBinaries;
            internal string[] ProbePaths;
            internal string[] RegistryDisplayHints;
            internal Dictionary<string, string> PkgByManager;
            internal string FallbackUrl;
        }

        internal static OsEssentialsReport AnalyzeCurrentOs()
        {
            PlatformInfo info = PlatformManager.Current;
            return AnalyzeOs(info.Family, info, liveProbe: true);
        }

        /// <summary>
        /// Automatically inspects the running operating system, installed DLLs, runtimes,
        /// registry keys, and utilities to identify every app needed for full, optimal operation.
        /// Maps missing requirements directly to feed.json AppCard tags + OS-level runtimes.
        /// </summary>
        internal static AutoDetectAppsResult AutoDetectNeededApps(IEnumerable<string> availableFeedTags = null)
        {
            PlatformInfo info = PlatformManager.Current;
            HashSet<string> tagSet = availableFeedTags != null
                ? new HashSet<string>(availableFeedTags.Where(t => !string.IsNullOrWhiteSpace(t)), StringComparer.OrdinalIgnoreCase)
                : null;

            List<NeededAppRecommendation> recs = new List<NeededAppRecommendation>();
            if (PlatformManager.IsWindows)
            {
                string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

                // 1. Visual C++ 2015-2022 Redistributable (Critical native runtime)
                bool hasVc = File.Exists(Path.Combine(sys32, "vcruntime140.dll")) && File.Exists(Path.Combine(sys32, "msvcp140.dll"));
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cVCPP",
                    Name = "Visual C++ Redist",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Critical,
                    Reason = "Essential C++ runtime (vcruntime140.dll / msvcp140.dll) required by native Windows apps, drivers, and games.",
                    Installed = hasVc,
                    DetectedVia = hasVc ? "System32 DLLs present" : "Missing vcruntime140.dll / msvcp140.dll"
                });

                // 2. DirectX End-User Runtimes (Critical graphics/audio/gaming DLLs)
                bool hasDx = File.Exists(Path.Combine(sys32, "d3dx9_43.dll")) || File.Exists(Path.Combine(sys32, "xinput1_3.dll"));
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cDX",
                    Name = "DirectX",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Critical,
                    Reason = "Legacy DirectX 9/10/11 & XInput runtime libraries required by games, multimedia editors, and 3D software.",
                    Installed = hasDx,
                    DetectedVia = hasDx ? "DirectX runtime DLLs present" : "Missing d3dx9_43.dll / xinput1_3.dll"
                });

                // 3. .NET Framework 4.8 (Critical managed runtime)
                bool hasNet48 = CheckDotNet48Installed();
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cNF48",
                    Name = ".NET Framework 4.8",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Critical,
                    Reason = "Core Windows .NET 4.8 runtime required by system utilities and desktop software.",
                    Installed = hasNet48,
                    DetectedVia = hasNet48 ? "Registry NDP v4 Release >= 528040" : "Older or missing .NET 4.8"
                });

                // 4. .NET Framework 3.5 (Legacy compatibility runtime)
                bool hasNet35 = CheckDotNet35Installed();
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cNF35",
                    Name = ".NET Framework 3.5",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Recommended,
                    Reason = "Required by legacy hardware control panels, industrial utilities, and older Windows applications.",
                    Installed = hasNet35,
                    DetectedVia = hasNet35 ? "Registry NDP v3.5 installed" : "Not enabled/installed"
                });

                // 5. Archiver (7-Zip / WinRAR / PeaZip)
                string archiverMatch = FindExecutableInPath("7z")
                    ?? FindExistingPath(new[] { @"%ProgramFiles%\7-Zip\7z.exe", @"%ProgramFiles%\WinRAR\WinRAR.exe", @"%ProgramFiles%\PeaZip\peazip.exe" })
                    ?? FindWindowsUninstallDisplayName(new[] { "7-Zip", "WinRAR", "PeaZip" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "c7zip",
                    Name = "7-zip",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Recommended,
                    Reason = "High-efficiency archive manager for .7z, .zip, .rar, .tar.gz, and system recovery backups.",
                    Installed = !string.IsNullOrEmpty(archiverMatch),
                    DetectedVia = !string.IsNullOrEmpty(archiverMatch) ? archiverMatch : "No dedicated archiver detected"
                });

                // 6. Universal Media Player & Codecs (VLC / PotPlayer / MPC / mpv)
                string mediaMatch = FindExistingPath(new[] { @"%ProgramFiles%\VideoLAN\VLC\vlc.exe", @"%ProgramFiles(x86)%\VideoLAN\VLC\vlc.exe", @"%ProgramFiles%\DAUM\PotPlayer\PotPlayerMini64.exe" })
                    ?? FindWindowsUninstallDisplayName(new[] { "VLC media player", "PotPlayer", "MPC-HC", "K-Lite Codec" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cVLC",
                    Name = "VLC Media Player",
                    Category = "GraphicsSound",
                    Priority = EssentialPriority.Recommended,
                    Reason = "Plays all video/audio formats and codecs natively without external codec dependency errors.",
                    Installed = !string.IsNullOrEmpty(mediaMatch),
                    DetectedVia = !string.IsNullOrEmpty(mediaMatch) ? mediaMatch : "No universal media player detected"
                });

                // 7. Fast PDF Reader (SumatraPDF / Adobe / Foxit)
                string pdfMatch = FindExistingPath(new[] { @"%LocalAppData%\SumatraPDF\SumatraPDF.exe", @"%ProgramFiles%\SumatraPDF\SumatraPDF.exe" })
                    ?? FindWindowsUninstallDisplayName(new[] { "SumatraPDF", "Adobe Acrobat", "Adobe Reader", "Foxit PDF", "Foxit Reader" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cSumatra",
                    Name = "SumatraPDF",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Recommended,
                    Reason = "Ultra-lightweight instant PDF/eBook/document viewer with minimal RAM footprint.",
                    Installed = !string.IsNullOrEmpty(pdfMatch),
                    DetectedVia = !string.IsNullOrEmpty(pdfMatch) ? pdfMatch : "No dedicated PDF reader detected"
                });

                // 8. Independent Modern Web Browser (Firefox / Chrome / Brave / Vivaldi / Opera)
                string browserMatch = FindExistingPath(new[]
                    {
                        @"%ProgramFiles%\Mozilla Firefox\firefox.exe",
                        @"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
                        @"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
                        @"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe"
                    })
                    ?? FindWindowsUninstallDisplayName(new[] { "Mozilla Firefox", "Google Chrome", "Brave", "Vivaldi", "Opera" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cFirefox",
                    Name = "Mozilla Firefox",
                    Category = "Internet",
                    Priority = EssentialPriority.Recommended,
                    Reason = "Independent modern web browser with strong privacy and full standards support.",
                    Installed = !string.IsNullOrEmpty(browserMatch),
                    DetectedVia = !string.IsNullOrEmpty(browserMatch) ? browserMatch : "No alternative modern browser detected"
                });

                // 9. Instant File Indexing & Search (Everything)
                string searchMatch = FindExistingPath(new[] { @"%ProgramFiles%\Everything\Everything.exe", @"%ProgramFiles(x86)%\Everything\Everything.exe" })
                    ?? FindWindowsUninstallDisplayName(new[] { "Everything" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cEverything",
                    Name = "Everything",
                    Category = "SystemTools",
                    Priority = EssentialPriority.Optional,
                    Reason = "Instant NTFS file search replacing slow Windows Search indexing.",
                    Installed = !string.IsNullOrEmpty(searchMatch),
                    DetectedVia = !string.IsNullOrEmpty(searchMatch) ? searchMatch : "Not installed"
                });

                // 10. Fast Text/Config Editor (Notepad++ / VS Code / Sublime)
                string editorMatch = FindExecutableInPath("code")
                    ?? FindExistingPath(new[] { @"%ProgramFiles%\Notepad++\notepad++.exe", @"%ProgramFiles(x86)%\Notepad++\notepad++.exe" })
                    ?? FindWindowsUninstallDisplayName(new[] { "Notepad++", "Visual Studio Code", "VSCodium", "Sublime Text" });
                recs.Add(new NeededAppRecommendation
                {
                    FeedTag = "cNPP",
                    Name = "Notepad++",
                    Category = "Coding",
                    Priority = EssentialPriority.Optional,
                    Reason = "Fast lightweight editor for logs, JSON templates, hosts, and configuration troubleshooting.",
                    Installed = !string.IsNullOrEmpty(editorMatch),
                    DetectedVia = !string.IsNullOrEmpty(editorMatch) ? editorMatch : "No advanced text editor detected"
                });
            }

            OsEssentialsReport osReport = AnalyzeCurrentOs();
            List<OsEssentialApp> missingSys = osReport.Apps
                .Where(a => !a.Installed && a.Priority != EssentialPriority.Optional)
                .ToList();

            List<string> neededTags = recs
                .Where(r => !r.Installed && (tagSet == null || tagSet.Contains(r.FeedTag)))
                .Select(r => r.FeedTag)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            return new AutoDetectAppsResult
            {
                GeneratedAt = DateTime.Now,
                PlatformFamily = info.Family.ToString(),
                OsVersion = info.OsVersion,
                Is64BitOs = Environment.Is64BitOperatingSystem,
                PackageManager = info.PackageManager,
                TotalChecked = recs.Count,
                AlreadyInstalledCount = recs.Count(r => r.Installed),
                NeededFeedCount = neededTags.Count,
                MissingSystemRuntimeCount = missingSys.Count,
                RecommendedFeedTags = neededTags,
                Recommendations = recs,
                MissingSystemEssentials = missingSys
            };
        }

        /// <summary>
        /// Checks all installed applications for available security/feature updates via winget (Windows)
        /// or native POSIX package managers (apt/dnf/brew/pacman).
        /// </summary>
        internal static Task<AppUpdatesReport> CheckInstalledAppUpdatesAsync(CancellationToken ct = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                string pkg = PlatformManager.Current.PackageManager ?? "manual";
                AppUpdatesReport report = new AppUpdatesReport { PackageManager = pkg, Supported = false };

                if (PlatformManager.IsWindows)
                {
                    if (string.IsNullOrEmpty(FindExecutableInPath("winget")))
                    {
                        report.Summary = "winget is not installed on this system.";
                        return report;
                    }
                    report.Supported = true;
                    CommandResult cr = Utilities.RunCommandWithOutput("winget upgrade --accept-source-agreements", 45000, ct);
                    if (!cr.TimedOut && !string.IsNullOrWhiteSpace(cr.StdOut))
                    {
                        bool inTable = false;
                        foreach (string rawLine in cr.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            string line = rawLine.Trim();
                            if (line.StartsWith("---", StringComparison.Ordinal)) { inTable = true; continue; }
                            if (!inTable) continue;
                            if (line.IndexOf("upgrades available", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                line.IndexOf("atualiza", StringComparison.OrdinalIgnoreCase) >= 0) break;

                            string[] parts = System.Text.RegularExpressions.Regex.Split(line, @"\s{2,}");
                            if (parts.Length >= 4)
                            {
                                report.Updates.Add(new InstalledAppUpdate
                                {
                                    Name = parts[0].Trim(),
                                    PackageId = parts[1].Trim(),
                                    CurrentVersion = parts[2].Trim(),
                                    AvailableVersion = parts[3].Trim(),
                                    Source = parts.Length >= 5 ? parts[4].Trim() : "winget"
                                });
                            }
                        }
                    }
                    report.AvailableUpdatesCount = report.Updates.Count;
                    report.Summary = report.AvailableUpdatesCount > 0
                        ? string.Format(CultureInfo.InvariantCulture, "{0} installed app(s) have updates available via winget.", report.AvailableUpdatesCount)
                        : "All winget-tracked applications are up to date.";
                    return report;
                }

                report.Summary = "Use '" + pkg + "' on " + PlatformManager.Current.Family + " to inspect package updates.";
                return report;
            }, ct);
        }

        internal static Task<FixOutcome> UpgradeAllAppsAsync(CancellationToken ct = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                if (PlatformManager.IsWindows)
                {
                    CommandResult cr = Utilities.RunCommandWithOutput("winget upgrade --all --silent --accept-package-agreements --accept-source-agreements", 300000, ct);
                    return cr.Succeeded
                        ? FixOutcome.Ok("Completed batch application upgrade via winget.")
                        : FixOutcome.Fail("winget upgrade --all exited with code " + cr.ExitCode + ".");
                }
                return FixOutcome.Fail("Batch upgrade via winget is Windows-only.");
            }, ct);
        }

        static string FindExistingPath(string[] candidates)
        {
            if (candidates == null) return null;
            foreach (string raw in candidates)
            {
                try
                {
                    string expanded = Environment.ExpandEnvironmentVariables(raw);
                    if (File.Exists(expanded) || Directory.Exists(expanded)) return expanded;
                }
                catch { }
            }
            return null;
        }

        static bool CheckDotNet48Installed()
        {
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full", false))
                {
                    object rel = rk != null ? rk.GetValue("Release") : null;
                    if (rel != null && Convert.ToInt32(rel, CultureInfo.InvariantCulture) >= 528040) return true;
                }
            }
            catch { }
            return false;
        }

        static bool CheckDotNet35Installed()
        {
            try
            {
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5", false))
                {
                    object inst = rk != null ? rk.GetValue("Install") : null;
                    if (inst != null && Convert.ToInt32(inst, CultureInfo.InvariantCulture) == 1) return true;
                }
            }
            catch { }
            return false;
        }

        internal static OsEssentialsReport AnalyzeOsFamily(string familyName)
        {
            PlatformInfo current = PlatformManager.Current;
            if (string.IsNullOrWhiteSpace(familyName) ||
                string.Equals(familyName.Trim(), "auto", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(familyName.Trim(), current.Family.ToString(), StringComparison.OrdinalIgnoreCase))
            {
                return AnalyzeCurrentOs();
            }

            PlatformFamily target = ParseFamily(familyName);
            PlatformInfo synthetic = BuildSyntheticPlatform(target);
            return AnalyzeOs(target, synthetic, liveProbe: target == current.Family);
        }

        static OsEssentialsReport AnalyzeOs(PlatformFamily family, PlatformInfo info, bool liveProbe)
        {
            List<EssentialSpec> specs = GetSpecsForFamily(family);
            string pkgMgr = string.IsNullOrWhiteSpace(info.PackageManager) ? DefaultPackageManagerFor(family) : info.PackageManager;
            List<OsEssentialApp> results = new List<OsEssentialApp>(specs.Count);

            foreach (EssentialSpec spec in specs)
            {
                bool installed = false;
                string detectedVia = liveProbe ? "Not detected" : "Target OS profile (offline analysis)";

                if (liveProbe)
                {
                    installed = ProbeSpecInstalled(family, spec, out detectedVia);
                }

                string installCmd = BuildInstallCommand(pkgMgr, spec.PkgByManager);
                results.Add(new OsEssentialApp
                {
                    Id = spec.Id,
                    Name = spec.Name,
                    Category = spec.Category,
                    Priority = spec.Priority,
                    WhyNeeded = spec.WhyNeeded,
                    Installed = installed,
                    DetectedVia = detectedVia,
                    PackageManager = pkgMgr,
                    InstallCommand = installCmd,
                    FallbackUrl = spec.FallbackUrl ?? string.Empty
                });
            }

            int installedCnt = results.Count(a => a.Installed);
            int missingCnt = results.Count - installedCnt;
            int missingCrit = results.Count(a => !a.Installed && a.Priority == EssentialPriority.Critical);
            int readiness = results.Count == 0
                ? 100
                : (liveProbe ? (int)Math.Round(100.0 * installedCnt / results.Count) : 100);

            return new OsEssentialsReport
            {
                GeneratedAt = DateTime.Now,
                PlatformFamily = family.ToString(),
                OsVersion = info.OsVersion ?? family.ToString(),
                Architecture = info.Architecture ?? "unknown",
                InitSystem = info.InitSystem ?? "unknown",
                PackageManager = pkgMgr,
                LiveProbed = liveProbe,
                TotalEssentials = results.Count,
                InstalledCount = installedCnt,
                MissingCount = missingCnt,
                MissingCriticalCount = missingCrit,
                ReadinessScore = readiness,
                Apps = results
            };
        }

        internal static Task<FixOutcome> InstallEssentialAsync(OsEssentialApp app, bool dryRun = false, CancellationToken ct = default(CancellationToken))
        {
            return Task.Run(() =>
            {
                if (app == null) return FixOutcome.Fail("No essential application selected.");
                if (app.Installed) return FixOutcome.Ok(app.Name + " is already installed.");
                if (string.IsNullOrWhiteSpace(app.InstallCommand) || app.InstallCommand.StartsWith("Manual", StringComparison.OrdinalIgnoreCase))
                {
                    return FixOutcome.Fail("Manual installation required for " + app.Name + (string.IsNullOrEmpty(app.FallbackUrl) ? string.Empty : " (" + app.FallbackUrl + ")"));
                }
                if (dryRun)
                {
                    return FixOutcome.DryRunOk("Would execute: " + app.InstallCommand);
                }

                CommandResult cr = Utilities.RunCommandWithOutput(app.InstallCommand, 180000, ct);
                if (cr.TimedOut) return FixOutcome.Fail("Installation timed out for " + app.Name);
                if (cr.Succeeded)
                {
                    app.Installed = true;
                    app.DetectedVia = "Installed via " + app.PackageManager;
                    return FixOutcome.Ok("Installed " + app.Name + " via " + app.PackageManager + ".");
                }
                return FixOutcome.Fail("Install failed (exit " + cr.ExitCode + "): " + (string.IsNullOrWhiteSpace(cr.StdErr) ? cr.StdOut : cr.StdErr));
            }, ct);
        }

        internal static string FormatJson(OsEssentialsReport report)
        {
            return JsonConvert.SerializeObject(report, Formatting.Indented);
        }

        internal static string FormatMarkdown(OsEssentialsReport report)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# Optimizer Universal — OS Essential Apps & Readiness Report");
            sb.AppendLine();
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Operating System:** {0} ({1})\n", report.PlatformFamily, report.OsVersion);
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Architecture / Init / Package Manager:** {0} | {1} | {2}\n", report.Architecture, report.InitSystem, report.PackageManager);
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Readiness Score:** {0}% ({1}/{2} installed, {3} critical missing)\n\n",
                report.ReadinessScore, report.InstalledCount, report.TotalEssentials, report.MissingCriticalCount);
            sb.AppendLine("| Status | Priority | App / Runtime | Category | Why Needed | Install Command |");
            sb.AppendLine("| --- | --- | --- | --- | --- | --- |");
            foreach (OsEssentialApp a in report.Apps)
            {
                sb.AppendFormat(CultureInfo.InvariantCulture, "| {0} | {1} | **{2}** | {3} | {4} | `{5}` |\n",
                    a.Installed ? "INSTALLED" : "MISSING",
                    a.Priority,
                    a.Name,
                    a.Category,
                    a.WhyNeeded,
                    string.IsNullOrEmpty(a.InstallCommand) ? "-" : a.InstallCommand);
            }
            return sb.ToString();
        }

        static bool ProbeSpecInstalled(PlatformFamily family, EssentialSpec spec, out string via)
        {
            via = "Not installed";

            // 1. Check PATH binaries
            if (spec.ProbeBinaries != null)
            {
                foreach (string bin in spec.ProbeBinaries)
                {
                    string found = FindExecutableInPath(bin);
                    if (!string.IsNullOrEmpty(found))
                    {
                        via = "PATH: " + found;
                        return true;
                    }
                }
            }

            // 2. Check well-known file/directory paths
            if (spec.ProbePaths != null)
            {
                foreach (string rawPath in spec.ProbePaths)
                {
                    string expanded = Environment.ExpandEnvironmentVariables(rawPath);
                    if (File.Exists(expanded) || Directory.Exists(expanded))
                    {
                        via = "Path: " + expanded;
                        return true;
                    }
                }
            }

            // 3. Windows Registry installed apps check (HKLM/HKCU Uninstall & Runtime keys)
            if (family == PlatformFamily.Windows && spec.RegistryDisplayHints != null && spec.RegistryDisplayHints.Length > 0)
            {
                string match = FindWindowsUninstallDisplayName(spec.RegistryDisplayHints);
                if (!string.IsNullOrEmpty(match))
                {
                    via = "Registry: " + match;
                    return true;
                }
            }

            return false;
        }

        static string FindExecutableInPath(string binaryName)
        {
            if (string.IsNullOrWhiteSpace(binaryName)) return null;
            string pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            char sep = PlatformManager.Current.PathSeparator;
            bool isWin = PlatformManager.IsWindows;
            string[] exts = isWin ? new[] { "", ".exe", ".cmd", ".bat", ".com" } : new[] { "" };

            foreach (string rawDir in pathEnv.Split(sep))
            {
                string dir = rawDir.Trim().Trim('"');
                if (string.IsNullOrEmpty(dir)) continue;
                try
                {
                    foreach (string ext in exts)
                    {
                        string candidate = Path.Combine(dir, binaryName + ext);
                        if (File.Exists(candidate)) return candidate;
                    }
                }
                catch { }
            }
            return null;
        }

        static string FindWindowsUninstallDisplayName(string[] hints)
        {
            string[] roots = new[]
            {
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
            };

            foreach (RegistryKey hive in new[] { Registry.LocalMachine, Registry.CurrentUser })
            {
                foreach (string root in roots)
                {
                    try
                    {
                        using (RegistryKey rk = hive.OpenSubKey(root, false))
                        {
                            if (rk == null) continue;
                            foreach (string sub in rk.GetSubKeyNames())
                            {
                                using (RegistryKey appKey = rk.OpenSubKey(sub, false))
                                {
                                    if (appKey == null) continue;
                                    string display = appKey.GetValue("DisplayName") as string;
                                    if (string.IsNullOrWhiteSpace(display)) continue;
                                    foreach (string h in hints)
                                    {
                                        if (display.IndexOf(h, StringComparison.OrdinalIgnoreCase) >= 0) return display;
                                    }
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            return null;
        }

        static string BuildInstallCommand(string pkgMgr, Dictionary<string, string> map)
        {
            if (map == null || map.Count == 0) return "Manual installation";
            string pkg;
            if (!map.TryGetValue(pkgMgr ?? string.Empty, out pkg))
            {
                if (!map.TryGetValue("default", out pkg))
                {
                    pkg = map.Values.FirstOrDefault();
                }
            }
            if (string.IsNullOrWhiteSpace(pkg)) return "Manual installation";

            switch ((pkgMgr ?? string.Empty).ToLowerInvariant())
            {
                case "winget": return "winget install --id " + pkg + " --exact --accept-package-agreements --accept-source-agreements";
                case "choco": return "choco install " + pkg + " -y";
                case "apt": return "sudo apt-get update && sudo apt-get install -y " + pkg;
                case "dnf": return "sudo dnf install -y " + pkg;
                case "pacman": return "sudo pacman -S --noconfirm " + pkg;
                case "zypper": return "sudo zypper --non-interactive install " + pkg;
                case "apk": return "sudo apk add --no-cache " + pkg;
                case "brew": return "brew install " + pkg;
                case "pkg": return "sudo pkg install -y " + pkg;
                case "pkg_add": return "doas pkg_add " + pkg;
                case "pkgin": return "sudo pkgin -y install " + pkg;
                case "pkgman": return "pkgman install -y " + pkg;
                case "flatpak": return "flatpak install -y flathub " + pkg;
                default: return pkg;
            }
        }

        static PlatformFamily ParseFamily(string name)
        {
            string n = (name ?? string.Empty).Trim().ToLowerInvariant();
            if (n.Contains("win")) return PlatformFamily.Windows;
            if (n.Contains("mac") || n.Contains("darwin") || n.Contains("osx")) return PlatformFamily.MacOS;
            if (n.Contains("freebsd")) return PlatformFamily.FreeBSD;
            if (n.Contains("openbsd")) return PlatformFamily.OpenBSD;
            if (n.Contains("netbsd")) return PlatformFamily.NetBSD;
            if (n.Contains("solaris") || n.Contains("sunos") || n.Contains("illumos")) return PlatformFamily.Solaris;
            if (n.Contains("aix")) return PlatformFamily.AIX;
            if (n.Contains("hpux") || n.Contains("hp-ux")) return PlatformFamily.HPUX;
            if (n.Contains("haiku") || n.Contains("beos")) return PlatformFamily.Haiku;
            if (n.Contains("qnx")) return PlatformFamily.QNX;
            if (n.Contains("android") || n.Contains("termux")) return PlatformFamily.Android;
            if (n.Contains("ios")) return PlatformFamily.iOS;
            if (n.Contains("dos") || n.Contains("freedos")) return PlatformFamily.DOS;
            if (n.Contains("os2") || n.Contains("os/2")) return PlatformFamily.OS2;
            if (n.Contains("amiga")) return PlatformFamily.AmigaOS;
            if (n.Contains("zos") || n.Contains("z/os")) return PlatformFamily.ZOS;
            if (n.Contains("wasi") || n.Contains("wasm")) return PlatformFamily.WASI;
            if (n.Contains("linux") || n.Contains("ubuntu") || n.Contains("debian") || n.Contains("fedora") || n.Contains("arch") || n.Contains("alpine"))
                return PlatformFamily.Linux;
            return PlatformFamily.GenericPosix;
        }

        static string DefaultPackageManagerFor(PlatformFamily family)
        {
            switch (family)
            {
                case PlatformFamily.Windows: return "winget";
                case PlatformFamily.Linux: return "apt";
                case PlatformFamily.MacOS: return "brew";
                case PlatformFamily.FreeBSD: return "pkg";
                case PlatformFamily.OpenBSD: return "pkg_add";
                case PlatformFamily.NetBSD: return "pkgin";
                case PlatformFamily.Haiku: return "pkgman";
                case PlatformFamily.Android: return "pkg";
                case PlatformFamily.Solaris: return "pkg";
                default: return "manual";
            }
        }

        static PlatformInfo BuildSyntheticPlatform(PlatformFamily family)
        {
            return new PlatformInfo
            {
                Family = family,
                OsVersion = family + " (Profile)",
                Architecture = "multi-arch",
                InitSystem = family == PlatformFamily.Windows ? "SCM" : (family == PlatformFamily.MacOS ? "launchd" : (family == PlatformFamily.Linux ? "systemd" : "rc")),
                PackageManager = DefaultPackageManagerFor(family)
            };
        }

        static List<EssentialSpec> GetSpecsForFamily(PlatformFamily family)
        {
            if (family == PlatformFamily.Windows) return BuildWindowsSpecs();
            if (family == PlatformFamily.MacOS) return BuildMacOsSpecs();
            if (family == PlatformFamily.FreeBSD || family == PlatformFamily.OpenBSD || family == PlatformFamily.NetBSD) return BuildBsdSpecs();
            if (family == PlatformFamily.Linux) return BuildLinuxSpecs();
            if (family == PlatformFamily.Android) return BuildAndroidSpecs();
            if (family == PlatformFamily.Haiku) return BuildHaikuSpecs();
            if (family == PlatformFamily.DOS || family == PlatformFamily.OS2 || family == PlatformFamily.AmigaOS || family == PlatformFamily.WASI) return BuildLegacyBareSpecs(family);
            return BuildGenericPosixSpecs();
        }

        static List<EssentialSpec> BuildWindowsSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "WIN_VCREDIST", Name = "Microsoft Visual C++ 2015-2022 Redistributable (x64)", Category = "Runtimes & Drivers",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Required by native apps, games, GPU utilities, and system tools to prevent missing VCRUNTIME140.dll / MSVCP140.dll crashes.",
                    ProbePaths = new[] { @"%SystemRoot%\System32\vcruntime140.dll", @"%SystemRoot%\System32\msvcp140.dll" },
                    RegistryDisplayHints = new[] { "Visual C++ 2015-2022", "Visual C++ 2022" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.VCRedist.2015+.x64" }, { "choco", "vcredist140" } },
                    FallbackUrl = "https://aka.ms/vs/17/release/vc_redist.x64.exe"
                },
                new EssentialSpec {
                    Id = "WIN_DOTNET_DESKTOP", Name = ".NET Desktop Runtime (8/9 LTS)", Category = "Runtimes & Drivers",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Enables modern Windows desktop tools, PowerToys, Dev utilities, and native high-DPI apps.",
                    ProbeBinaries = new[] { "dotnet" },
                    RegistryDisplayHints = new[] { "Microsoft Windows Desktop Runtime", ".NET Runtime" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.DotNet.DesktopRuntime.8" }, { "choco", "dotnet-8.0-desktopruntime" } },
                    FallbackUrl = "https://dotnet.microsoft.com/download"
                },
                new EssentialSpec {
                    Id = "WIN_WEBVIEW2", Name = "Microsoft Edge WebView2 Runtime", Category = "Runtimes & Drivers",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Core HTML/UI rendering engine required by Windows widgets, Office, and modern desktop applications.",
                    ProbePaths = new[] { @"%ProgramFiles(x86)%\Microsoft\EdgeWebView\Application" },
                    RegistryDisplayHints = new[] { "Edge WebView2 Runtime" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.EdgeWebView2Runtime" }, { "choco", "webview2-runtime" } },
                    FallbackUrl = "https://developer.microsoft.com/microsoft-edge/webview2/"
                },
                new EssentialSpec {
                    Id = "WIN_WINGET", Name = "Windows Package Manager (winget)", Category = "Package Management",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Official CLI package manager for automated software updates, dependency resolution, and security patching.",
                    ProbeBinaries = new[] { "winget" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.AppInstaller" }, { "choco", "winget-cli" } },
                    FallbackUrl = "https://aka.ms/getwinget"
                },
                new EssentialSpec {
                    Id = "WIN_POWERSHELL7", Name = "PowerShell 7 (pwsh)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Modern cross-platform shell with faster execution, TLS 1.3 support, and reliable automation scripts.",
                    ProbeBinaries = new[] { "pwsh" },
                    RegistryDisplayHints = new[] { "PowerShell 7" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.PowerShell" }, { "choco", "powershell-core" } },
                    FallbackUrl = "https://github.com/PowerShell/PowerShell"
                },
                new EssentialSpec {
                    Id = "WIN_TERMINAL", Name = "Windows Terminal", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "GPU-accelerated tabbed terminal supporting UTF-8, ANSI TUI, SSH, PowerShell, and WSL.",
                    ProbeBinaries = new[] { "wt" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.WindowsTerminal" }, { "choco", "microsoft-windows-terminal" } },
                    FallbackUrl = "https://github.com/microsoft/terminal"
                },
                new EssentialSpec {
                    Id = "WIN_7ZIP", Name = "7-Zip", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Fast, secure, open-source archiver for .7z, .zip, .tar.gz, .xz, and recovery backups.",
                    ProbeBinaries = new[] { "7z" },
                    ProbePaths = new[] { @"%ProgramFiles%\7-Zip\7z.exe" },
                    RegistryDisplayHints = new[] { "7-Zip" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "7zip.7zip" }, { "choco", "7zip" } },
                    FallbackUrl = "https://www.7-zip.org/"
                },
                new EssentialSpec {
                    Id = "WIN_OPENSSH", Name = "OpenSSH Client", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Enables secure encrypted SSH administration and Optimizer Remote Fleet orchestration.",
                    ProbeBinaries = new[] { "ssh" },
                    ProbePaths = new[] { @"%SystemRoot%\System32\OpenSSH\ssh.exe" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.OpenSSH.Beta" }, { "choco", "openssh" } },
                    FallbackUrl = "https://github.com/PowerShell/Win32-OpenSSH"
                },
                new EssentialSpec {
                    Id = "WIN_SYSINTERNALS", Name = "Microsoft Sysinternals Suite (Process Explorer / Autoruns)", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Optional,
                    WhyNeeded = "Deep kernel handle, DLL, startup, and performance troubleshooting utilities.",
                    ProbeBinaries = new[] { "procexp", "procexp64", "autorunsc" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Microsoft.Sysinternals.Suite" }, { "choco", "sysinternals" } },
                    FallbackUrl = "https://learn.microsoft.com/sysinternals/"
                },
                new EssentialSpec {
                    Id = "WIN_GIT", Name = "Git for Windows", Category = "System & Maintenance",
                    Priority = EssentialPriority.Optional,
                    WhyNeeded = "Version control, POSIX utility toolkit, and configuration backup automation.",
                    ProbeBinaries = new[] { "git" },
                    RegistryDisplayHints = new[] { "Git version" },
                    PkgByManager = new Dictionary<string, string> { { "winget", "Git.Git" }, { "choco", "git" } },
                    FallbackUrl = "https://git-scm.com/"
                }
            };
        }

        static List<EssentialSpec> BuildLinuxSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "LNX_CACERTS", Name = "CA Certificates & OpenSSL", Category = "Security & TLS",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Essential root certificate trust store required for HTTPS, TLS 1.3, git, curl, and package verification.",
                    ProbeBinaries = new[] { "openssl" },
                    ProbePaths = new[] { "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "ca-certificates openssl" }, { "dnf", "ca-certificates openssl" }, { "pacman", "ca-certificates openssl" }, { "apk", "ca-certificates openssl" }, { "zypper", "ca-certificates openssl" } }
                },
                new EssentialSpec {
                    Id = "LNX_CURL", Name = "cURL & GNU Tar/Gzip/XZ", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Baseline network transfer, API diagnostics, and archive extraction utilities.",
                    ProbeBinaries = new[] { "curl" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "curl tar xz-utils" }, { "dnf", "curl tar xz" }, { "pacman", "curl tar xz" }, { "apk", "curl tar xz" }, { "zypper", "curl tar xz" } }
                },
                new EssentialSpec {
                    Id = "LNX_NTP", Name = "Chrony / systemd-timesyncd (NTP)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Keeps system clock accurate to prevent TLS certificate validation errors and log drift.",
                    ProbeBinaries = new[] { "chronyc", "timedatectl", "ntpd" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "chrony" }, { "dnf", "chrony" }, { "pacman", "chrony" }, { "apk", "chrony" }, { "zypper", "chrony" } }
                },
                new EssentialSpec {
                    Id = "LNX_NETTOOLS", Name = "iproute2 / DNS Utilities (dig/ss)", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Required for socket inspection, port conflict detection, routing, and DNS latency troubleshooting.",
                    ProbeBinaries = new[] { "ss", "ip", "dig" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "iproute2 dnsutils" }, { "dnf", "iproute bind-utils" }, { "pacman", "iproute2 bind" }, { "apk", "iproute2 bind-tools" }, { "zypper", "iproute2 bind-utils" } }
                },
                new EssentialSpec {
                    Id = "LNX_LSOF", Name = "lsof & psmisc (File Lock & Process Tools)", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Detects open file locks, hung sockets, and process file descriptors.",
                    ProbeBinaries = new[] { "lsof", "fuser" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "lsof psmisc" }, { "dnf", "lsof psmisc" }, { "pacman", "lsof psmisc" }, { "apk", "lsof psmisc" }, { "zypper", "lsof psmisc" } }
                },
                new EssentialSpec {
                    Id = "LNX_FIREWALL", Name = "UFW / nftables / firewalld", Category = "Security & TLS",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Host firewall protection to restrict unauthorized inbound network services.",
                    ProbeBinaries = new[] { "ufw", "nft", "firewall-cmd" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "ufw nftables" }, { "dnf", "firewalld nftables" }, { "pacman", "ufw nftables" }, { "apk", "nftables" }, { "zypper", "firewalld" } }
                },
                new EssentialSpec {
                    Id = "LNX_MONITOR", Name = "htop & smartmontools (Health Monitoring)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Real-time CPU/RAM/I/O inspection and SMART disk failure prediction.",
                    ProbeBinaries = new[] { "htop", "smartctl" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "htop smartmontools" }, { "dnf", "htop smartmontools" }, { "pacman", "htop smartmontools" }, { "apk", "htop smartmontools" }, { "zypper", "htop smartmontools" } }
                },
                new EssentialSpec {
                    Id = "LNX_OPENSSH", Name = "OpenSSH Client", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Secure remote access and Optimizer Multi-Node Fleet orchestration.",
                    ProbeBinaries = new[] { "ssh" },
                    PkgByManager = new Dictionary<string, string> { { "apt", "openssh-client" }, { "dnf", "openssh-clients" }, { "pacman", "openssh" }, { "apk", "openssh-client" }, { "zypper", "openssh" } }
                }
            };
        }

        static List<EssentialSpec> BuildMacOsSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "MAC_CLT", Name = "Xcode Command Line Tools", Category = "Runtimes & Drivers",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Provides clang, git, POSIX headers, and system developer utilities required by Homebrew and native tools.",
                    ProbePaths = new[] { "/Library/Developer/CommandLineTools" },
                    PkgByManager = new Dictionary<string, string> { { "default", "xcode-select --install" } }
                },
                new EssentialSpec {
                    Id = "MAC_BREW", Name = "Homebrew Package Manager", Category = "Package Management",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Standard package manager for macOS security tools, CLI utilities, and automated updates.",
                    ProbeBinaries = new[] { "brew" },
                    PkgByManager = new Dictionary<string, string> { { "default", "/bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"" } }
                },
                new EssentialSpec {
                    Id = "MAC_OPENSSL", Name = "OpenSSL 3 & CA Certificates", Category = "Security & TLS",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Modern TLS 1.3 crypto library and updated CA trust bundle.",
                    ProbeBinaries = new[] { "openssl" },
                    PkgByManager = new Dictionary<string, string> { { "brew", "openssl@3 ca-certificates" } }
                },
                new EssentialSpec {
                    Id = "MAC_MONITOR", Name = "htop & smartmontools", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Real-time resource profiler and NVMe/SSD SMART health monitoring.",
                    ProbeBinaries = new[] { "htop", "smartctl" },
                    PkgByManager = new Dictionary<string, string> { { "brew", "htop smartmontools" } }
                },
                new EssentialSpec {
                    Id = "MAC_CURL_JQ", Name = "cURL, jq & 7-Zip", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Diagnostics, JSON inspection, and high-compression archive management.",
                    ProbeBinaries = new[] { "curl", "jq" },
                    PkgByManager = new Dictionary<string, string> { { "brew", "curl jq sevenzip" } }
                }
            };
        }

        static List<EssentialSpec> BuildBsdSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "BSD_CACERTS", Name = "CA Root NSS & OpenSSL", Category = "Security & TLS",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Trusted root certificates required for HTTPS, pkg verification, and TLS tools.",
                    ProbeBinaries = new[] { "openssl" },
                    PkgByManager = new Dictionary<string, string> { { "pkg", "ca_root_nss openssl" }, { "pkg_add", "curl" }, { "pkgin", "mozilla-rootcerts openssl" } }
                },
                new EssentialSpec {
                    Id = "BSD_CURL_LSOF", Name = "cURL, lsof & htop", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Network troubleshooting, file lock analysis, and process monitoring.",
                    ProbeBinaries = new[] { "curl", "htop" },
                    PkgByManager = new Dictionary<string, string> { { "pkg", "curl lsof htop" }, { "pkg_add", "curl htop" }, { "pkgin", "curl htop" } }
                },
                new EssentialSpec {
                    Id = "BSD_SMART", Name = "smartmontools & git", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Disk SMART health diagnostics and configuration version control.",
                    ProbeBinaries = new[] { "smartctl", "git" },
                    PkgByManager = new Dictionary<string, string> { { "pkg", "smartmontools git" }, { "pkg_add", "smartmontools git" }, { "pkgin", "smartmontools git" } }
                }
            };
        }

        static List<EssentialSpec> BuildAndroidSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "AND_CORE", Name = "Termux Core Tools (openssl, curl, openssh)", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Baseline TLS, HTTP, and SSH tooling for Android/Termux administration.",
                    ProbeBinaries = new[] { "curl", "ssh" },
                    PkgByManager = new Dictionary<string, string> { { "pkg", "openssl curl openssh" } }
                },
                new EssentialSpec {
                    Id = "AND_PROC", Name = "procps, htop & dnsutils", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Process telemetry, memory pressure inspection, and DNS diagnostics.",
                    ProbeBinaries = new[] { "htop", "dig" },
                    PkgByManager = new Dictionary<string, string> { { "pkg", "procps htop dnsutils" } }
                }
            };
        }

        static List<EssentialSpec> BuildHaikuSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "HK_NET", Name = "cURL, OpenSSL & OpenSSH", Category = "Security & TLS",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "TLS connectivity, package updates, and secure remote management on Haiku.",
                    ProbeBinaries = new[] { "curl", "openssl", "ssh" },
                    PkgByManager = new Dictionary<string, string> { { "pkgman", "curl openssl openssh" } }
                },
                new EssentialSpec {
                    Id = "HK_TOOLS", Name = "htop, git & 7zip", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "System monitoring, archiving, and configuration backup tools.",
                    ProbeBinaries = new[] { "htop", "git" },
                    PkgByManager = new Dictionary<string, string> { { "pkgman", "htop git p7zip" } }
                }
            };
        }

        static List<EssentialSpec> BuildLegacyBareSpecs(PlatformFamily family)
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "BARE_CORE", Name = "Optimizer Universal Bare ISO C99 Core (optimizer-uni-bare)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Zero-dependency ISO C99 diagnostic & repair binary tailored for " + family + " without POSIX/Win32 runtime requirements.",
                    PkgByManager = new Dictionary<string, string> { { "default", "make bare (in universal/)" } }
                },
                new EssentialSpec {
                    Id = "BARE_FS_CHECK", Name = "Native Filesystem & Disk Integrity Utility (CHKDSK / fsck)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Ensures volume allocation table and filesystem consistency on " + family + ".",
                    ProbeBinaries = new[] { "chkdsk", "fsck" },
                    PkgByManager = new Dictionary<string, string> { { "default", "Built-in OS system utility" } }
                },
                new EssentialSpec {
                    Id = "BARE_ARCHIVER", Name = "Lightweight Archiver (gzip / zip / lha)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "Enables compact configuration backups and rollback snapshots.",
                    ProbeBinaries = new[] { "gzip", "zip" },
                    PkgByManager = new Dictionary<string, string> { { "default", "Install platform native archive utility" } }
                }
            };
        }

        static List<EssentialSpec> BuildGenericPosixSpecs()
        {
            return new List<EssentialSpec>
            {
                new EssentialSpec {
                    Id = "POS_TLS", Name = "OpenSSL & Root CA Certificates", Category = "Security & TLS",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Required for encrypted HTTPS/TLS communication and package verification.",
                    ProbeBinaries = new[] { "openssl" },
                    PkgByManager = new Dictionary<string, string> { { "default", "Install openssl and ca-certificates via OS package manager" } }
                },
                new EssentialSpec {
                    Id = "POS_NET", Name = "cURL, OpenSSH & DNS Tools (dig/nslookup)", Category = "Network & Diagnostics",
                    Priority = EssentialPriority.Critical,
                    WhyNeeded = "Core network diagnostics, remote fleet access, and DNS resolution verification.",
                    ProbeBinaries = new[] { "curl", "ssh" },
                    PkgByManager = new Dictionary<string, string> { { "default", "Install curl, openssh, and bind-utils via OS package manager" } }
                },
                new EssentialSpec {
                    Id = "POS_SYS", Name = "lsof, NTP Client & Archivers (tar/gzip/xz)", Category = "System & Maintenance",
                    Priority = EssentialPriority.Recommended,
                    WhyNeeded = "File handle diagnostics, accurate clock synchronization, and atomic backups.",
                    ProbeBinaries = new[] { "tar", "lsof" },
                    PkgByManager = new Dictionary<string, string> { { "default", "Install lsof, chrony/ntp, tar, xz via OS package manager" } }
                }
            };
        }
    }
}
