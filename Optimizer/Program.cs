using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

namespace Optimizer {
    static class Program {
        /// <summary>
        /// Version properties. Do NOT leave them empty
        /// </summary>
        internal readonly static float Major = 19;
        internal readonly static float Minor = 0;
        internal readonly static bool EXPERIMENTAL_BUILD = false;

        internal static string GetCurrentVersionTostring()
        {
            return $"{Major.ToString(CultureInfo.InvariantCulture)}.{Minor.ToString(CultureInfo.InvariantCulture)}";
        }

        internal static float GetCurrentVersionToFloat()
        {
            return float.Parse(GetCurrentVersionTostring(), CultureInfo.InvariantCulture);
        }

        internal static bool SILENT_MODE = false;
        internal static int DPI_PREFERENCE;

        // Enables the corresponding Windows tab for Windows Server machines,
        // as well as the Advanced tweaks tab
        internal static bool UNSAFE_MODE = false;

        const string _jsonAssembly = @"Optimizer.Newtonsoft.Json.dll";

        internal static MainForm _MainForm;

        static string _adminMissingMessage = "Optimizer needs to be run as administrator!\nApp will now close...";
        static string _unsupportedMessage = "Optimizer works with Windows 7 and higher!\nApp will now close...";

        static string _confInvalidVersionMsg = "Windows version does not match!";
        static string _confInvalidFormatMsg = "Config file is in invalid format!";
        static string _confNotFoundMsg = "Config file does not exist!";
        static string _argInvalidMsg = "Invalid argument! Example: Optimizer.exe /config=win10.json";
        static string _alreadyRunningMsg = "Optimizer is already running in the background!";

        const string MUTEX_GUID = @"{DEADMOON-0EFC7B8A-D1FC-467F-B4B1-0117C643FE19-OPTIMIZER}";
        internal static Mutex MUTEX;
        static bool _notRunning;

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [STAThread]
        static void Main(string[] switches)
        {
            AppDomain.CurrentDomain.UnhandledException += CurrentDomain_UnhandledException;
            AppDomain.CurrentDomain.AssemblyResolve += CurrentDomain_AssemblyResolve;
            EmbeddedAssembly.Load(_jsonAssembly, _jsonAssembly.Replace("Optimizer.", string.Empty));

            DPI_PREFERENCE = Convert.ToInt32(Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\ThemeManager", "LastLoadedDPI", "96") ?? "96", CultureInfo.InvariantCulture);
            if (DPI_PREFERENCE <= 0)
            {
                DPI_PREFERENCE = 96;
            }

            if (Environment.OSVersion.Version.Major >= 6) SetProcessDPIAware();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // Elevate before acquiring the single-instance mutex so child process never races with parent
            if (!Utilities.IsAdmin())
            {
                try
                {
                    string file = Process.GetCurrentProcess().MainModule.FileName;
                    ProcessStartInfo p = new ProcessStartInfo(file);
                    p.Verb = "runas";
                    p.Arguments = string.Join(" ", switches.Select(s => s.Contains(" ") ? "\"" + s + "\"" : s));
                    Process.Start(p);
                }
                catch (Win32Exception)
                {
                    // User cancelled UAC prompt
                }
                Environment.Exit(0);
                return;
            }

            // single-instance mechanism
            MUTEX = new Mutex(true, MUTEX_GUID, out _notRunning);

            if (!_notRunning)
            {
                FluentMessageBox.Show(_alreadyRunningMsg, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                Environment.Exit(0);
                return;
            }

            if (!Utilities.IsCompatible())
            {
                HelperForm f = new HelperForm(null, MessageType.Error, _unsupportedMessage);
                f.ShowDialog();
                Environment.Exit(0);
                return;
            }

            CoreHelper.Deploy();
            SelfHealingEngine.Initialize();

            if (switches.Length >= 1)
            {
                string rawFirst = switches[0].Trim();
                string arg = rawFirst.ToLowerInvariant();
                DiagnosticScanOptions scanOpts = ParseScanOptions(switches);

                if (arg == "/info" || arg == "--info")
                {
                    SILENT_MODE = true;
                    PlatformInfo p = PlatformManager.Current;
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(p, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/capabilities" || arg == "--capabilities")
                {
                    SILENT_MODE = true;
                    PlatformInfo p = PlatformManager.Current;
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(new
                    {
                        Family = p.Family.ToString(),
                        Capabilities = p.Capabilities.ToString()
                    }, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(0);
                    return;
                }

                // UNSAFE mode switch (allows running on Windows Server 2008+)
                if (arg == "/unsafe" || arg == "--unsafe")
                {
                    UNSAFE_MODE = true;
                    StartMainForm();
                    return;
                }

                if (arg == "/repair" || arg == "--repair")
                {
                    Utilities.Repair(true);
                    return;
                }

                if (arg == "/diagnose" || arg == "--diagnose" || arg.StartsWith("/diagnose=") || arg.StartsWith("--diagnose="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = rawFirst.IndexOf('=');
                    string outputPath = eq > 0
                        ? rawFirst.Substring(eq + 1).Trim('"')
                        : Path.Combine(CoreHelper.CoreFolder, "DiagnosticReport." + DateTime.Now.ToString("yyyyMMddTHHmm", CultureInfo.InvariantCulture) + ".json");
                    DiagnosticReport report = FaultDetectionEngine.ScanAll(null, default(CancellationToken), scanOpts);
                    FaultDetectionEngine.ExportReport(report, outputPath);
                    Environment.Exit(report.CriticalCount > 0 ? 2 : 0);
                    return;
                }

                if (arg == "/metrics" || arg == "--metrics")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    DiagnosticReport report = FaultDetectionEngine.ScanAll(null, default(CancellationToken), scanOpts);
                    Console.Write(FaultDetectionEngine.FormatPrometheusMetrics(report));
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/watch" || arg == "--watch")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int intervalSec = ParseIntSwitch(switches, "interval", 30);
                    int maxCycles = ParseIntSwitch(switches, "cycles", 0);
                    int threshold = ParseIntSwitch(switches, "threshold", 85);
                    bool autoFix = switches.Any(s => string.Equals(s.Trim(), "--autofix", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/autofix", StringComparison.OrdinalIgnoreCase));
                    DiagnosticReport prev = null;
                    int cycle = 0;
                    while (true)
                    {
                        cycle++;
                        DiagnosticReport curr = FaultDetectionEngine.ScanAll(null, default(CancellationToken), scanOpts);
                        int fixedCount = 0;
                        if (autoFix && (curr.HealthScore < threshold || curr.CriticalCount > 0))
                        {
                            fixedCount = FaultDetectionEngine.AutoFixAllSafeAsync(curr.Findings, null, default(CancellationToken), scanOpts.DryRun).GetAwaiter().GetResult();
                            curr = FaultDetectionEngine.BuildReport(curr.Findings, curr.ScanDurationMs);
                        }
                        DiagnosticReportDiff diff = prev != null ? FaultDetectionEngine.CompareReports(prev, curr) : new DiagnosticReportDiff();
                        Console.WriteLine(string.Format(CultureInfo.InvariantCulture,
                            "[Watch #{0}] Score: {1}/100 ({2:+#;-#;0}) | Crit: {3} Warn: {4} | New: {5} Resolved: {6} | AutoFixed: {7} | {8} ms",
                            cycle, curr.HealthScore, diff.ScoreDelta, curr.CriticalCount, curr.WarningCount,
                            diff.NewFindings.Count, diff.ResolvedFindings.Count, fixedCount, curr.ScanDurationMs));
                        prev = curr;
                        if (maxCycles > 0 && cycle >= maxCycles) break;
                        Thread.Sleep(Math.Max(1, intervalSec) * 1000);
                    }
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/serve" || arg == "--serve")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    string host = ParseStringSwitch(switches, "host", "127.0.0.1");
                    int port = ParseIntSwitch(switches, "port", 8787);
                    string token = ParseStringSwitch(switches, "token", null);
                    string tlsCert = ParseStringSwitch(switches, "tls-cert", null);
                    string tlsPass = ParseStringSwitch(switches, "tls-pass", null);
                    bool requireAuth = !string.IsNullOrEmpty(token)
                        || switches.Any(s => string.Equals(s.Trim(), "--auth", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/auth", StringComparison.OrdinalIgnoreCase));
                    using (EmbeddedDashboardServer srv = new EmbeddedDashboardServer())
                    {
                        srv.RunBlocking(host, port, token, requireAuth, tlsCert, tlsPass);
                    }
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/selftest" || arg == "--selftest")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    SelfTestReport st = SelfTestSuite.RunAll();
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(st, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(st.Failed == 0 ? 0 : 1);
                    return;
                }

                if (arg == "/dns-benchmark" || arg == "--dns-benchmark")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    DnsBenchmarkReport bench = DnsBenchmarkHelper.RunBenchmarkAsync().GetAwaiter().GetResult();
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(bench, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(0);
                    return;
                }

                if (arg.StartsWith("/profile=", StringComparison.OrdinalIgnoreCase) || arg.StartsWith("--profile=", StringComparison.OrdinalIgnoreCase))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = rawFirst.IndexOf('=');
                    string prof = rawFirst.Substring(eq + 1).Trim('"');
                    ProfileApplyResult pr = SystemProfilesManager.ApplyProfile(SystemProfilesManager.ParseProfile(prof), scanOpts.DryRun);
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(pr, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(pr.Succeeded ? 0 : 1);
                    return;
                }

                if (arg == "/discover-fleet" || arg == "--discover-fleet")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int port = ParseIntSwitch(switches, "port", 8787);
                    var found = FleetOrchestrator.DiscoverLanAgentsAsync(port).GetAwaiter().GetResult();
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(new { port = port, discovered = found, count = found.Count }, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/check-updates" || arg == "--check-updates")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    AppUpdatesReport up = OsEssentialsAdvisor.CheckInstalledAppUpdatesAsync().GetAwaiter().GetResult();
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(up, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/schedule-maintenance" || arg == "--schedule-maintenance")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    bool remove = switches.Any(s => string.Equals(s.Trim(), "--remove", StringComparison.OrdinalIgnoreCase));
                    FixOutcome o = remove
                        ? MaintenanceScheduler.RemoveMaintenanceSchedule()
                        : MaintenanceScheduler.ScheduleWeeklyMaintenance("SUN", "03:00", scanOpts.DryRun);
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(o, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(o.Succeeded ? 0 : 1);
                    return;
                }

                if (arg == "/fleet" || arg == "--fleet")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    string nodesCsv = ParseStringSwitch(switches, "nodes", string.Empty);
                    string sshCsv = ParseStringSwitch(switches, "ssh", string.Empty);
                    string action = ParseStringSwitch(switches, "action", "scan");
                    string token = ParseStringSwitch(switches, "token", null);
                    bool asJson = switches.Any(s => string.Equals(s.Trim(), "--json", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/json", StringComparison.OrdinalIgnoreCase));
                    string[] httpNodes = nodesCsv.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                    string[] sshNodes = sshCsv.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                    FleetReport frep = FleetOrchestrator.ScanFleetAsync(httpNodes, sshNodes, action, token, scanOpts.FastMode, scanOpts.DryRun, default(CancellationToken)).GetAwaiter().GetResult();
                    Console.WriteLine(asJson ? FleetOrchestrator.FormatJson(frep) : FleetOrchestrator.FormatMarkdown(frep));
                    Environment.Exit((frep.ReachableCount == 0 || frep.TotalCritical > 0) ? 2 : 0);
                    return;
                }

                if (arg == "/autodetect-apps" || arg == "--autodetect-apps")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    AutoDetectAppsResult ad = OsEssentialsAdvisor.AutoDetectNeededApps();
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(ad, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(ad.NeededFeedCount > 0 || ad.MissingSystemRuntimeCount > 0 ? 2 : 0);
                    return;
                }

                if (arg == "/essentials" || arg == "--essentials")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    string targetOs = ParseStringSwitch(switches, "os", "auto");
                    string exportPath = ParseStringSwitch(switches, "export", null);
                    bool asJson = switches.Any(s => string.Equals(s.Trim(), "--json", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/json", StringComparison.OrdinalIgnoreCase));
                    OsEssentialsReport ess = OsEssentialsAdvisor.AnalyzeOsFamily(targetOs);
                    string output = asJson ? OsEssentialsAdvisor.FormatJson(ess) : OsEssentialsAdvisor.FormatMarkdown(ess);
                    if (!string.IsNullOrWhiteSpace(exportPath))
                    {
                        RollbackManager.WriteFileAtomically(exportPath, new System.Text.UTF8Encoding(false).GetBytes(output));
                    }
                    Console.WriteLine(output);
                    Environment.Exit(ess.MissingCriticalCount > 0 ? 2 : 0);
                    return;
                }

                if (arg == "/definitive-repair" || arg == "--definitive-repair" || arg == "/definitive" || arg == "--definitive")
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    string exportPath = ParseStringSwitch(switches, "export", null);
                    DefinitiveRepairResult res = FaultDetectionEngine.DefinitiveRepairAsync(
                        includeModerate: true,
                        dryRun: scanOpts.DryRun,
                        fastMode: scanOpts.FastMode,
                        progress: null,
                        cancellationToken: default(CancellationToken)).GetAwaiter().GetResult();
                    if (!string.IsNullOrWhiteSpace(exportPath) && res.FinalReport != null)
                    {
                        FaultDetectionEngine.ExportReport(res.FinalReport, exportPath);
                    }
                    Console.WriteLine(Newtonsoft.Json.JsonConvert.SerializeObject(res, Newtonsoft.Json.Formatting.Indented));
                    Environment.Exit(res.RemainingFaultCount > 0 && res.FinalReport != null && res.FinalReport.CriticalCount > 0 ? 2 : 0);
                    return;
                }

                if (arg == "/autofix" || arg == "--autofix" || arg.StartsWith("/autofix=") || arg.StartsWith("--autofix="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = rawFirst.IndexOf('=');
                    string outputPath = eq > 0
                        ? rawFirst.Substring(eq + 1).Trim('"')
                        : Path.Combine(CoreHelper.CoreFolder, "AutoFixReport." + DateTime.Now.ToString("yyyyMMddTHHmm", CultureInfo.InvariantCulture) + ".json");
                    DiagnosticReport report = FaultDetectionEngine.ScanAll(null, default(CancellationToken), scanOpts);
                    FaultDetectionEngine.AutoFixAllSafeAsync(report.Findings, null, default(CancellationToken), scanOpts.DryRun).GetAwaiter().GetResult();
                    DiagnosticReport updated = FaultDetectionEngine.BuildReport(report.Findings, report.ScanDurationMs);
                    updated.FastMode = scanOpts.FastMode;
                    updated.DryRun = scanOpts.DryRun;
                    updated.WorkerCount = report.WorkerCount;
                    updated.ProbeTimings = report.ProbeTimings;
                    FaultDetectionEngine.ExportReport(updated, outputPath);
                    Environment.Exit(0);
                    return;
                }

                if (arg.StartsWith("/apply=") || arg.StartsWith("--apply=") || arg.StartsWith("--universal-config=") || arg.StartsWith("/universal-config="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = rawFirst.IndexOf('=');
                    string templatePath = rawFirst.Substring(eq + 1).Trim('"');
                    bool ok = UniversalConfigRunner.ApplyFile(templatePath, scanOpts.DryRun);
                    Environment.Exit(ok ? 0 : 1);
                    return;
                }

                if (arg == "/disablehpet")
                {
                    Utilities.DisableHPET();
                    Environment.Exit(0);
                    return;
                }
                if (arg == "/enablehpet")
                {
                    Utilities.EnableHPET();
                    Environment.Exit(0);
                    return;
                }

                // [!!!] unlock all cores instruction 
                if (arg == "/unlockcores")
                {
                    Utilities.UnlockAllCores();
                    Environment.Exit(0);
                    return;
                }

                if (arg.StartsWith("/svchostsplit="))
                {
                    string x = arg.Replace("/svchostsplit=", string.Empty);
                    bool isValid = !x.Any(c => !char.IsDigit(c));
                    if (isValid && int.TryParse(x, out int result)) Utilities.DisableSvcHostProcessSplitting(result);
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/resetsvchostsplit")
                {
                    Utilities.EnableSvcHostProcessSplitting();
                    Environment.Exit(0);
                    return;
                }

                if (arg == "/version")
                {
                    if (!EXPERIMENTAL_BUILD) FluentMessageBox.Show($"Optimizer: {GetCurrentVersionTostring()}\n\nCoded by: deadmoon © ∞\n\nhttps://github.com/hellzerg/optimizer", "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    else FluentMessageBox.Show("Optimizer: EXPERIMENTAL BUILD. PLEASE DELETE AFTER TESTING.\n\nCoded by: deadmoon © ∞\n\nhttps://github.com/hellzerg/optimizer", "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);

                    Environment.Exit(0);
                    return;
                }
                // instruct to restart in safe-mode
                if (arg == "/restart=safemode")
                {
                    RestartInSafeMode();
                }

                // instruct to restart normally
                if (arg == "/restart=normal")
                {
                    RestartInNormalMode();
                }

                // other options for disabling specific tools
                if (arg.StartsWith("/disable="))
                {
                    string x = arg.Replace("/disable=", string.Empty);
                    string[] opts = x.Split(',');

                    bool? o1, o2, o3, o4, o5, o6, o7, o8;
                    if (opts.Contains(Constants.INDICIUM_TOOL)) o1 = true; else o1 = null;
                    if (opts.Contains(Constants.UWP_TOOL)) o2 = true; else o2 = null;
                    if (opts.Contains(Constants.APPS_TOOL)) o3 = true; else o3 = null;
                    if (opts.Contains(Constants.HOSTS_EDITOR)) o4 = true; else o4 = null;
                    if (opts.Contains(Constants.STARTUP_TOOL)) o5 = true; else o5 = null;
                    if (opts.Contains(Constants.CLEANER_TOOL)) o6 = true; else o6 = null;
                    if (opts.Contains(Constants.INTEGRATOR_TOOL)) o7 = true; else o7 = null;
                    if (opts.Contains(Constants.PINGER_TOOL)) o8 = true; else o8 = null;

                    StartMainForm(new bool?[] { o1, o2, o3, o4, o5, o6, o7, o8 });
                    return;
                }

                if (arg.StartsWith("/config="))
                {
                    UNSAFE_MODE = true;
                    string fileName = rawFirst.Substring("/config=".Length).Trim('"');

                    if (!File.Exists(fileName))
                    {
                        FluentMessageBox.Show(_confNotFoundMsg, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Environment.Exit(0);
                        return;
                    }

                    SilentOps.GetSilentConfig(fileName);

                    if (SilentOps.CurrentSilentConfig == null)
                    {
                        FluentMessageBox.Show(_confInvalidFormatMsg, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Environment.Exit(0);
                        return;
                    }
                    if (!SilentOps.ProcessWindowsVersionCompatibility())
                    {
                        FluentMessageBox.Show(_confInvalidVersionMsg, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        Environment.Exit(0);
                        return;
                    }
                    SILENT_MODE = true;
                    LoadSettings();
                    SilentOps.ProcessAllActions();
                    OptionsHelper.SaveSettings();
                    Environment.Exit(0);
                    return;
                }

                // Fallback for unrecognized CLI arguments
                FluentMessageBox.Show(_argInvalidMsg + "\n\nUnrecognized argument: " + rawFirst, "Optimizer", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                Environment.Exit(1);
                return;
            }
            else
            {
                StartMainForm();
            }
        }

        static DiagnosticScanOptions ParseScanOptions(string[] switches)
        {
            DiagnosticScanOptions opts = DiagnosticScanOptions.Default;
            if (switches == null) return opts;
            foreach (string s in switches)
            {
                if (string.IsNullOrWhiteSpace(s)) continue;
                string lower = s.Trim().ToLowerInvariant();
                if (lower == "--fast" || lower == "/fast") opts.FastMode = true;
                else if (lower == "--dry-run" || lower == "/dry-run") opts.DryRun = true;
                else if (lower.StartsWith("--parallel=") || lower.StartsWith("/parallel="))
                {
                    string num = lower.Substring(lower.IndexOf('=') + 1);
                    int p;
                    if (int.TryParse(num, NumberStyles.Integer, CultureInfo.InvariantCulture, out p) && p > 0)
                        opts.MaxParallelism = p;
                }
            }
            return opts;
        }

        private static void CurrentDomain_UnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            Exception error = e.ExceptionObject as Exception;
            Logger.LogError("Program.Main-UnhandledException", error != null ? error.Message : Convert.ToString(e.ExceptionObject), error != null ? error.StackTrace : string.Empty);
        }

        private static void LoadSettings()
        {
            // for backward compatibility
            OptionsHelper.LegacyCheck();

            // load settings, if there is no settings, load defaults
            try
            {
                // show FirstRunForm/Language Selector if app is running first time
                if (!File.Exists(OptionsHelper.SettingsFile))
                {
                    OptionsHelper.LoadSettings();
                    if (!SILENT_MODE)
                    {
                        FirstRunForm frf = new FirstRunForm();
                        frf.ShowDialog();
                    }
                }
                else
                {
                    OptionsHelper.LoadSettings();
                }

                //if (!Options.CurrentOptions.DisableOptimizerTelemetry)
                //{
                //    TelemetryHelper.EnableTelemetryService();
                //}

                // ideal place to replace internal messages from translation list
                _adminMissingMessage = OptionsHelper.GetTranslation("adminMissingMsg", _adminMissingMessage);
                _unsupportedMessage = OptionsHelper.GetTranslation("unsupportedMsg", _unsupportedMessage);
                _confInvalidFormatMsg = OptionsHelper.GetTranslation("confInvalidFormatMsg", _confInvalidFormatMsg);
                _confInvalidVersionMsg = OptionsHelper.GetTranslation("confInvalidVersionMsg", _confInvalidVersionMsg);
                _confNotFoundMsg = OptionsHelper.GetTranslation("confNotFoundMsg", _confNotFoundMsg);
                _argInvalidMsg = OptionsHelper.GetTranslation("argInvalidMsg", _argInvalidMsg);
                _alreadyRunningMsg = OptionsHelper.GetTranslation("alreadyRunningMsg", _alreadyRunningMsg);
            }
            catch (Exception ex)
            {
                Logger.LogError("Program.Main-LoadSettings", ex.Message, ex.StackTrace);
                OptionsHelper.ResetToDefaults();
                OptionsHelper.LoadTranslation();
            }
        }

        internal static void RestartInSafeMode()
        {
            Utilities.RunCommand("bcdedit /set {current} safeboot Minimal");
            Thread.Sleep(500);
            Utilities.Reboot();

            Environment.Exit(0);
        }

        internal static void RestartInNormalMode()
        {
            Utilities.RunCommand("bcdedit /deletevalue {current} safeboot");
            Thread.Sleep(500);
            Utilities.Reboot();

            Environment.Exit(0);
        }

        private static void StartMainForm()
        {
            LoadSettings();
            _MainForm = new MainForm();
            _MainForm.Load += MainForm_Load;
            Application.Run(_MainForm);
        }

        private static void StartMainForm(bool?[] codes)
        {
            LoadSettings();
            _MainForm = new MainForm(codes[0], codes[3], codes[2], codes[1], codes[4], codes[5], codes[6], codes[7]);
            _MainForm.Load += MainForm_Load;
            Application.Run(_MainForm);
        }

        private static void MainForm_Load(object sender, EventArgs e)
        {
            _MainForm.TopMost = true;
            _MainForm.Activate();
            _MainForm.TopMost = false;
        }

        private static Assembly CurrentDomain_AssemblyResolve(object sender, ResolveEventArgs args)
        {
            return EmbeddedAssembly.Get(args.Name);
        }

        private static int ParseIntSwitch(string[] switches, string name, int fallback)
        {
            string val = ParseStringSwitch(switches, name, null);
            if (val != null && int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsed))
                return parsed;
            return fallback;
        }

        private static string ParseStringSwitch(string[] switches, string name, string fallback)
        {
            if (switches == null || string.IsNullOrEmpty(name)) return fallback;
            string p1 = "--" + name + "=";
            string p2 = "/" + name + "=";
            foreach (string raw in switches)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                string s = raw.Trim();
                if (s.StartsWith(p1, StringComparison.OrdinalIgnoreCase)) return s.Substring(p1.Length).Trim('"');
                if (s.StartsWith(p2, StringComparison.OrdinalIgnoreCase)) return s.Substring(p2.Length).Trim('"');
            }
            return fallback;
        }
    }
}
