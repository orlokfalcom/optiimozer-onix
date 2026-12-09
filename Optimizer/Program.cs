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
        internal readonly static float Major = 17;
        internal readonly static float Minor = 2;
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

            if (PlatformManager.IsWindows)
            {
                DPI_PREFERENCE = Convert.ToInt32(Microsoft.Win32.Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\ThemeManager", "LastLoadedDPI", "96") ?? "96", CultureInfo.InvariantCulture);
                if (DPI_PREFERENCE <= 0)
                {
                    DPI_PREFERENCE = 96;
                }

                if (Environment.OSVersion.Version.Major >= 6) SetProcessDPIAware();
            }
            else
            {
                DPI_PREFERENCE = 96;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            // Handle lightweight non-elevated universal info/capabilities queries immediately
            if (switches != null && switches.Length >= 1)
            {
                string firstArg = switches[0].Trim().ToLowerInvariant();
                if (firstArg == "--info" || firstArg == "/info" || firstArg.StartsWith("--info=") || firstArg.StartsWith("/info=") ||
                    firstArg == "--capabilities" || firstArg == "/capabilities" || firstArg.StartsWith("--capabilities=") || firstArg.StartsWith("/capabilities="))
                {
                    string json = Newtonsoft.Json.JsonConvert.SerializeObject(PlatformManager.Current, Newtonsoft.Json.Formatting.Indented);
                    int eq = switches[0].Trim().IndexOf('=');
                    if (eq >= 0)
                    {
                        string outFile = switches[0].Trim().Substring(eq + 1).Trim('"');
                        string dir = Path.GetDirectoryName(outFile);
                        if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
                        File.WriteAllText(outFile, json, new System.Text.UTF8Encoding(false));
                    }
                    else
                    {
                        Console.WriteLine(json);
                    }
                    Environment.Exit(0);
                    return;
                }
            }

            // Elevate before acquiring the single-instance mutex so child process never races with parent
            if (PlatformManager.IsWindows && !Utilities.IsAdmin())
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

            if (PlatformManager.IsWindows && !Utilities.IsCompatible())
            {
                HelperForm f = new HelperForm(null, MessageType.Error, _unsupportedMessage);
                f.ShowDialog();
                Environment.Exit(0);
                return;
            }

            CoreHelper.Deploy();
            SelfHealingEngine.Initialize();

            if (switches != null && switches.Length >= 1)
            {
                string arg = switches[0].Trim().ToLowerInvariant();
                bool hasDryRun = switches.Any(s => string.Equals(s.Trim(), "--dry-run", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/dry-run", StringComparison.OrdinalIgnoreCase));
                bool fastMode = switches.Any(s => string.Equals(s.Trim(), "--fast", StringComparison.OrdinalIgnoreCase) || string.Equals(s.Trim(), "/fast", StringComparison.OrdinalIgnoreCase));
                int customParallel = 0;
                foreach (string s in switches)
                {
                    string lower = s.Trim().ToLowerInvariant();
                    if (lower.StartsWith("--parallel=") || lower.StartsWith("/parallel="))
                    {
                        int parsed;
                        if (int.TryParse(lower.Substring(lower.IndexOf('=') + 1), out parsed) && parsed > 0) customParallel = parsed;
                    }
                }

                // Universal Schema v2 template runner
                if (arg.StartsWith("--universal-config=") || arg.StartsWith("/universal-config="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    string path = switches[0].Trim().Substring(switches[0].Trim().IndexOf('=') + 1).Trim('"');
                    int exitCode = UniversalRunner.ExecuteTemplate(path, hasDryRun);
                    Environment.Exit(exitCode);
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

                if (arg == "/diagnose" || arg.StartsWith("/diagnose=") || arg == "--diagnose" || arg.StartsWith("--diagnose="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = switches[0].Trim().IndexOf('=');
                    string outputPath = eq >= 0
                        ? switches[0].Trim().Substring(eq + 1).Trim('"')
                        : Path.Combine(CoreHelper.CoreFolder, "DiagnosticReport." + DateTime.Now.ToString("yyyyMMddTHHmm", CultureInfo.InvariantCulture) + ".json");
                    DiagnosticScanOptions scanOpts = DiagnosticScanOptions.CreateDefault();
                    scanOpts.IncludeHeavyProbes = !fastMode;
                    if (customParallel > 0) scanOpts.MaxConcurrency = customParallel;
                    DiagnosticReport report = FaultDetectionEngine.ScanAll(null, CancellationToken.None, scanOpts);
                    FaultDetectionEngine.ExportReport(report, outputPath);
                    Environment.Exit(report.CriticalCount > 0 ? 2 : 0);
                    return;
                }

                if (arg == "/autofix" || arg.StartsWith("/autofix=") || arg == "--autofix" || arg.StartsWith("--autofix="))
                {
                    SILENT_MODE = true;
                    LoadSettings();
                    int eq = switches[0].Trim().IndexOf('=');
                    string outputPath = eq >= 0
                        ? switches[0].Trim().Substring(eq + 1).Trim('"')
                        : Path.Combine(CoreHelper.CoreFolder, "AutoFixReport." + DateTime.Now.ToString("yyyyMMddTHHmm", CultureInfo.InvariantCulture) + ".json");
                    DiagnosticScanOptions scanOpts = DiagnosticScanOptions.CreateDefault();
                    scanOpts.IncludeHeavyProbes = !fastMode;
                    if (customParallel > 0) scanOpts.MaxConcurrency = customParallel;
                    DiagnosticReport report = FaultDetectionEngine.ScanAll(null, CancellationToken.None, scanOpts);
                    FaultDetectionEngine.AutoFixAllSafeAsync(report.Findings, null, CancellationToken.None, hasDryRun).GetAwaiter().GetResult();
                    DiagnosticReport updated = FaultDetectionEngine.BuildReport(report.Findings, report.ScanDurationMs, report.ProbeTelemetry, report.ParallelWorkers);
                    FaultDetectionEngine.ExportReport(updated, outputPath);
                    Environment.Exit(0);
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
                    string fileName = arg.Replace("/config=", string.Empty);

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
                    return;
                }

                // Fallback: unrecognized switches start normal UI instead of silently exiting
                StartMainForm();
            }
            else
            {
                StartMainForm();
            }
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
    }
}
