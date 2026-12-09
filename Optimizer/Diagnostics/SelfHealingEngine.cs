using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Optimizer {
    /// <summary>
    /// Runtime Failure Detection & Self-Healing Engine.
    /// Intercepts unhandled UI/AppDomain/Task exceptions and logged errors, classifies root causes,
    /// executes safe automatic remediations, and runs a lightweight health watchdog.
    /// </summary>
    internal static class SelfHealingEngine {
        const int MaxIncidentHistory = 120;
        const int WatchdogIntervalMs = 45000;
        const int GR_GDIOBJECTS = 0;
        const int GR_USEROBJECTS = 1;

        [DllImport("user32.dll")]
        static extern uint GetGuiResources(IntPtr hProcess, uint uiFlags);

        static readonly object _sync = new object();
        static readonly List<RuntimeIncident> _incidents = new List<RuntimeIncident>();
        static System.Threading.Timer _watchdog;
        static bool _initialized;
        static bool _inSelfHeal;
        static int _totalAutoHeals;

        internal static event EventHandler<RuntimeIncident> IncidentRecorded;
        internal static event EventHandler HealthChanged;

        internal static string HealthHistoryFile
        {
            get { return Path.Combine(CoreHelper.CoreFolder, "RuntimeHealth.json"); }
        }

        internal static bool AutoHealEnabled
        {
            get { return OptionsHelper.CurrentOptions == null || OptionsHelper.CurrentOptions.AutoHealRuntimeFaults != false; }
        }

        internal static bool WatchdogEnabled
        {
            get { return OptionsHelper.CurrentOptions == null || OptionsHelper.CurrentOptions.EnableHealthWatchdog != false; }
        }

        internal static int TotalAutoHeals
        {
            get { lock (_sync) return _totalAutoHeals; }
        }

        internal static void Initialize()
        {
            lock (_sync)
            {
                if (_initialized) return;
                _initialized = true;
            }

            LoadPersistedIncidents();

            try
            {
                Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
                Application.ThreadException += OnUiThreadException;
                AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
                TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
            }
            catch { }

            // Record if OptionsHelper already self-healed a corrupted Optimizer.json during startup
            if (OptionsHelper.LastConfigWasAutoRecovered)
            {
                RecordSyntheticHeal(
                    "OptionsHelper.LoadSettings",
                    "Corrupted Optimizer.json configuration detected on startup.",
                    "Invalid/truncated JSON settings file",
                    "Backed up corrupted settings" + (string.IsNullOrEmpty(OptionsHelper.LastRecoveredBackupPath) ? string.Empty : " to " + Path.GetFileName(OptionsHelper.LastRecoveredBackupPath)) + " and restored clean defaults."
                );
            }

            UpdateWatchdogState();
        }

        internal static void UpdateWatchdogState()
        {
            lock (_sync)
            {
                if (_watchdog != null)
                {
                    _watchdog.Dispose();
                    _watchdog = null;
                }

                if (WatchdogEnabled && !Program.SILENT_MODE)
                {
                    _watchdog = new System.Threading.Timer(RunWatchdogTick, null, 15000, WatchdogIntervalMs);
                }
            }
        }

        internal static void Shutdown()
        {
            lock (_sync)
            {
                if (_watchdog != null)
                {
                    _watchdog.Dispose();
                    _watchdog = null;
                }
            }
            PersistIncidents();
        }

        internal static List<RuntimeIncident> GetIncidentsSnapshot()
        {
            lock (_sync)
            {
                return _incidents.OrderByDescending(i => i.LastSeen).ToList();
            }
        }

        internal static void ClearIncidents()
        {
            lock (_sync)
            {
                _incidents.Clear();
                _totalAutoHeals = 0;
            }
            PersistIncidents();
            HealthChanged?.Invoke(null, EventArgs.Empty);
        }

        internal static void GetProcessHealthMetrics(out long workingSetMb, out uint gdiHandles, out uint userHandles, out int threadCount)
        {
            workingSetMb = 0;
            gdiHandles = 0;
            userHandles = 0;
            threadCount = 0;
            try
            {
                using (Process p = Process.GetCurrentProcess())
                {
                    workingSetMb = p.WorkingSet64 / (1024L * 1024L);
                    if (PlatformManager.IsWindows)
                    {
                        gdiHandles = GetGuiResources(p.Handle, GR_GDIOBJECTS);
                        userHandles = GetGuiResources(p.Handle, GR_USEROBJECTS);
                    }
                    else if (Directory.Exists("/proc/self/fd"))
                    {
                        try { userHandles = (uint)Directory.GetFiles("/proc/self/fd").Length; } catch { }
                    }
                    threadCount = p.Threads.Count;
                }
            }
            catch { }
        }

        /// <summary>
        /// Executes an action under full runtime fault detection and automatic retry/remediation.
        /// </summary>
        internal static bool SafeExecute(string source, Action action, bool allowRetryAfterHeal = true)
        {
            if (action == null) return false;
            try
            {
                action();
                return true;
            }
            catch (Exception ex)
            {
                RuntimeIncident incident = CaptureException(source, ex);
                if (allowRetryAfterHeal && incident != null && incident.AutoHealed)
                {
                    try
                    {
                        action();
                        return true;
                    }
                    catch (Exception retryEx)
                    {
                        CaptureException(source + ".Retry", retryEx);
                    }
                }
                return false;
            }
        }

        internal static RuntimeIncident CaptureException(string source, Exception ex)
        {
            if (ex == null) return null;
            return CaptureFault(source, ex.GetType().Name, ex.Message, ex.StackTrace);
        }

        internal static RuntimeIncident CaptureFault(string source, string exceptionType, string message, string stackTrace)
        {
            if (_inSelfHeal) return null;
            string safeSource = string.IsNullOrWhiteSpace(source) ? "Unknown" : source;
            string safeType = string.IsNullOrWhiteSpace(exceptionType) ? "RuntimeError" : exceptionType;
            string safeMsg = message ?? string.Empty;
            string safeStack = stackTrace ?? string.Empty;

            string fingerprint = ComputeFingerprint(safeSource, safeType, safeMsg);
            string diagnosis = ClassifyRootCause(safeSource, safeType, safeMsg, safeStack);

            bool healed = false;
            string remediation = string.Empty;

            if (AutoHealEnabled)
            {
                _inSelfHeal = true;
                try
                {
                    healed = TryAutoHeal(safeSource, safeType, safeMsg, safeStack, out remediation);
                }
                catch
                {
                    healed = false;
                }
                finally
                {
                    _inSelfHeal = false;
                }
            }

            RuntimeIncident recorded;
            lock (_sync)
            {
                RuntimeIncident existing = _incidents.FirstOrDefault(i => i.Fingerprint == fingerprint);
                if (existing != null)
                {
                    existing.OccurrenceCount++;
                    existing.LastSeen = DateTime.Now;
                    if (healed)
                    {
                        existing.AutoHealed = true;
                        existing.RemediationSummary = remediation;
                        _totalAutoHeals++;
                    }
                    recorded = existing;
                }
                else
                {
                    recorded = new RuntimeIncident
                    {
                        Id = Guid.NewGuid().ToString("N").Substring(0, 10),
                        FirstSeen = DateTime.Now,
                        LastSeen = DateTime.Now,
                        Source = safeSource,
                        ExceptionType = safeType,
                        Message = safeMsg,
                        StackTrace = safeStack,
                        Fingerprint = fingerprint,
                        Diagnosis = diagnosis,
                        AutoHealed = healed,
                        RemediationSummary = remediation,
                        OccurrenceCount = 1
                    };
                    _incidents.Add(recorded);
                    if (healed) _totalAutoHeals++;
                    while (_incidents.Count > MaxIncidentHistory) _incidents.RemoveAt(0);
                }
            }

            PersistIncidents();
            IncidentRecorded?.Invoke(null, recorded);
            HealthChanged?.Invoke(null, EventArgs.Empty);
            return recorded;
        }

        internal static void RecordSyntheticHeal(string source, string message, string diagnosis, string remediation)
        {
            string fingerprint = ComputeFingerprint(source, "SelfHeal", message);
            RuntimeIncident incident = new RuntimeIncident
            {
                Id = Guid.NewGuid().ToString("N").Substring(0, 10),
                FirstSeen = DateTime.Now,
                LastSeen = DateTime.Now,
                Source = source,
                ExceptionType = "SelfHeal",
                Message = message,
                StackTrace = string.Empty,
                Fingerprint = fingerprint,
                Diagnosis = diagnosis,
                AutoHealed = true,
                RemediationSummary = remediation,
                OccurrenceCount = 1
            };

            lock (_sync)
            {
                _incidents.Add(incident);
                _totalAutoHeals++;
                while (_incidents.Count > MaxIncidentHistory) _incidents.RemoveAt(0);
            }
            PersistIncidents();
            IncidentRecorded?.Invoke(null, incident);
            HealthChanged?.Invoke(null, EventArgs.Empty);
        }

        static void OnUiThreadException(object sender, ThreadExceptionEventArgs e)
        {
            Exception ex = e.Exception ?? new Exception("Unknown UI thread exception.");
            Logger.LogError("SelfHealingEngine.UIThreadException", ex.Message, ex.StackTrace);
            RuntimeIncident incident = CaptureException("UI.ThreadException", ex);

            if (!Program.SILENT_MODE)
            {
                string msg = incident != null && incident.AutoHealed
                    ? string.Format("An unexpected UI error was intercepted and automatically recovered:\n\n{0}\n\nAuto-Fix: {1}", ex.Message, incident.RemediationSummary)
                    : string.Format("An unexpected UI error was intercepted to prevent a crash:\n\n{0}\n\nDetails were logged to Diagnostics & Auto-Repair.", ex.Message);
                try
                {
                    FluentMessageBox.Show(msg, "Optimizer Self-Healing Engine", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                }
                catch { }
            }
        }

        static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
        {
            Exception ex = e.ExceptionObject as Exception ?? new Exception(Convert.ToString(e.ExceptionObject) ?? "Unhandled domain exception");
            Logger.LogError("SelfHealingEngine.UnhandledException", ex.Message, ex.StackTrace);
            CaptureException("AppDomain.UnhandledException", ex);
        }

        static void OnUnobservedTaskException(object sender, UnobservedTaskExceptionEventArgs e)
        {
            if (e.Exception == null) return;
            e.SetObserved();
            Exception inner = e.Exception.Flatten().InnerExceptions.FirstOrDefault() ?? e.Exception;
            Logger.LogError("SelfHealingEngine.UnobservedTaskException", inner.Message, inner.StackTrace);
            CaptureException("TaskScheduler.UnobservedTask", inner);
        }

        static void RunWatchdogTick(object state)
        {
            if (_inSelfHeal) return;
            _inSelfHeal = true;
            try
            {
                // 1. Verify CoreFolder and essential script assets remain intact
                if (!Directory.Exists(CoreHelper.CoreFolder) || !Directory.Exists(CoreHelper.ScriptsFolder) || !Directory.Exists(CoreHelper.RepairBackupsFolder))
                {
                    CoreHelper.Deploy();
                    RecordSyntheticHeal(
                        "Watchdog.CoreIntegrity",
                        "Optimizer working directories or deployed scripts were missing.",
                        "Missing runtime directory structure in ProgramData\\Optimizer",
                        "Automatically re-deployed Optimizer core folders and required scripts."
                    );
                }

                // 2. Verify Optimizer.json has not been externally corrupted
                if (File.Exists(OptionsHelper.SettingsFile))
                {
                    try
                    {
                        string content = File.ReadAllText(OptionsHelper.SettingsFile);
                        if (string.IsNullOrWhiteSpace(content)) throw new InvalidDataException("Settings file is empty.");
                        Newtonsoft.Json.Linq.JObject.Parse(content);
                    }
                    catch
                    {
                        OptionsHelper.SaveSettings();
                        RecordSyntheticHeal(
                            "Watchdog.ConfigIntegrity",
                            "External corruption detected in Optimizer.json.",
                            "Malformed JSON detected on disk by background watchdog",
                            "Automatically re-serialized healthy in-memory configuration to Optimizer.json."
                        );
                    }
                }

                // 3. Guard against memory / GDI pressure
                long memMb;
                uint gdi, user;
                int threads;
                GetProcessHealthMetrics(out memMb, out gdi, out user, out threads);
                if (memMb > 450 || gdi > 1800)
                {
                    GC.Collect();
                    GC.WaitForPendingFinalizers();
                    GC.Collect();
                    RecordSyntheticHeal(
                        "Watchdog.ResourcePressure",
                        string.Format("High resource usage detected (RAM: {0} MB, GDI: {1}).", memMb, gdi),
                        "Elevated managed memory or GDI object count",
                        "Triggered garbage collection and finalizer sweep to reclaim native handles."
                    );
                }
            }
            catch { }
            finally
            {
                _inSelfHeal = false;
            }
        }

        static string ClassifyRootCause(string source, string exceptionType, string message, string stack)
        {
            string combined = (source + " " + exceptionType + " " + message + " " + stack).ToLowerInvariant();
            if (combined.Contains("filenotfound") || combined.Contains("directorynotfound") || combined.Contains("batch file was not found"))
                return "Missing required file, script, or working directory.";
            if (combined.Contains("jsonreaderexception") || combined.Contains("jsonserialization") || combined.Contains("optimizer.json"))
                return "Malformed or truncated JSON configuration file.";
            if (combined.Contains("unauthorizedaccess") || combined.Contains("access is denied") || combined.Contains("securityexception"))
                return "Insufficient file/registry permissions or read-only attribute blocking modification.";
            if (combined.Contains("managementexception") || combined.Contains("win32_"))
                return "WMI query failure or corrupted Windows Management Instrumentation repository.";
            if (combined.Contains("hosts"))
                return "Windows hosts file locked by ReadOnly flag, antivirus, or DNS Client service.";
            if (combined.Contains("webexception") || combined.Contains("socketexception") || combined.Contains("dns"))
                return "Network connectivity, TLS, or DNS resolution error.";
            if (combined.Contains("nullreference") || combined.Contains("keynotfound"))
                return "Missing registry key, null lookup, or absent localization key.";
            if (combined.Contains("outofmemory") || combined.Contains("win32exception"))
                return "OS resource, handle limit, or protected system process restriction.";
            return "Unhandled runtime exception captured by the fault engine.";
        }

        static bool TryAutoHeal(string source, string exceptionType, string message, string stack, out string remediation)
        {
            remediation = string.Empty;
            string combined = (source + " " + exceptionType + " " + message).ToLowerInvariant();

            // 1. Missing script or CoreFolder asset -> re-deploy immediately
            if (combined.Contains("filenotfound") || combined.Contains("directorynotfound") || combined.Contains("batch file was not found") || combined.Contains("required\\"))
            {
                CoreHelper.Deploy();
                remediation = "Re-deployed missing Optimizer core directories and embedded scripts.";
                return true;
            }

            // 2. Corrupted JSON settings -> re-save healthy settings
            if (combined.Contains("json") && (combined.Contains("options") || combined.Contains("settings")))
            {
                if (OptionsHelper.CurrentOptions == null) OptionsHelper.ResetToDefaults();
                OptionsHelper.SaveSettings();
                remediation = "Repaired corrupted Optimizer configuration with valid defaults.";
                return true;
            }

            // 3. Hosts file access denied / ReadOnly lock -> remove ReadOnly attribute
            if (combined.Contains("hostshelper") && (combined.Contains("unauthorized") || combined.Contains("access") || combined.Contains("denied")))
            {
                if (File.Exists(HostsHelper.HostsFile))
                {
                    FileInfo fi = new FileInfo(HostsHelper.HostsFile);
                    if (fi.IsReadOnly)
                    {
                        fi.IsReadOnly = false;
                        remediation = "Cleared ReadOnly attribute on Windows hosts file to restore write access.";
                        return true;
                    }
                }
            }

            // 4. Translation table corrupted or null -> reload English fallback
            if (combined.Contains("translation"))
            {
                OptionsHelper.LoadTranslation();
                remediation = "Reloaded localization dictionary with safe English fallback.";
                return true;
            }

            // 5. OutOfMemory / GDI handle pressure -> force full GC + finalizers
            if (combined.Contains("outofmemory") || combined.Contains("gdi"))
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                remediation = "Reclaimed memory and GDI resources via forced garbage collection.";
                return true;
            }

            return false;
        }

        static string ComputeFingerprint(string source, string exceptionType, string message)
        {
            string input = (source ?? string.Empty) + "|" + (exceptionType ?? string.Empty) + "|" + (message ?? string.Empty);
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(input));
                StringBuilder sb = new StringBuilder(16);
                for (int i = 0; i < 8; i++) sb.Append(hash[i].ToString("x2"));
                return sb.ToString();
            }
        }

        static void LoadPersistedIncidents()
        {
            try
            {
                if (!File.Exists(HealthHistoryFile)) return;
                string json = File.ReadAllText(HealthHistoryFile, Encoding.UTF8);
                List<RuntimeIncident> loaded = JsonConvert.DeserializeObject<List<RuntimeIncident>>(json);
                if (loaded == null) return;
                lock (_sync)
                {
                    _incidents.Clear();
                    _incidents.AddRange(loaded.Take(MaxIncidentHistory));
                    _totalAutoHeals = _incidents.Where(i => i.AutoHealed).Sum(i => Math.Max(1, i.OccurrenceCount));
                }
            }
            catch { }
        }

        static void PersistIncidents()
        {
            try
            {
                if (!Directory.Exists(CoreHelper.CoreFolder)) Directory.CreateDirectory(CoreHelper.CoreFolder);
                List<RuntimeIncident> copy;
                lock (_sync) copy = _incidents.ToList();
                string json = JsonConvert.SerializeObject(copy, Formatting.Indented);
                string tmp = HealthHistoryFile + ".tmp";
                File.WriteAllText(tmp, json, new UTF8Encoding(false));
                if (File.Exists(HealthHistoryFile))
                    File.Replace(tmp, HealthHistoryFile, null);
                else
                    File.Move(tmp, HealthHistoryFile);
            }
            catch { }
        }
    }
}
