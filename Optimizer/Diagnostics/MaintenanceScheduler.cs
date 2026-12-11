using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Threading;

namespace Optimizer {
    public sealed class MaintenanceScheduleStatus {
        public bool Scheduled { get; set; }
        public string TaskName { get; set; }
        public string Cadence { get; set; }
        public string Summary { get; set; }
    }

    /// <summary>
    /// Cross-OS Automated Maintenance Scheduler.
    /// Schedules recurring silent Definitive Auto-Repair & Health Checks via Windows Task Scheduler
    /// (schtasks) or POSIX cron/systemd timers.
    /// </summary>
    internal static class MaintenanceScheduler {
        const string WinTaskName = "OptimizerUniversalMaintenance";

        internal static MaintenanceScheduleStatus GetStatus()
        {
            if (PlatformManager.IsWindows)
            {
                CommandResult cr = Utilities.RunCommandWithOutput("schtasks /Query /TN \"" + WinTaskName + "\" /FO LIST", 6000);
                if (!cr.TimedOut && cr.Succeeded)
                {
                    return new MaintenanceScheduleStatus
                    {
                        Scheduled = true,
                        TaskName = WinTaskName,
                        Cadence = "Scheduled (Windows Task Scheduler)",
                        Summary = "Automated maintenance task '" + WinTaskName + "' is active."
                    };
                }
                return new MaintenanceScheduleStatus
                {
                    Scheduled = false,
                    TaskName = WinTaskName,
                    Cadence = "None",
                    Summary = "Automated maintenance is not currently scheduled."
                };
            }

            CommandResult cron = Utilities.RunCommandWithOutput("crontab -l 2>/dev/null | grep -i optimizer-uni", 5000);
            bool active = !cron.TimedOut && cron.Succeeded && !string.IsNullOrWhiteSpace(cron.StdOut);
            return new MaintenanceScheduleStatus
            {
                Scheduled = active,
                TaskName = "cron:optimizer-uni",
                Cadence = active ? "Weekly (cron)" : "None",
                Summary = active ? "POSIX cron maintenance entry active." : "No POSIX cron maintenance entry found."
            };
        }

        internal static FixOutcome ScheduleWeeklyMaintenance(string dayOfWeek = "SUN", string time24 = "03:00", bool dryRun = false, CancellationToken ct = default(CancellationToken))
        {
            string exePath = Process.GetCurrentProcess().MainModule != null
                ? Process.GetCurrentProcess().MainModule.FileName
                : "Optimizer.exe";

            if (PlatformManager.IsWindows)
            {
                string safeDay = string.IsNullOrWhiteSpace(dayOfWeek) ? "SUN" : dayOfWeek.Trim().ToUpperInvariant();
                string safeTime = string.IsNullOrWhiteSpace(time24) ? "03:00" : time24.Trim();
                string args = string.Format(CultureInfo.InvariantCulture,
                    "schtasks /Create /F /RL HIGHEST /SC WEEKLY /D {0} /ST {1} /TN \"{2}\" /TR \"\\\"{3}\\\" --definitive-repair --fast\"",
                    safeDay, safeTime, WinTaskName, exePath);
                if (dryRun) return FixOutcome.DryRunOk("Would execute: " + args);

                CommandResult cr = Utilities.RunCommandWithOutput(args, 10000, ct);
                return cr.Succeeded
                    ? FixOutcome.Ok("Scheduled weekly automated maintenance (" + safeDay + " at " + safeTime + ") via Task Scheduler.")
                    : FixOutcome.Fail("Failed to schedule task (exit " + cr.ExitCode + "): " + (string.IsNullOrWhiteSpace(cr.StdErr) ? cr.StdOut : cr.StdErr));
            }

            string cronLine = "0 3 * * 0 optimizer-uni repair --fast --json >/dev/null 2>&1";
            if (dryRun) return FixOutcome.DryRunOk("Would install cron entry: " + cronLine);
            CommandResult res = Utilities.RunCommandWithOutput("(crontab -l 2>/dev/null | grep -v optimizer-uni; echo \"" + cronLine + "\") | crontab -", 8000, ct);
            return res.Succeeded
                ? FixOutcome.Ok("Installed weekly POSIX cron maintenance job.")
                : FixOutcome.Fail("Failed to update crontab.");
        }

        internal static FixOutcome RemoveMaintenanceSchedule(CancellationToken ct = default(CancellationToken))
        {
            if (PlatformManager.IsWindows)
            {
                CommandResult cr = Utilities.RunCommandWithOutput("schtasks /Delete /F /TN \"" + WinTaskName + "\"", 8000, ct);
                return cr.Succeeded
                    ? FixOutcome.Ok("Removed scheduled maintenance task '" + WinTaskName + "'.")
                    : FixOutcome.Fail("No scheduled task removed (exit " + cr.ExitCode + ").");
            }
            CommandResult res = Utilities.RunCommandWithOutput("crontab -l 2>/dev/null | grep -v optimizer-uni | crontab -", 8000, ct);
            return res.Succeeded ? FixOutcome.Ok("Removed POSIX cron maintenance entry.") : FixOutcome.Fail("Failed to update crontab.");
        }
    }
}
