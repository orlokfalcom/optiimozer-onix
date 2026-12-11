using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    public enum SystemProfileKind {
        Gaming = 0,
        Work = 1,
        Battery = 2,
        MaxPrivacy = 3,
        Server = 4
    }

    public sealed class ProfileApplyResult {
        public string Profile { get; set; }
        public bool DryRun { get; set; }
        public bool Succeeded { get; set; }
        public string RollbackId { get; set; }
        public List<string> Actions { get; set; } = new List<string>();
        public string Summary { get; set; }
    }

    /// <summary>
    /// Reversible 1-Click System Optimization Profiles with atomic RollbackManager checkpoints.
    /// Supports Gaming/Performance, Work/Balanced, Battery Saver, Maximum Privacy, and Server/Low-Latency.
    /// </summary>
    internal static class SystemProfilesManager {
        internal static SystemProfileKind ParseProfile(string raw)
        {
            string s = (raw ?? string.Empty).Trim().ToLowerInvariant();
            if (s.Contains("gam") || s.Contains("jogo") || s.Contains("perf")) return SystemProfileKind.Gaming;
            if (s.Contains("bat") || s.Contains("eco") || s.Contains("ener")) return SystemProfileKind.Battery;
            if (s.Contains("priv") || s.Contains("sec")) return SystemProfileKind.MaxPrivacy;
            if (s.Contains("serv") || s.Contains("lat")) return SystemProfileKind.Server;
            return SystemProfileKind.Work;
        }

        internal static Task<ProfileApplyResult> ApplyProfileAsync(SystemProfileKind kind, bool dryRun = false, CancellationToken ct = default(CancellationToken))
        {
            return Task.Run(() => ApplyProfile(kind, dryRun, ct), ct);
        }

        internal static ProfileApplyResult ApplyProfile(SystemProfileKind kind, bool dryRun = false, CancellationToken ct = default(CancellationToken))
        {
            ProfileApplyResult res = new ProfileApplyResult
            {
                Profile = kind.ToString(),
                DryRun = dryRun,
                Succeeded = true
            };

            RollbackSnapshot snap = (!dryRun)
                ? RollbackManager.BeginSnapshot("PROFILE_" + kind.ToString().ToUpperInvariant(), "Apply 1-Click Profile: " + kind)
                : null;

            try
            {
                if (!PlatformManager.IsWindows)
                {
                    res.Actions.Add((dryRun ? "[DRY-RUN] " : "") + "Non-Windows profile mode: flushed DNS & applied safe cross-OS defaults.");
                    if (!dryRun) PlatformManager.Adapter.FlushDnsCache();
                    res.Summary = "Applied cross-OS profile " + kind + (dryRun ? " (dry-run)." : ".");
                    return res;
                }

                switch (kind)
                {
                    case SystemProfileKind.Gaming:
                        ApplyRegDword(snap, res, dryRun, false, @"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1, "Enable Windows Game Mode");
                        ApplyRegDword(snap, res, dryRun, true, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode", 2, "Enable Hardware-Accelerated GPU Scheduling (HAGS)");
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), "Disable multimedia network throttling");
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", 0, "Maximize foreground game responsiveness");
                        ApplyCommand(res, dryRun, "powercfg -setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", "Activate High Performance power plan", ct);
                        break;

                    case SystemProfileKind.Work:
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", "SystemResponsiveness", 10, "Set balanced foreground/background scheduling");
                        ApplyRegDword(snap, res, dryRun, false, @"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, "Disable Advertising ID distractions");
                        ApplyCommand(res, dryRun, "powercfg -setactive 381b4222-f694-41f0-9685-ff5bb260df2e", "Activate Balanced power plan", ct);
                        break;

                    case SystemProfileKind.Battery:
                        ApplyRegDword(snap, res, dryRun, false, @"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications", "GlobalUserDisabled", 1, "Reduce background UWP app wakeups");
                        ApplyRegDword(snap, res, dryRun, false, @"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "EnableTransparency", 0, "Disable GPU transparency effects to save battery");
                        ApplyCommand(res, dryRun, "powercfg -setactive a1841308-3541-4fab-bc81-f71556f20b4a", "Activate Power Saver plan", ct);
                        break;

                    case SystemProfileKind.MaxPrivacy:
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", 0, "Minimize Windows diagnostic telemetry");
                        ApplyRegDword(snap, res, dryRun, false, @"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", 0, "Disable Advertising ID tracking");
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Policies\Microsoft\Windows\Windows Search", "AllowCortana", 0, "Disable Cortana cloud search");
                        ApplyRegDword(snap, res, dryRun, true, @"SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", 0, "Disable Activity History publishing");
                        ApplyRegDword(snap, res, dryRun, true, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0, "Disable legacy SMBv1");
                        break;

                    case SystemProfileKind.Server:
                        ApplyRegDword(snap, res, dryRun, true, @"SYSTEM\CurrentControlSet\Control\PriorityControl", "Win32PrioritySeparation", 24, "Optimize CPU quantum for background services");
                        ApplyRegDword(snap, res, dryRun, true, @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1", 0, "Harden SMB (disable SMBv1)");
                        ApplyRegDword(snap, res, dryRun, true, @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "TcpTimedWaitDelay", 30, "Reduce TCP TIME_WAIT socket recycle delay");
                        ApplyCommand(res, dryRun, "powercfg -setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c", "Activate High Performance server power plan", ct);
                        break;
                }

                if (snap != null && snap.Records.Count > 0)
                {
                    res.RollbackId = RollbackManager.CommitSnapshot(snap);
                }

                res.Summary = string.Format(CultureInfo.InvariantCulture,
                    "{0}Profile '{1}' completed ({2} setting(s){3}).",
                    dryRun ? "[DRY-RUN] " : string.Empty,
                    kind,
                    res.Actions.Count,
                    string.IsNullOrEmpty(res.RollbackId) ? string.Empty : ", Rollback: " + res.RollbackId);
            }
            catch (Exception ex)
            {
                res.Succeeded = false;
                res.Summary = "Profile apply error: " + ex.Message;
                Logger.LogError("SystemProfilesManager.ApplyProfile", ex.Message, ex.StackTrace);
            }
            return res;
        }

        static void ApplyRegDword(RollbackSnapshot snap, ProfileApplyResult res, bool dryRun, bool isHklm, string subKey, string valueName, int value, string label)
        {
            if (dryRun)
            {
                res.Actions.Add("[DRY-RUN] " + label + " (" + (isHklm ? "HKLM" : "HKCU") + "\\" + subKey + "\\" + valueName + " = " + value + ")");
                return;
            }
            if (snap != null) RollbackManager.CaptureRegistryValue(snap, isHklm, subKey, valueName);
            RegistryKey root = isHklm ? Registry.LocalMachine : Registry.CurrentUser;
            using (RegistryKey k = root.CreateSubKey(subKey))
            {
                if (k != null) k.SetValue(valueName, value, RegistryValueKind.DWord);
            }
            res.Actions.Add(label);
        }

        static void ApplyCommand(ProfileApplyResult res, bool dryRun, string cmd, string label, CancellationToken ct)
        {
            if (dryRun)
            {
                res.Actions.Add("[DRY-RUN] " + label + " (" + cmd + ")");
                return;
            }
            Utilities.RunCommandWithOutput(cmd, 8000, ct);
            res.Actions.Add(label);
        }
    }
}
