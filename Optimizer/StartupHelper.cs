using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace Optimizer {
    internal static class StartupHelper {
        internal static readonly string LocalMachineRun = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        internal static readonly string LocalMachineRunOnce = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
        internal static readonly string LocalMachineRunWoW = "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
        internal static readonly string LocalMachineRunOnceWow = "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce";
        internal static readonly string CurrentUserRun = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        internal static readonly string CurrentUserRunOnce = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce";

        internal static readonly string LocalMachineStartupFolder = CleanHelper.ProgramData + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
        internal static readonly string CurrentUserStartupFolder = CleanHelper.ProfileAppDataRoaming + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";

        private static void GetRegistryStartupItemsHelper(ref List<StartupItem> list, StartupItemLocation location, StartupItemType type)
        {
            string keyPath = string.Empty;
            RegistryKey hive = null;

            if (location == StartupItemLocation.HKLM)
            {
                hive = Registry.LocalMachine;

                if (type == StartupItemType.Run)
                {
                    keyPath = LocalMachineRun;
                }
                else if (type == StartupItemType.RunOnce)
                {
                    keyPath = LocalMachineRunOnce;
                }
            }
            else if (location == StartupItemLocation.HKLMWoW)
            {
                hive = Registry.LocalMachine;

                if (type == StartupItemType.Run)
                {
                    keyPath = LocalMachineRunWoW;
                }
                else if (type == StartupItemType.RunOnce)
                {
                    keyPath = LocalMachineRunOnceWow;
                }
            }
            else if (location == StartupItemLocation.HKCU)
            {
                hive = Registry.CurrentUser;

                if (type == StartupItemType.Run)
                {
                    keyPath = CurrentUserRun;
                }
                else if (type == StartupItemType.RunOnce)
                {
                    keyPath = CurrentUserRunOnce;
                }
            }

            if (hive != null)
            {
                try
                {
                    RegistryKey key = hive.OpenSubKey(keyPath, true);

                    if (key != null)
                    {
                        string[] valueNames = key.GetValueNames();
                        if (valueNames.Length == 0)
                        {
                            key.Dispose();
                            return;
                        }

                        foreach (string x in valueNames)
                        {
                            try
                            {
                                object raw = key.GetValue(x);
                                if (raw == null) continue;
                                RegistryStartupItem item = new RegistryStartupItem();
                                item.Name = x;
                                item.FileLocation = raw.ToString();
                                item.Key = key;
                                item.RegistryLocation = location;
                                item.StartupType = type;

                                list.Add(item);
                            }
                            catch (Exception ex)
                            {
                                Logger.LogError("Utilities.GetRegistryStartupItemsHelper", ex.Message, ex.StackTrace);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    Logger.LogError("Utilities.GetRegistryStartupItemsHelper", ex.Message, ex.StackTrace);
                }
            }
        }

        private static void GetFolderStartupItemsHelper(ref List<StartupItem> list, IEnumerable<string> files, IEnumerable<string> shortcuts, StartupItemLocation folderOrigin)
        {
            foreach (string file in files)
            {
                try
                {
                    FolderStartupItem item = new FolderStartupItem();
                    item.Name = Path.GetFileNameWithoutExtension(file);
                    item.FileLocation = file;
                    item.Shortcut = file;
                    item.RegistryLocation = folderOrigin;

                    list.Add(item);
                }
                catch (Exception ex)
                {
                    Logger.LogError("Utilities.GetFolderStartupItemsHelper", ex.Message, ex.StackTrace);
                }
            }

            foreach (string shortcut in shortcuts)
            {
                try
                {
                    FolderStartupItem item = new FolderStartupItem();
                    item.Name = Path.GetFileNameWithoutExtension(shortcut);
                    item.FileLocation = Utilities.GetShortcutTargetFile(shortcut);
                    item.Shortcut = shortcut;
                    item.RegistryLocation = folderOrigin;

                    list.Add(item);
                }
                catch (Exception ex)
                {
                    Logger.LogError("Utilities.GetFolderStartupItemsHelper", ex.Message, ex.StackTrace);
                }
            }
        }

        internal static List<StartupItem> GetStartupItems()
        {
            List<StartupItem> startupItems = new List<StartupItem>();

            GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKLM, StartupItemType.Run);
            GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKLM, StartupItemType.RunOnce);

            GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKCU, StartupItemType.Run);
            GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKCU, StartupItemType.RunOnce);

            if (Environment.Is64BitOperatingSystem)
            {
                GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKLMWoW, StartupItemType.Run);
                GetRegistryStartupItemsHelper(ref startupItems, StartupItemLocation.HKLMWoW, StartupItemType.RunOnce);
            }

            if (Directory.Exists(CurrentUserStartupFolder))
            {
                try
                {
                    IEnumerable<string> currentUserFiles = Directory.EnumerateFiles(CurrentUserStartupFolder, "*.*", SearchOption.AllDirectories)
                        .Where(s => s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                            || s.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)
                            || s.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase));

                    IEnumerable<string> currentUserShortcuts = Directory.GetFiles(CurrentUserStartupFolder, "*.lnk", SearchOption.AllDirectories);

                    GetFolderStartupItemsHelper(ref startupItems, currentUserFiles, currentUserShortcuts, StartupItemLocation.CUStartupFolder);
                }
                catch (Exception ex)
                {
                    Logger.LogError("StartupHelper.CurrentUserStartupFolder", ex.Message, ex.StackTrace);
                }
            }

            if (Directory.Exists(LocalMachineStartupFolder))
            {
                try
                {
                    IEnumerable<string> localMachineFiles = Directory.EnumerateFiles(LocalMachineStartupFolder, "*.*", SearchOption.AllDirectories)
                        .Where(s => s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                            || s.EndsWith(".bat", StringComparison.OrdinalIgnoreCase)
                            || s.EndsWith(".cmd", StringComparison.OrdinalIgnoreCase));

                    IEnumerable<string> localMachineShortcuts = Directory.GetFiles(LocalMachineStartupFolder, "*.lnk", SearchOption.AllDirectories);

                    GetFolderStartupItemsHelper(ref startupItems, localMachineFiles, localMachineShortcuts, StartupItemLocation.LMStartupFolder);
                }
                catch (Exception ex)
                {
                    Logger.LogError("StartupHelper.LocalMachineStartupFolder", ex.Message, ex.StackTrace);
                }
            }

            foreach (StartupItem item in startupItems) StartupApproval.Refresh(item);

            return startupItems;
        }

        public sealed class ExtendedStartupEntry {
            public string Source { get; set; } // "ScheduledTask" or "ShellExtension"
            public string Name { get; set; }
            public string Details { get; set; }
            public string Status { get; set; }
        }

        /// <summary>
        /// Audits non-Microsoft Scheduled Tasks and third-party Explorer Shell Extensions
        /// that impact boot time and desktop responsiveness.
        /// </summary>
        internal static List<ExtendedStartupEntry> GetExtendedStartupAudit()
        {
            List<ExtendedStartupEntry> list = new List<ExtendedStartupEntry>();
            if (!PlatformManager.IsWindows) return list;

            try
            {
                CommandResult cr = Utilities.RunCommandWithOutput("schtasks /Query /FO CSV /NH", 10000);
                if (!cr.TimedOut && cr.Succeeded && !string.IsNullOrWhiteSpace(cr.StdOut))
                {
                    foreach (string rawLine in cr.StdOut.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string line = rawLine.Trim();
                        if (line.Length < 4 || line.IndexOf("\\Microsoft\\", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                        string[] cols = line.Split(new[] { "\",\"" }, StringSplitOptions.None);
                        if (cols.Length >= 3)
                        {
                            string name = cols[0].Trim('"');
                            string nextRun = cols[1].Trim('"');
                            string status = cols[2].Trim('"');
                            if (!string.IsNullOrWhiteSpace(name))
                            {
                                list.Add(new ExtendedStartupEntry
                                {
                                    Source = "ScheduledTask",
                                    Name = name,
                                    Details = "Next run: " + nextRun,
                                    Status = status
                                });
                            }
                        }
                        if (list.Count >= 40) break;
                    }
                }
            }
            catch { }

            try
            {
                const string approvedKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved";
                using (RegistryKey rk = Registry.LocalMachine.OpenSubKey(approvedKey, false))
                {
                    if (rk != null)
                    {
                        foreach (string clsid in rk.GetValueNames())
                        {
                            string desc = rk.GetValue(clsid) as string ?? string.Empty;
                            if (string.IsNullOrWhiteSpace(desc) || desc.IndexOf("Microsoft", StringComparison.OrdinalIgnoreCase) >= 0 || desc.IndexOf("Windows", StringComparison.OrdinalIgnoreCase) >= 0)
                                continue;
                            list.Add(new ExtendedStartupEntry
                            {
                                Source = "ShellExtension",
                                Name = desc,
                                Details = clsid,
                                Status = "Approved"
                            });
                            if (list.Count >= 80) break;
                        }
                    }
                }
            }
            catch { }

            return list;
        }
    }
}
