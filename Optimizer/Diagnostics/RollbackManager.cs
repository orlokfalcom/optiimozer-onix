using Microsoft.Win32;
using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;

namespace Optimizer {
    /// <summary>
    /// Creates reversible safety checkpoints (registry values and files) before automatic repairs modify the system.
    /// </summary>
    internal static class RollbackManager {
        static readonly object _sync = new object();

        static bool BackupsEnabled
        {
            get { return OptionsHelper.CurrentOptions == null || OptionsHelper.CurrentOptions.AutoRepairCreateBackups != false; }
        }

        internal static string SnapshotsIndexFile
        {
            get { return Path.Combine(CoreHelper.RepairBackupsFolder, "snapshots.json"); }
        }

        internal static RollbackSnapshot BeginSnapshot(string ruleId, string description)
        {
            return new RollbackSnapshot
            {
                Id = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N").Substring(0, 6),
                CreatedAt = DateTime.Now,
                RuleId = ruleId ?? string.Empty,
                Description = description ?? string.Empty,
                PlatformFamily = PlatformManager.Family.ToString()
            };
        }

        internal static void CaptureRegistryValue(RollbackSnapshot snapshot, bool localMachine, string subKey, string valueName)
        {
            if (!PlatformManager.IsWindows || snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(subKey)) return;

            try
            {
                RegistryKey root = localMachine ? Registry.LocalMachine : Registry.CurrentUser;
                using (RegistryKey key = root.OpenSubKey(subKey, false))
                {
                    RollbackActionRecord record = new RollbackActionRecord
                    {
                        ActionType = "RegistryValue",
                        Hive = localMachine ? "HKLM" : "HKCU",
                        SubKey = subKey,
                        ValueName = valueName ?? string.Empty,
                        ValueExisted = false
                    };

                    if (key != null)
                    {
                        object val = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                        if (val != null)
                        {
                            RegistryValueKind kind = key.GetValueKind(valueName);
                            record.ValueExisted = true;
                            record.ValueKind = kind.ToString();
                            record.SerializedValue = SerializeRegValue(val, kind);
                        }
                    }

                    snapshot.Records.Add(record);
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("RollbackManager.CaptureRegistryValue", ex.Message, ex.StackTrace);
            }
        }

        internal static void CaptureFile(RollbackSnapshot snapshot, string filePath)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return;

            try
            {
                Directory.CreateDirectory(CoreHelper.RepairBackupsFolder);
                string backupName = snapshot.Id + "_" + Utilities.SanitizeFileFolderName(Path.GetFileName(filePath)) + ".bak";
                string backupPath = Path.Combine(CoreHelper.RepairBackupsFolder, backupName);
                File.Copy(filePath, backupPath, true);

                snapshot.Records.Add(new RollbackActionRecord
                {
                    ActionType = "File",
                    OriginalFilePath = filePath,
                    BackupFilePath = backupPath
                });
            }
            catch (Exception ex)
            {
                Logger.LogError("RollbackManager.CaptureFile", ex.Message, ex.StackTrace);
            }
        }

        internal static void CaptureServiceState(RollbackSnapshot snapshot, string serviceName)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(serviceName)) return;
            try
            {
                string state = PlatformManager.GetServiceState(serviceName);
                snapshot.Records.Add(new RollbackActionRecord
                {
                    ActionType = "ServiceState",
                    ServiceName = serviceName,
                    PreviousState = state
                });
            }
            catch (Exception ex)
            {
                Logger.LogError("RollbackManager.CaptureServiceState", ex.Message, ex.StackTrace);
            }
        }

        internal static void CaptureSysctlValue(RollbackSnapshot snapshot, string key, string previousValue)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(key)) return;
            snapshot.Records.Add(new RollbackActionRecord
            {
                ActionType = "Sysctl",
                SysctlKey = key,
                SysctlPreviousValue = previousValue ?? string.Empty
            });
        }

        internal static void CaptureRevertCommand(RollbackSnapshot snapshot, string command)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(command)) return;
            snapshot.Records.Add(new RollbackActionRecord
            {
                ActionType = "Command",
                RevertCommand = command
            });
        }

        internal static string CommitSnapshot(RollbackSnapshot snapshot)
        {
            if (snapshot == null || snapshot.Records.Count == 0 || !BackupsEnabled) return null;

            lock (_sync)
            {
                try
                {
                    Directory.CreateDirectory(CoreHelper.RepairBackupsFolder);
                    List<RollbackSnapshot> list = LoadSnapshotsInternal();
                    list.Add(snapshot);

                    // Keep last 40 snapshots to avoid unbounded disk growth
                    while (list.Count > 40)
                    {
                        RollbackSnapshot oldest = list[0];
                        list.RemoveAt(0);
                        CleanupBackupFiles(oldest);
                    }

                    SaveSnapshotsInternal(list);
                    return snapshot.Id;
                }
                catch (Exception ex)
                {
                    Logger.LogError("RollbackManager.CommitSnapshot", ex.Message, ex.StackTrace);
                    return null;
                }
            }
        }

        internal static List<RollbackSnapshot> GetSnapshots()
        {
            lock (_sync)
            {
                return LoadSnapshotsInternal();
            }
        }

        internal static RollbackSnapshot GetLatestRestorableSnapshot()
        {
            lock (_sync)
            {
                List<RollbackSnapshot> list = LoadSnapshotsInternal();
                return list.LastOrDefault(s => !s.Restored && s.Records != null && s.Records.Count > 0);
            }
        }

        internal static FixOutcome RestoreSnapshot(string snapshotId)
        {
            if (string.IsNullOrWhiteSpace(snapshotId)) return FixOutcome.Fail("No rollback checkpoint specified.");

            lock (_sync)
            {
                try
                {
                    List<RollbackSnapshot> list = LoadSnapshotsInternal();
                    RollbackSnapshot snap = list.FirstOrDefault(s => string.Equals(s.Id, snapshotId, StringComparison.OrdinalIgnoreCase));
                    if (snap == null) return FixOutcome.Fail("Rollback checkpoint was not found.");

                    int restored = 0;
                    int errors = 0;

                    for (int i = snap.Records.Count - 1; i >= 0; i--)
                    {
                        RollbackActionRecord rec = snap.Records[i];
                        try
                        {
                            if (rec.ActionType == "RegistryValue" && PlatformManager.IsWindows)
                            {
                                RestoreRegistryRecord(rec);
                                restored++;
                            }
                            else if (rec.ActionType == "File")
                            {
                                RestoreFileRecord(rec);
                                restored++;
                            }
                            else if (rec.ActionType == "ServiceState")
                            {
                                bool shouldStart = string.Equals(rec.PreviousState, "Running", StringComparison.OrdinalIgnoreCase)
                                    || string.Equals(rec.PreviousState, "active", StringComparison.OrdinalIgnoreCase);
                                PlatformManager.SetServiceState(rec.ServiceName, shouldStart);
                                restored++;
                            }
                            else if (rec.ActionType == "Sysctl")
                            {
                                string ignored;
                                PlatformManager.SetSysctlValue(rec.SysctlKey, rec.SysctlPreviousValue, out ignored);
                                restored++;
                            }
                            else if (rec.ActionType == "Command" && !string.IsNullOrWhiteSpace(rec.RevertCommand))
                            {
                                PlatformManager.RunCommand(rec.RevertCommand, 30000);
                                restored++;
                            }
                        }
                        catch (Exception ex)
                        {
                            errors++;
                            Logger.LogError("RollbackManager.RestoreRecord", ex.Message, ex.StackTrace);
                        }
                    }

                    snap.Restored = errors == 0;
                    SaveSnapshotsInternal(list);

                    if (errors == 0)
                    {
                        return FixOutcome.Ok(string.Format("Restored {0} item(s) from checkpoint {1}.", restored, snap.Description));
                    }
                    return FixOutcome.Fail(string.Format("Partially restored ({0} ok, {1} failed).", restored, errors));
                }
                catch (Exception ex)
                {
                    Logger.LogError("RollbackManager.RestoreSnapshot", ex.Message, ex.StackTrace);
                    return FixOutcome.Fail(ex.Message);
                }
            }
        }

        static void RestoreRegistryRecord(RollbackActionRecord rec)
        {
            RegistryKey root = string.Equals(rec.Hive, "HKLM", StringComparison.OrdinalIgnoreCase)
                ? Registry.LocalMachine
                : Registry.CurrentUser;

            if (!rec.ValueExisted)
            {
                using (RegistryKey key = root.OpenSubKey(rec.SubKey, true))
                {
                    if (key != null) key.DeleteValue(rec.ValueName, false);
                }
                return;
            }

            RegistryValueKind kind;
            if (!Enum.TryParse(rec.ValueKind, out kind)) kind = RegistryValueKind.String;
            object value = DeserializeRegValue(rec.SerializedValue, kind);

            using (RegistryKey key = root.CreateSubKey(rec.SubKey))
            {
                if (key != null && value != null)
                {
                    key.SetValue(rec.ValueName, value, kind);
                }
            }
        }

        static void RestoreFileRecord(RollbackActionRecord rec)
        {
            if (string.IsNullOrWhiteSpace(rec.BackupFilePath) || !File.Exists(rec.BackupFilePath))
                throw new FileNotFoundException("Backup file is missing.", rec.BackupFilePath);

            if (File.Exists(rec.OriginalFilePath))
            {
                FileInfo fi = new FileInfo(rec.OriginalFilePath);
                if (fi.IsReadOnly) fi.IsReadOnly = false;
            }
            File.Copy(rec.BackupFilePath, rec.OriginalFilePath, true);
        }

        static string SerializeRegValue(object val, RegistryValueKind kind)
        {
            switch (kind)
            {
                case RegistryValueKind.Binary:
                    return Convert.ToBase64String((byte[])val);
                case RegistryValueKind.MultiString:
                    return JsonConvert.SerializeObject((string[])val);
                case RegistryValueKind.DWord:
                    return Convert.ToInt32(val, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);
                case RegistryValueKind.QWord:
                    return Convert.ToInt64(val, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture);
                default:
                    return Convert.ToString(val, CultureInfo.InvariantCulture) ?? string.Empty;
            }
        }

        static object DeserializeRegValue(string serialized, RegistryValueKind kind)
        {
            switch (kind)
            {
                case RegistryValueKind.Binary:
                    return Convert.FromBase64String(serialized ?? string.Empty);
                case RegistryValueKind.MultiString:
                    return JsonConvert.DeserializeObject<string[]>(serialized ?? "[]") ?? new string[0];
                case RegistryValueKind.DWord:
                    return int.Parse(serialized ?? "0", CultureInfo.InvariantCulture);
                case RegistryValueKind.QWord:
                    return long.Parse(serialized ?? "0", CultureInfo.InvariantCulture);
                default:
                    return serialized ?? string.Empty;
            }
        }

        static List<RollbackSnapshot> LoadSnapshotsInternal()
        {
            if (!File.Exists(SnapshotsIndexFile)) return new List<RollbackSnapshot>();
            try
            {
                string json = File.ReadAllText(SnapshotsIndexFile, Encoding.UTF8);
                return JsonConvert.DeserializeObject<List<RollbackSnapshot>>(json) ?? new List<RollbackSnapshot>();
            }
            catch
            {
                return new List<RollbackSnapshot>();
            }
        }

        static void SaveSnapshotsInternal(List<RollbackSnapshot> list)
        {
            string json = JsonConvert.SerializeObject(list, Formatting.Indented);
            string tmp = SnapshotsIndexFile + ".tmp";
            File.WriteAllText(tmp, json, new UTF8Encoding(false));
            if (File.Exists(SnapshotsIndexFile))
                File.Replace(tmp, SnapshotsIndexFile, null);
            else
                File.Move(tmp, SnapshotsIndexFile);
        }

        static void CleanupBackupFiles(RollbackSnapshot snapshot)
        {
            if (snapshot?.Records == null) return;
            foreach (RollbackActionRecord rec in snapshot.Records)
            {
                if (!string.IsNullOrWhiteSpace(rec.BackupFilePath) && File.Exists(rec.BackupFilePath))
                {
                    try { File.Delete(rec.BackupFilePath); } catch { }
                }
            }
        }
    }
}
