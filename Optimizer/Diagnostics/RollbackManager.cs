using Microsoft.Win32;
using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace Optimizer {
    /// <summary>
    /// Multi-OS atomic rollback checkpoint manager supporting File, RegistryValue (Windows),
    /// ServiceState, Sysctl (POSIX), and reversible Command records.
    /// </summary>
    internal static class RollbackManager {
        static readonly object _sync = new object();
        static long _atomicSeq;

        static bool BackupsEnabled
        {
            get { return OptionsHelper.CurrentOptions == null || OptionsHelper.CurrentOptions.AutoRepairCreateBackups != false; }
        }

        internal static string SnapshotsIndexFile
        {
            get { return Path.Combine(CoreHelper.RepairBackupsFolder, "snapshots.json"); }
        }

        internal static string NextAtomicTempPath(string targetFilePath)
        {
            long seq = Interlocked.Increment(ref _atomicSeq);
            int pid = 0;
            try { pid = Process.GetCurrentProcess().Id; } catch { }
            string dir = Path.GetDirectoryName(targetFilePath) ?? CoreHelper.RepairBackupsFolder;
            string name = Path.GetFileName(targetFilePath);
            return Path.Combine(dir, string.Format(".{0}.{1}.{2}.tmp", name, pid, seq));
        }

        internal static void WriteFileAtomically(string targetPath, byte[] bytes)
        {
            string dir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = NextAtomicTempPath(targetPath);
            bool wasReadOnly = false;
            try
            {
                using (FileStream fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }

                if (File.Exists(targetPath))
                {
                    FileInfo fi = new FileInfo(targetPath);
                    wasReadOnly = fi.IsReadOnly;
                    if (wasReadOnly) fi.IsReadOnly = false;
                    File.Replace(tmp, targetPath, null);
                    if (wasReadOnly) new FileInfo(targetPath).IsReadOnly = true;
                }
                else
                {
                    File.Move(tmp, targetPath);
                }
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        internal static RollbackSnapshot BeginSnapshot(string ruleId, string description)
        {
            return new RollbackSnapshot
            {
                Id = DateTime.UtcNow.ToString("yyyyMMddHHmmssfff", CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N").Substring(0, 6),
                CreatedAt = DateTime.Now,
                PlatformFamily = PlatformManager.Current.Family.ToString(),
                RuleId = ruleId ?? string.Empty,
                Description = description ?? string.Empty
            };
        }

        internal static void CaptureRegistryValue(RollbackSnapshot snapshot, bool localMachine, string subKey, string valueName)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(subKey)) return;
            if (!PlatformManager.HasCapability(PlatformCapabilities.Registry)) return;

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

            // Prevent duplicate capture of the same file within one snapshot
            if (snapshot.Records.Any(r => r.ActionType == "File" && string.Equals(r.OriginalFilePath, filePath, PlatformManager.Current.PathComparison)))
                return;

            try
            {
                Directory.CreateDirectory(CoreHelper.RepairBackupsFolder);
                string backupName = snapshot.Id + "_" + Utilities.SanitizeFileFolderName(Path.GetFileName(filePath)) + ".bak";
                string backupPath = Path.Combine(CoreHelper.RepairBackupsFolder, backupName);
                byte[] data = File.ReadAllBytes(filePath);
                WriteFileAtomically(backupPath, data);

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

        internal static void CaptureServiceState(RollbackSnapshot snapshot, string serviceName, string previousStartMode, bool previousRunning)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(serviceName)) return;
            snapshot.Records.Add(new RollbackActionRecord
            {
                ActionType = "ServiceState",
                ServiceName = serviceName,
                PreviousServiceStartMode = previousStartMode ?? string.Empty,
                PreviousServiceRunning = previousRunning
            });
        }

        internal static void CaptureSysctl(RollbackSnapshot snapshot, string key, string previousValue)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(key)) return;
            snapshot.Records.Add(new RollbackActionRecord
            {
                ActionType = "Sysctl",
                SysctlKey = key,
                PreviousSysctlValue = previousValue ?? string.Empty
            });
        }

        internal static void CaptureRevertCommand(RollbackSnapshot snapshot, string revertCommand)
        {
            if (snapshot == null || !BackupsEnabled || string.IsNullOrWhiteSpace(revertCommand)) return;
            snapshot.Records.Add(new RollbackActionRecord
            {
                ActionType = "Command",
                RevertCommand = revertCommand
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
                            switch (rec.ActionType)
                            {
                                case "RegistryValue":
                                    RestoreRegistryRecord(rec);
                                    restored++;
                                    break;
                                case "File":
                                    RestoreFileRecord(rec);
                                    restored++;
                                    break;
                                case "ServiceState":
                                    RestoreServiceRecord(rec);
                                    restored++;
                                    break;
                                case "Sysctl":
                                    RestoreSysctlRecord(rec);
                                    restored++;
                                    break;
                                case "Command":
                                    RestoreCommandRecord(rec);
                                    restored++;
                                    break;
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
            if (!PlatformManager.HasCapability(PlatformCapabilities.Registry))
                throw new PlatformNotSupportedException("Registry rollback is only supported on Windows.");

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

            byte[] data = File.ReadAllBytes(rec.BackupFilePath);
            WriteFileAtomically(rec.OriginalFilePath, data);
        }

        static void RestoreServiceRecord(RollbackActionRecord rec)
        {
            if (string.IsNullOrWhiteSpace(rec.ServiceName)) return;
            if (!string.IsNullOrWhiteSpace(rec.PreviousServiceStartMode))
            {
                PlatformManager.Adapter.SetServiceStartMode(rec.ServiceName, rec.PreviousServiceStartMode);
            }
            if (rec.PreviousServiceRunning)
            {
                PlatformManager.Adapter.RestartService(rec.ServiceName);
            }
        }

        static void RestoreSysctlRecord(RollbackActionRecord rec)
        {
            if (!PlatformManager.HasCapability(PlatformCapabilities.Sysctl)) return;
            if (!PlatformManager.Adapter.WriteSysctl(rec.SysctlKey, rec.PreviousSysctlValue))
                throw new InvalidOperationException("Failed to restore sysctl key " + rec.SysctlKey);
        }

        static void RestoreCommandRecord(RollbackActionRecord rec)
        {
            if (string.IsNullOrWhiteSpace(rec.RevertCommand)) return;
            CommandResult res = PlatformManager.Adapter.RunShellCommand(rec.RevertCommand, 30000);
            if (!res.Succeeded)
                throw new InvalidOperationException("Revert command exited with code " + res.ExitCode);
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
            WriteFileAtomically(SnapshotsIndexFile, new UTF8Encoding(false).GetBytes(json));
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

        /// <summary>
        /// Creates a native Windows VSS System Restore Point via WMI before major definitive repairs or profile changes.
        /// Fails safely without blocking execution if System Restore is disabled or non-Windows.
        /// </summary>
        internal static bool CreateWindowsSystemRestorePoint(string description, out string message)
        {
            message = string.Empty;
            if (!PlatformManager.IsWindows)
            {
                message = "VSS Restore Points are Windows-only.";
                return false;
            }
            if (!Utilities.IsAdmin())
            {
                message = "Administrator privileges required for VSS Restore Point.";
                return false;
            }
            try
            {
                string safeDesc = string.IsNullOrWhiteSpace(description) ? "Optimizer Definitive Repair Checkpoint" : description.Trim();
                if (safeDesc.Length > 120) safeDesc = safeDesc.Substring(0, 120);
                using (System.Management.ManagementClass sr = new System.Management.ManagementClass(@"\\.\root\default", "SystemRestore", new System.Management.ObjectGetOptions()))
                using (System.Management.ManagementBaseObject inParams = sr.GetMethodParameters("CreateRestorePoint"))
                {
                    inParams["Description"] = safeDesc;
                    inParams["RestorePointType"] = 12; // MODIFY_SETTINGS
                    inParams["EventType"] = 100;       // BEGIN_SYSTEM_CHANGE
                    using (System.Management.ManagementBaseObject outParams = sr.InvokeMethod("CreateRestorePoint", inParams, null))
                    {
                        uint ret = outParams != null && outParams["ReturnValue"] != null
                            ? Convert.ToUInt32(outParams["ReturnValue"], CultureInfo.InvariantCulture)
                            : 1u;
                        if (ret == 0u)
                        {
                            message = "Created Windows System Restore Point: " + safeDesc;
                            return true;
                        }
                        message = "VSS CreateRestorePoint returned code " + ret + " (System Protection may be disabled or throttled).";
                        return false;
                    }
                }
            }
            catch (Exception ex)
            {
                message = "VSS Restore Point skipped: " + ex.Message;
                return false;
            }
        }
    }
}
