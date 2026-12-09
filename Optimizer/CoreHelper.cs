using System.IO;
using System.Text;

namespace Optimizer {
    internal static class CoreHelper {
        static string WithTrailingSep(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            char sep = Path.DirectorySeparatorChar;
            return path[path.Length - 1] == sep ? path : path + sep;
        }

        internal readonly static string CoreFolder = WithTrailingSep(PlatformManager.Current.ConfigDirectory);
        internal readonly static string ReadyMadeMenusFolder = WithTrailingSep(Path.Combine(CoreFolder, "ReadyMadeMenus"));
        internal readonly static string ScriptsFolder = WithTrailingSep(Path.Combine(CoreFolder, "Required"));
        internal readonly static string ExtractedIconsFolder = WithTrailingSep(Path.Combine(CoreFolder, "ExtractedIcons"));
        internal readonly static string FavIconsFolder = WithTrailingSep(Path.Combine(CoreFolder, "FavIcons"));
        internal readonly static string StartupItemsBackupFolder = WithTrailingSep(Path.Combine(CoreFolder, "StartupBackup"));
        internal readonly static string RepairBackupsFolder = WithTrailingSep(Path.Combine(CoreFolder, "RepairBackups"));

        readonly static string[] readyMadeMenusItems =
        {
            Path.Combine(ReadyMadeMenusFolder, "DesktopShortcuts.reg"),
            Path.Combine(ReadyMadeMenusFolder, "SystemShortcuts.reg"),
            Path.Combine(ReadyMadeMenusFolder, "PowerMenu.reg"),
            Path.Combine(ReadyMadeMenusFolder, "SystemTools.reg"),
            Path.Combine(ReadyMadeMenusFolder, "WindowsApps.reg"),
            Path.Combine(ReadyMadeMenusFolder, "InstallTakeOwnership.reg"),
            Path.Combine(ReadyMadeMenusFolder, "RemoveTakeOwnership.reg")
        };

        readonly static string[] readyMadeMenusFiles =
        {
            Properties.Resources.DesktopShortcuts,
            Properties.Resources.SystemShortcuts,
            Properties.Resources.PowerMenu,
            Properties.Resources.SystemTools,
            Properties.Resources.WindowsApps,
            Properties.Resources.InstallTakeOwnership,
            Properties.Resources.RemoveTakeOwnership,
        };

        readonly static string[] scriptItems =
        {
            Path.Combine(ScriptsFolder, "DisableOfficeTelemetryTasks.bat"),
            Path.Combine(ScriptsFolder, "DisableOfficeTelemetryTasks.reg"),
            Path.Combine(ScriptsFolder, "EnableOfficeTelemetryTasks.bat"),
            Path.Combine(ScriptsFolder, "EnableOfficeTelemetryTasks.reg"),
            Path.Combine(ScriptsFolder, "DisableTelemetryTasks.bat"),
            Path.Combine(ScriptsFolder, "EnableTelemetryTasks.bat"),
            Path.Combine(ScriptsFolder, "DisableXboxTasks.bat"),
            Path.Combine(ScriptsFolder, "EnableXboxTasks.bat"),
            Path.Combine(ScriptsFolder, "OneDrive_Uninstaller.cmd"),
            Path.Combine(ScriptsFolder, "GPEditEnablerInHome.bat"),
            Path.Combine(ScriptsFolder, "AddOpenWithCMD.reg"),
            Path.Combine(ScriptsFolder, "RestoreClassicPhotoViewer.reg"),
            Path.Combine(ScriptsFolder, "DisableClassicPhotoViewer.reg")
        };

        readonly static string[] scriptFiles =
        {
            Properties.Resources.DisableOfficeTelemetryTasks,
            Properties.Resources.DisableOfficeTelemetry,
            Properties.Resources.EnableOfficeTelemetryTasks,
            Properties.Resources.EnableOfficeTelemetry,
            Properties.Resources.DisableTelemetryTasks,
            Properties.Resources.EnableTelemetryTasks,
            Properties.Resources.DisableXboxTasks,
            Properties.Resources.EnableXboxTasks,
            Encoding.UTF8.GetString(Properties.Resources.OneDrive_Uninstaller),
            Properties.Resources.GPEditEnablerInHome,
            Properties.Resources.AddOpenWithCMD,
            Properties.Resources.RestoreClassicPhotoViewer,
            Properties.Resources.DisableClassicPhotoViewer
        };

        internal static void Deploy()
        {
            if (!Directory.Exists(CoreFolder))
            {
                Directory.CreateDirectory(CoreFolder);
            }
            if (!Directory.Exists(ReadyMadeMenusFolder))
            {
                Directory.CreateDirectory(ReadyMadeMenusFolder);
            }
            if (!Directory.Exists(ScriptsFolder))
            {
                Directory.CreateDirectory(ScriptsFolder);
            }
            if (!Directory.Exists(ExtractedIconsFolder))
            {
                Directory.CreateDirectory(ExtractedIconsFolder);
            }
            if (!Directory.Exists(FavIconsFolder))
            {
                Directory.CreateDirectory(FavIconsFolder);
            }
            if (!Directory.Exists(StartupItemsBackupFolder))
            {
                Directory.CreateDirectory(StartupItemsBackupFolder);
            }
            if (!Directory.Exists(RepairBackupsFolder))
            {
                Directory.CreateDirectory(RepairBackupsFolder);
            }

            for (int i = 0; i < readyMadeMenusItems.Length; i++)
            {
                if (!File.Exists(readyMadeMenusItems[i])) File.WriteAllText(readyMadeMenusItems[i], readyMadeMenusFiles[i]);
            }

            for (int i = 0; i < scriptItems.Length; i++)
            {
                if (!File.Exists(scriptItems[i]))
                {
                    if (scriptItems[i].Contains("OneDrive"))
                    {
                        File.WriteAllBytes(scriptItems[i], Encoding.UTF8.GetBytes(scriptFiles[i]));
                    }
                    else
                    {
                        File.WriteAllText(scriptItems[i], scriptFiles[i]);
                    }
                }
            }
        }
    }
}
