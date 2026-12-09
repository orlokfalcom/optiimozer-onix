using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace Optimizer {
    internal static class OptionsHelper {
        internal static Color ForegroundColor = Color.FromArgb(153, 102, 204);
        internal static Color ForegroundAccentColor = Color.FromArgb(134, 89, 179);
        internal static Color BackgroundColor = Color.FromArgb(10, 10, 10);
        internal static Color BackAccentColor = Color.FromArgb(40, 40, 40);
        internal static Color TextColor;

        internal readonly static string SettingsFile = Path.Combine(CoreHelper.CoreFolder, "Optimizer.json");

        internal static Options CurrentOptions = new Options();

        internal static dynamic TranslationList;
        static JObject _englishFallback;
        internal static bool LastConfigWasAutoRecovered { get; private set; }
        internal static string LastRecoveredBackupPath { get; private set; }

        internal static string GetTranslation(string key, string fallback = "")
        {
            if (string.IsNullOrEmpty(key)) return fallback ?? string.Empty;
            try
            {
                JObject list = (object)TranslationList as JObject;
                string value = list == null ? null : (string)list[key];
                if (!string.IsNullOrEmpty(value)) return value;

                if (_englishFallback == null)
                {
                    _englishFallback = JObject.Parse(Properties.Resources.EN);
                }
                string enValue = (string)_englishFallback[key];
                if (!string.IsNullOrEmpty(enValue)) return enValue;
            }
            catch { }

            return fallback ?? string.Empty;
        }

        internal static Color GetContrastColor(Color c)
        {
            double brightness = c.R * 0.299 + c.G * 0.587 + c.B * 0.114;
            return brightness > Constants.CONTRAST_THRESHOLD ? Color.Black : Color.White;
        }

        internal static void ApplyTheme(Form f)
        {
            SyncPalette();
            ThemeManager.Apply(f);
        }

        /// <summary>
        /// Rebuilds the palette from the saved options and keeps the legacy color fields in sync with it.
        /// </summary>
        internal static void SyncPalette()
        {
            ThemeManager.SetTheme(CurrentOptions.ThemeMode, CurrentOptions.Theme);
            Palette p = ThemeManager.Current;

            ForegroundColor = p.Accent;
            ForegroundAccentColor = p.AccentPressed;
            BackgroundColor = p.WindowBg;
            BackAccentColor = p.ControlFill;
            TextColor = p.OnAccent;
        }
        internal static void LegacyCheck()
        {
            if (File.Exists(SettingsFile))
            {
                if (File.ReadAllText(SettingsFile).Contains("FirstRun"))
                {
                    File.Delete(SettingsFile);
                }
            }
        }

        internal static void SaveSettings()
        {
            string jsonMemory = JsonConvert.SerializeObject(CurrentOptions, Formatting.Indented);

            if (File.Exists(SettingsFile))
            {
                try
                {
                    string jsonFile = File.ReadAllText(SettingsFile);
                    if (JToken.DeepEquals(JObject.Parse(jsonFile), JObject.Parse(jsonMemory))) return;
                }
                catch
                {
                    // Existing settings file is malformed; proceed to overwrite atomically
                }
            }

            string directory = Path.GetDirectoryName(SettingsFile);
            Directory.CreateDirectory(directory);

            string temporaryFile = Path.Combine(directory, Path.GetFileName(SettingsFile) + "." + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                byte[] contents = new System.Text.UTF8Encoding(false).GetBytes(jsonMemory);
                using (FileStream stream = new FileStream(temporaryFile, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(contents, 0, contents.Length);
                    stream.Flush(true);
                }

                if (File.Exists(SettingsFile))
                    File.Replace(temporaryFile, SettingsFile, null);
                else
                    File.Move(temporaryFile, SettingsFile);
            }
            finally
            {
                if (File.Exists(temporaryFile)) File.Delete(temporaryFile);
            }
        }

        internal static void ResetToDefaults()
        {
            CurrentOptions = new Options();
            CurrentOptions.Theme = Color.FromArgb(153, 102, 204);
            CurrentOptions.AppsFolder = string.Empty;
            CurrentOptions.EnableTray = false;
            CurrentOptions.AutoStart = false;
            CurrentOptions.InternalDNS = Constants.INTERNAL_DNS;
            CurrentOptions.UpdateOnLaunch = true;

            CurrentOptions.DisableIndicium = false;
            CurrentOptions.DisableAppsTool = false;
            CurrentOptions.DisableHostsEditor = false;
            CurrentOptions.DisableUWPApps = false;
            CurrentOptions.DisableStartupTool = false;
            CurrentOptions.DisableCleaner = false;
            CurrentOptions.DisableIntegrator = false;
            CurrentOptions.DisablePinger = false;
            CurrentOptions.DisableDiagnostics = false;

            CurrentOptions.AutoHealRuntimeFaults = true;
            CurrentOptions.EnableHealthWatchdog = true;
            CurrentOptions.AutoRepairCreateBackups = true;

            CurrentOptions.LanguageCode = LanguageCode.EN;
        }

        static string BackupCorruptedSettingsFile()
        {
            try
            {
                if (!File.Exists(SettingsFile)) return null;
                string backup = SettingsFile + ".corrupt." + DateTime.Now.ToString("yyyyMMddHHmmss") + ".bak";
                File.Copy(SettingsFile, backup, true);
                return backup;
            }
            catch
            {
                return null;
            }
        }

        internal static void LoadSettings()
        {
            LastConfigWasAutoRecovered = false;
            LastRecoveredBackupPath = null;

            string rawJson = null;
            if (File.Exists(SettingsFile))
            {
                try { rawJson = File.ReadAllText(SettingsFile); }
                catch { rawJson = null; }
            }

            if (string.IsNullOrWhiteSpace(rawJson))
            {
                if (File.Exists(SettingsFile))
                {
                    LastRecoveredBackupPath = BackupCorruptedSettingsFile();
                    LastConfigWasAutoRecovered = true;
                }
                ResetToDefaults();
                SaveSettings();
            }
            else if (rawJson.Contains("\"Color\":"))
            {
                try
                {
                    Options tmpJson = JsonConvert.DeserializeObject<Options>(rawJson);
                    if (tmpJson == null) throw new InvalidDataException("Empty migrated settings.");
                    tmpJson.Theme = Color.FromArgb(153, 102, 204);
                    CurrentOptions = tmpJson;
                }
                catch (Exception ex)
                {
                    Logger.LogError("OptionsHelper.LoadSettings-Migration", ex.Message, ex.StackTrace);
                    LastRecoveredBackupPath = BackupCorruptedSettingsFile();
                    LastConfigWasAutoRecovered = true;
                    ResetToDefaults();
                    SaveSettings();
                }
            }
            else
            {
                try
                {
                    Options loaded = JsonConvert.DeserializeObject<Options>(rawJson);
                    if (loaded == null) throw new InvalidDataException("Deserialized Options was null.");
                    CurrentOptions = loaded;
                }
                catch (Exception ex)
                {
                    Logger.LogError("OptionsHelper.LoadSettings-Recovery", ex.Message, ex.StackTrace);
                    LastRecoveredBackupPath = BackupCorruptedSettingsFile();
                    LastConfigWasAutoRecovered = true;
                    ResetToDefaults();
                    SaveSettings();
                }
            }

            // prevent options from corruption
            if (CurrentOptions.Theme == Color.Empty || CurrentOptions.Theme == Color.FromArgb(0, 0, 0, 0))
            {
                CurrentOptions.Theme = Color.FromArgb(153, 102, 204);
            }
            if (string.IsNullOrWhiteSpace(CurrentOptions.InternalDNS))
            {
                CurrentOptions.InternalDNS = Constants.INTERNAL_DNS;
            }

            LoadTranslation();
        }

        internal static void LoadTranslation()
        {
            // load proper translation list
            try
            {
                if (CurrentOptions.LanguageCode == LanguageCode.EN) TranslationList = JObject.Parse(Properties.Resources.EN);
                if (CurrentOptions.LanguageCode == LanguageCode.RU) TranslationList = JObject.Parse(Properties.Resources.RU);
                if (CurrentOptions.LanguageCode == LanguageCode.EL) TranslationList = JObject.Parse(Properties.Resources.EL);
                if (CurrentOptions.LanguageCode == LanguageCode.TR) TranslationList = JObject.Parse(Properties.Resources.TR);
                if (CurrentOptions.LanguageCode == LanguageCode.DE) TranslationList = JObject.Parse(Properties.Resources.DE);
                if (CurrentOptions.LanguageCode == LanguageCode.ES) TranslationList = JObject.Parse(Properties.Resources.ES);
                if (CurrentOptions.LanguageCode == LanguageCode.PT) TranslationList = JObject.Parse(Properties.Resources.PT);
                if (CurrentOptions.LanguageCode == LanguageCode.FR) TranslationList = JObject.Parse(Properties.Resources.FR);
                if (CurrentOptions.LanguageCode == LanguageCode.IT) TranslationList = JObject.Parse(Properties.Resources.IT);
                if (CurrentOptions.LanguageCode == LanguageCode.CN) TranslationList = JObject.Parse(Properties.Resources.CN);
                if (CurrentOptions.LanguageCode == LanguageCode.CZ) TranslationList = JObject.Parse(Properties.Resources.CZ);
                if (CurrentOptions.LanguageCode == LanguageCode.TW) TranslationList = JObject.Parse(Properties.Resources.TW);
                if (CurrentOptions.LanguageCode == LanguageCode.KO) TranslationList = JObject.Parse(Properties.Resources.KO);
                if (CurrentOptions.LanguageCode == LanguageCode.PL) TranslationList = JObject.Parse(Properties.Resources.PL);
                if (CurrentOptions.LanguageCode == LanguageCode.AR) TranslationList = JObject.Parse(Properties.Resources.AR);
                if (CurrentOptions.LanguageCode == LanguageCode.KU) TranslationList = JObject.Parse(Properties.Resources.KU);
                if (CurrentOptions.LanguageCode == LanguageCode.HU) TranslationList = JObject.Parse(Properties.Resources.HU);
                if (CurrentOptions.LanguageCode == LanguageCode.RO) TranslationList = JObject.Parse(Properties.Resources.RO);
                if (CurrentOptions.LanguageCode == LanguageCode.NL) TranslationList = JObject.Parse(Properties.Resources.NL);
                if (CurrentOptions.LanguageCode == LanguageCode.UA) TranslationList = JObject.Parse(Properties.Resources.UA);
                if (CurrentOptions.LanguageCode == LanguageCode.JA) TranslationList = JObject.Parse(Properties.Resources.JA);
                if (CurrentOptions.LanguageCode == LanguageCode.FA) TranslationList = JObject.Parse(Properties.Resources.FA);
                if (CurrentOptions.LanguageCode == LanguageCode.NE) TranslationList = JObject.Parse(Properties.Resources.NE);
                if (CurrentOptions.LanguageCode == LanguageCode.BG) TranslationList = JObject.Parse(Properties.Resources.BG);
                if (CurrentOptions.LanguageCode == LanguageCode.VN) TranslationList = JObject.Parse(Properties.Resources.VN);
                if (CurrentOptions.LanguageCode == LanguageCode.UR) TranslationList = JObject.Parse(Properties.Resources.UR);
                if (CurrentOptions.LanguageCode == LanguageCode.ID) TranslationList = JObject.Parse(Properties.Resources.ID);
                if (CurrentOptions.LanguageCode == LanguageCode.HR) TranslationList = JObject.Parse(Properties.Resources.HR);
            }
            catch (Exception ex)
            {
                Logger.LogError("Options.LoadTranslation", ex.Message, ex.StackTrace);
                TranslationList = JObject.Parse(Properties.Resources.EN);
            }
        }
    }
}
