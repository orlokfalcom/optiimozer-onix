using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Drawing.Text;
using System.Linq;

namespace Optimizer {
    internal static class FontHelper {
        internal static IEnumerable<string> GetAvailableFonts()
        {
            List<string> fonts = new List<string>();
            using (InstalledFontCollection collection = new InstalledFontCollection())
            {
                foreach (var family in collection.Families)
                {
                    try
                    {
                        fonts.Add(family.Name);
                    }
                    finally
                    {
                        family.Dispose();
                    }
                }
            }
            return fonts;
        }

        internal static void ChangeGlobalFont(string fontName)
        {
            if (string.IsNullOrWhiteSpace(fontName)) return;
            try
            {
                using (RegistryKey fontsKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts", true))
                {
                    if (fontsKey != null)
                    {
                        fontsKey.SetValue("Segoe UI (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Bold (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Bold Italic (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Italic (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Light (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Semibold (TrueType)", "");
                        fontsKey.SetValue("Segoe UI Symbol (TrueType)", "");
                    }
                }

                using (RegistryKey fontSubstitutesKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\FontSubstitutes", true))
                {
                    if (fontSubstitutesKey != null)
                    {
                        fontSubstitutesKey.SetValue("Segoe UI", fontName);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("FontHelper.ChangeGlobalFont", ex.Message, ex.StackTrace);
            }
        }

        internal static string GetCurrentGlobalFont()
        {
            try
            {
                using (RegistryKey fontSubstitutesKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\FontSubstitutes", false))
                {
                    return fontSubstitutesKey == null ? string.Empty : (fontSubstitutesKey.GetValue("Segoe UI", string.Empty) as string ?? string.Empty);
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("FontHelper.GetCurrentGlobalFont", ex.Message, ex.StackTrace);
                return string.Empty;
            }
        }

        internal static void RestoreDefaultGlobalFont()
        {
            try
            {
                using (RegistryKey fontsKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts", true))
                {
                    if (fontsKey != null)
                    {
                        fontsKey.SetValue("Segoe UI (TrueType)", "segoeui.ttf");
                        fontsKey.SetValue("Segoe UI Black (TrueType)", "seguibl.ttf");
                        fontsKey.SetValue("Segoe UI Black Italic (TrueType)", "seguibli.ttf");
                        fontsKey.SetValue("Segoe UI Bold (TrueType)", "segoeuib.ttf");
                        fontsKey.SetValue("Segoe UI Bold Italic (TrueType)", "segoeuiz.ttf");
                        fontsKey.SetValue("Segoe UI Emoji (TrueType)", "seguiemj.ttf");
                        fontsKey.SetValue("Segoe UI Historic (TrueType)", "seguihis.ttf");
                        fontsKey.SetValue("Segoe UI Italic (TrueType)", "segoeuii.ttf");
                        fontsKey.SetValue("Segoe UI Light (TrueType)", "segoeuil.ttf");
                        fontsKey.SetValue("Segoe UI Light Italic (TrueType)", "seguili.ttf");
                        fontsKey.SetValue("Segoe UI Semibold (TrueType)", "seguisb.ttf");
                        fontsKey.SetValue("Segoe UI Semibold Italic (TrueType)", "seguisbi.ttf");
                        fontsKey.SetValue("Segoe UI Semilight (TrueType)", "segoeuisl.ttf");
                        fontsKey.SetValue("Segoe UI Semilight Italic (TrueType)", "seguisli.ttf");
                        fontsKey.SetValue("Segoe UI Symbol (TrueType)", "seguisym.ttf");
                        fontsKey.SetValue("Segoe MDL2 Assets (TrueType)", "segmdl2.ttf");
                        fontsKey.SetValue("Segoe Print (TrueType)", "segoepr.ttf");
                        fontsKey.SetValue("Segoe Print Bold (TrueType)", "segoeprb.ttf");
                        fontsKey.SetValue("Segoe Script (TrueType)", "segoesc.ttf");
                        fontsKey.SetValue("Segoe Script Bold (TrueType)", "segoescb.ttf");
                    }
                }

                using (RegistryKey fontSubstitutesKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\FontSubstitutes", true))
                {
                    if (fontSubstitutesKey != null)
                    {
                        fontSubstitutesKey.DeleteValue("Segoe UI", false);
                    }
                }
            }
            catch (Exception ex)
            {
                Logger.LogError("FontHelper.RestoreDefaultGlobalFont", ex.Message, ex.StackTrace);
            }
        }
    }
}
