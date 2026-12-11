using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;

namespace Optimizer {
    internal static class CleanHelper {
        [DllImport("Shell32.dll", CharSet = CharSet.Unicode)]
        static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, RecycleFlag dwFlags);

        // SYSTEM FOLDERS
        internal static readonly string System32Folder = Environment.GetFolderPath(Environment.SpecialFolder.System);
        internal static readonly string TempFolder = Path.GetTempPath();
        internal static readonly string ProfileAppDataRoaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        internal static readonly string ProgramData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        internal static readonly string ProfileAppDataLocal = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        internal static readonly string OSDriveWindows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

        // INTERNET EXPLORER CACHE
        static string[] ieCache =
        {
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\INetCache\\IE"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WebCache.old")
        };

        // CHROME FOLDERS
        static string chromeFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData\\Local\\Google\\Chrome\\User Data");
        static string[] chromeUserDataCacheDirs = { "Default\\Cache", "Default\\Code Cache\\", "Default\\GPUCache\\", "ShaderCache", "Default\\Service Worker\\CacheStorage\\", "Default\\Service Worker\\ScriptCache\\", "GrShaderCache\\GPUCache\\", "Default\\File System\\", "Default\\JumpListIconsMostVisited\\", "Default\\JumpListIconsRecentClosed\\", "Default\\Service Worker\\Database" };
        static string chromePasswordsDir = Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Login Data");
        static string[] chromeSessionDirs =
        {
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Sessions"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Session Storage"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Extension State"),
        };
        static string[] chromeCookiesDirs =
        {
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\IndexedDB"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Cookies"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\Cookies-journal")
        };
        static string[] chromeHistoryDirs =
        {
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\History"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\History Provider Cache"),
            Path.Combine(ProfileAppDataLocal, "Google\\Chrome\\User Data\\Default\\History-journal")
        };

        // FIREFOX FOLDERS
        static string firefoxRoaming = Path.Combine(ProfileAppDataRoaming, "Mozilla\\Firefox\\Profiles");
        static string firefoxLocal = Path.Combine(ProfileAppDataLocal, "Mozilla\\Firefox\\Profiles");

        // EDGE FOLDERS
        static string edgeHistory = Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\History");
        static string[] edgeCookies =
        {
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Cookies"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\IndexedDB"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Local Storage")
        };
        static string[] edgeSession =
        {
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Sessions"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Session Storage"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Extension State"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Local Extension Settings"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Local Storage")
        };
        static string[] edgeCache =
        {
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Cache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Code Cache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\GPUCache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\ShaderCache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Service Worker\\CacheStorage"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Service Worker\\ScriptCache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\GrShaderCache\\GPUCache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Service Worker\\Database"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\Service Worker"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\LocalCache"),
            Path.Combine(ProfileAppDataLocal, "Microsoft\\Edge\\User Data\\Default\\#!001\\Cache")
        };

        // BRAVE FOLDERS
        static string braveFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData\\Local\\BraveSoftware\\Brave-Browser\\User Data");
        static string[] braveUserDataCacheDirs = { "Default\\Cache", "Default\\Code Cache\\", "Default\\GPUCache\\", "ShaderCache", "Default\\Service Worker\\CacheStorage\\", "Default\\Service Worker\\ScriptCache\\", "GrShaderCache\\GPUCache\\", "Default\\File System\\", "Default\\JumpListIconsMostVisited\\", "Default\\JumpListIconsRecentClosed\\", "Default\\Service Worker\\Database" };
        static string bravePasswordsDir = Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Login Data");
        static string[] braveSessionDirs =
        {
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Sessions"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Session Storage"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Extension State"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Local Storage"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\IndexedDB"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Service Worker")
        };
        static string[] braveCookiesDirs =
        {
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\IndexedDB"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Cookies"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Cookies-journal"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Local Storage")
        };
        static string[] braveHistoryDirs =
        {
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\History"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\History Provider Cache"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\History-journal"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Top Sites"),
            Path.Combine(ProfileAppDataLocal, "BraveSoftware\\Brave-Browser\\User Data\\Default\\Visited Links")
        };


        internal static List<string> PreviewCleanList = new List<string>();

        internal static ByteSize PreviewSizeToBeFreed = new ByteSize(0);

        internal static void PreviewFolder(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try
            {
                if (File.Exists(path))
                {
                    PreviewCleanList.Add(path);
                    return;
                }

                if (!Directory.Exists(path)) return;

                Stack<string> pending = new Stack<string>();
                pending.Push(path);
                while (pending.Count > 0)
                {
                    string current = pending.Pop();
                    try
                    {
                        foreach (string file in Directory.EnumerateFiles(current))
                        {
                            PreviewCleanList.Add(file);
                        }
                    }
                    catch { }

                    try
                    {
                        foreach (string dir in Directory.EnumerateDirectories(current))
                        {
                            PreviewCleanList.Add(dir);
                            pending.Push(dir);
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }

        internal static void Clean()
        {
            List<string> dirs = new List<string>();
            foreach (string x in PreviewCleanList)
            {
                try
                {
                    if (File.Exists(x)) File.Delete(x);
                    else if (Directory.Exists(x)) dirs.Add(x);
                }
                catch { continue; }
            }

            // Delete deepest subdirectories first so parent directories succeed
            dirs.Sort((a, b) => b.Length.CompareTo(a.Length));
            foreach (string dir in dirs)
            {
                try
                {
                    if (Directory.Exists(dir)) Directory.Delete(dir, false);
                }
                catch { continue; }
            }
        }

        internal static void EmptyRecycleBin()
        {
            SHEmptyRecycleBin(IntPtr.Zero, null, RecycleFlag.SHERB_NOSOUND | RecycleFlag.SHERB_NOCONFIRMATION);
        }

        internal static void PreviewTemp()
        {
            PreviewFolder(TempFolder);
            PreviewSizeToBeFreed += CalculateSize(TempFolder);
        }

        internal static void PreviewMinidumps()
        {
            PreviewFolder(Path.Combine(OSDriveWindows, "Minidump"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(OSDriveWindows, "Minidump"));
        }

        internal static void PreviewErrorReports()
        {
            PreviewFolder(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ReportArchive"));
            PreviewFolder(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ReportQueue"));
            PreviewFolder(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\Temp"));
            PreviewFolder(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ERC"));
            PreviewFolder(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ReportArchive"));
            PreviewFolder(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ReportQueue"));
            PreviewFolder(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\Temp"));
            PreviewFolder(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ERC"));

            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ReportArchive"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ReportQueue"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\Temp"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProfileAppDataLocal, "Microsoft\\Windows\\WER\\ERC"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ReportArchive"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ReportQueue"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\Temp"));
            PreviewSizeToBeFreed += CalculateSize(Path.Combine(ProgramData, "Microsoft\\Windows\\WER\\ERC"));
        }

        internal static ByteSize CalculateSize(string fileOrFolder)
        {
            long bytes = 0;
            if (string.IsNullOrWhiteSpace(fileOrFolder)) return new ByteSize(0);

            try
            {
                if (Directory.Exists(fileOrFolder))
                {
                    Stack<string> pending = new Stack<string>();
                    pending.Push(fileOrFolder);
                    while (pending.Count > 0)
                    {
                        string current = pending.Pop();
                        try
                        {
                            foreach (string file in Directory.EnumerateFiles(current))
                            {
                                try { bytes += new FileInfo(file).Length; } catch { }
                            }
                        }
                        catch { }

                        try
                        {
                            foreach (string dir in Directory.EnumerateDirectories(current))
                            {
                                pending.Push(dir);
                            }
                        }
                        catch { }
                    }
                }
                else if (File.Exists(fileOrFolder))
                {
                    bytes = new FileInfo(fileOrFolder).Length;
                }
            }
            catch { }

            return ByteSize.FromBytes(bytes);
        }

        internal static void PreviewEdgeClean(bool cache, bool cookies, bool seachHistory, bool session)
        {
            if (cache)
            {
                foreach (string x in edgeCache)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (cookies)
            {
                foreach (string x in edgeCookies)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (seachHistory)
            {
                PreviewFolder(edgeHistory);
                PreviewSizeToBeFreed += CalculateSize(edgeHistory);
            }

            if (session)
            {
                foreach (string x in edgeSession)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }
        }

        internal static void PreviewInternetExplorerCache()
        {
            foreach (string x in ieCache)
            {
                PreviewFolder(x);
                PreviewSizeToBeFreed += CalculateSize(x);
            }
        }

        internal static void PreviewFireFoxClean(bool cache, bool cookies, bool searchHistory)
        {
            if (Directory.Exists(firefoxRoaming))
            {
                foreach (string x in Directory.EnumerateDirectories(firefoxRoaming))
                {
                    if (x.ToLowerInvariant().Contains("release"))
                    {
                        if (cookies)
                        {
                            PreviewFolder(Path.Combine(x, "cookies.sqlite"));
                            PreviewSizeToBeFreed += CalculateSize(Path.Combine(x, "cookies.sqlite"));
                        }

                        if (searchHistory)
                        {
                            PreviewFolder(Path.Combine(x, "places.sqlite"));
                            PreviewSizeToBeFreed += CalculateSize(Path.Combine(x, "places.sqlite"));
                        }

                        if (cache)
                        {
                            PreviewFolder(Path.Combine(x, "shader-cache"));
                            PreviewSizeToBeFreed += CalculateSize(Path.Combine(x, "shader-cache"));
                        }
                    }
                }
            }

            if (cache)
            {
                if (Directory.Exists(firefoxLocal))
                {
                    foreach (string x in Directory.EnumerateDirectories(firefoxLocal))
                    {
                        if (x.ToLowerInvariant().Contains("release"))
                        {
                            PreviewFolder(Path.Combine(x, "cache2"));
                            PreviewSizeToBeFreed += CalculateSize(Path.Combine(x, "cache2"));
                        }
                    }
                }
            }
        }

        internal static void PreviewBraveClean(bool cache, bool cookies, bool searchHistory, bool session, bool passwords)
        {
            if (cache)
            {
                foreach (string x in braveUserDataCacheDirs)
                {
                    PreviewFolder(Path.Combine(braveFolder, x));
                    PreviewSizeToBeFreed += CalculateSize(Path.Combine(braveFolder, x));
                }
            }

            if (session)
            {
                foreach (string x in braveSessionDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (cookies)
            {
                foreach (string x in braveCookiesDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (searchHistory)
            {
                foreach (string x in braveHistoryDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (passwords)
            {
                PreviewFolder(bravePasswordsDir);
                PreviewSizeToBeFreed += CalculateSize(bravePasswordsDir);
            }
        }

        internal static void PreviewChromeClean(bool cache, bool cookies, bool searchHistory, bool session, bool passwords)
        {
            if (cache)
            {
                foreach (string x in chromeUserDataCacheDirs)
                {
                    PreviewFolder(Path.Combine(chromeFolder, x));
                    PreviewSizeToBeFreed += CalculateSize(Path.Combine(chromeFolder, x));
                }
            }

            if (session)
            {
                foreach (string x in chromeSessionDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (cookies)
            {
                foreach (string x in chromeCookiesDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (searchHistory)
            {
                foreach (string x in chromeHistoryDirs)
                {
                    PreviewFolder(x);
                    PreviewSizeToBeFreed += CalculateSize(x);
                }
            }

            if (passwords)
            {
                PreviewFolder(chromePasswordsDir);
                PreviewSizeToBeFreed += CalculateSize(chromePasswordsDir);
            }
        }

        public sealed class DeepCleanupCategory {
            public string Id { get; set; }
            public string Name { get; set; }
            public long Bytes { get; set; }
            public double Megabytes { get { return Math.Round(Bytes / (1024.0 * 1024.0), 1); } }
            public List<string> Paths { get; set; } = new List<string>();
        }

        public sealed class DeepCleanupSummary {
            public long TotalBytes { get; set; }
            public double TotalMegabytes { get { return Math.Round(TotalBytes / (1024.0 * 1024.0), 1); } }
            public List<DeepCleanupCategory> Categories { get; set; } = new List<DeepCleanupCategory>();
        }

        /// <summary>
        /// Cleaner 2.0: Safe preview of reclaimable space across DirectX/GPU shader caches,
        /// developer package caches (npm/pip/NuGet/winget), modern browsers, and temp directories.
        /// </summary>
        internal static DeepCleanupSummary PreviewDeepCleanup()
        {
            DeepCleanupSummary summary = new DeepCleanupSummary();
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) ?? string.Empty;

            var specs = new[]
            {
                Tuple.Create("GPU_SHADERS", "DirectX, NVIDIA & AMD Shader Caches", new[] {
                    Path.Combine(ProfileAppDataLocal, "D3DSCache"),
                    Path.Combine(ProfileAppDataLocal, "NVIDIA", "DXCache"),
                    Path.Combine(ProfileAppDataLocal, "NVIDIA", "GLCache"),
                    Path.Combine(ProfileAppDataLocal, "AMD", "DxCache")
                }),
                Tuple.Create("DEV_CACHES", "Developer Package Caches (npm, pip, NuGet, winget)", new[] {
                    Path.Combine(ProfileAppDataLocal, "npm-cache"),
                    Path.Combine(ProfileAppDataRoaming, "npm-cache"),
                    Path.Combine(ProfileAppDataLocal, "pip", "Cache"),
                    Path.Combine(userProfile, ".nuget", "packages"),
                    Path.Combine(ProfileAppDataLocal, "Temp", "WinGet")
                }),
                Tuple.Create("BROWSERS_EXTRA", "Modern Browser Caches (Edge, Brave, Vivaldi, Opera)", new[] {
                    Path.Combine(ProfileAppDataLocal, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Cache"),
                    Path.Combine(ProfileAppDataLocal, "Vivaldi", "User Data", "Default", "Cache"),
                    Path.Combine(ProfileAppDataLocal, "Opera Software", "Opera Stable", "Cache"),
                    Path.Combine(ProfileAppDataLocal, "Microsoft", "Edge", "User Data", "Default", "Cache")
                }),
                Tuple.Create("SYS_TEMP_WER", "System Temp, User Temp & Windows Error Reports", new[] {
                    TempFolder,
                    SystemTempFolder,
                    Path.Combine(ProfileAppDataLocal, "Microsoft", "Windows", "WER", "ReportArchive"),
                    Path.Combine(ProgramData, "Microsoft", "Windows", "WER", "ReportArchive")
                })
            };

            foreach (var sp in specs)
            {
                DeepCleanupCategory cat = new DeepCleanupCategory { Id = sp.Item1, Name = sp.Item2 };
                foreach (string p in sp.Item3)
                {
                    if (!string.IsNullOrWhiteSpace(p) && Directory.Exists(p))
                    {
                        long sz = (long)CalculateSize(p).Bytes;
                        cat.Bytes += sz;
                        cat.Paths.Add(p);
                    }
                }
                summary.TotalBytes += cat.Bytes;
                summary.Categories.Add(cat);
            }

            return summary;
        }

        internal static long ExecuteSafeDeepCleanup(bool includeWinSxS = false)
        {
            DeepCleanupSummary preview = PreviewDeepCleanup();
            long freed = 0;
            foreach (DeepCleanupCategory cat in preview.Categories)
            {
                if (cat.Id == "DEV_CACHES") continue; // Skip .nuget global packages unless explicitly cleaned; clean only temp/shaders/browsers
                foreach (string dir in cat.Paths)
                {
                    long before = (long)CalculateSize(dir).Bytes;
                    try
                    {
                        foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
                        {
                            try { File.Delete(file); } catch { }
                        }
                        foreach (string sub in Directory.EnumerateDirectories(dir, "*", SearchOption.TopDirectoryOnly))
                        {
                            try { Directory.Delete(sub, true); } catch { }
                        }
                    }
                    catch { }
                    long after = (long)CalculateSize(dir).Bytes;
                    if (before > after) freed += (before - after);
                }
            }

            if (includeWinSxS && PlatformManager.IsWindows && Utilities.IsAdmin())
            {
                Utilities.RunCommandWithOutput("dism.exe /Online /Cleanup-Image /StartComponentCleanup", 300000);
            }
            return freed;
        }
    }
}
