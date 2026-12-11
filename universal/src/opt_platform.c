#include "opt_types.h"

#if OPT_TIER_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <psapi.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "user32.lib")
#elif OPT_TIER_POSIX
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include <dirent.h>
#include <netdb.h>
#endif

int opt_file_exists(const char *path)
{
    if (!path || !*path) return 0;
#if OPT_TIER_WIN32
    {
        DWORD a = GetFileAttributesA(path);
        return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY));
    }
#elif OPT_TIER_POSIX
    {
        struct stat st;
        return (stat(path, &st) == 0 && S_ISREG(st.st_mode));
    }
#else
    {
        FILE *fp = fopen(path, "rb");
        if (fp) { fclose(fp); return 1; }
        return 0;
    }
#endif
}

int opt_dir_exists(const char *path)
{
    if (!path || !*path) return 0;
#if OPT_TIER_WIN32
    {
        DWORD a = GetFileAttributesA(path);
        return (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY));
    }
#elif OPT_TIER_POSIX
    {
        struct stat st;
        return (stat(path, &st) == 0 && S_ISDIR(st.st_mode));
    }
#else
    (void)path;
    return 0;
#endif
}

#if OPT_TIER_POSIX
static int posix_cmd_exists(const char *cmd)
{
    const char *path_env = getenv("PATH");
    char copy[2048];
    char *tok, *save = NULL;
    if (!path_env || !cmd || !opt_is_safe_ident(cmd)) return 0;
    opt_str_copy(copy, sizeof(copy), path_env);
    tok = opt_strtok_r(copy, ":", &save);
    while (tok) {
        char full[512];
        snprintf(full, sizeof(full), "%s/%s", tok, cmd);
        if (access(full, X_OK) == 0) return 1;
        tok = opt_strtok_r(NULL, ":", &save);
    }
    return 0;
}
#endif

static const char *detect_compile_arch(void)
{
#if defined(_M_AMD64) || defined(__x86_64__)
    return "x86_64";
#elif defined(_M_ARM64) || defined(__aarch64__)
    return "arm64";
#elif defined(_M_IX86) || defined(__i386__)
    return "x86";
#elif defined(__riscv)
    return "riscv";
#elif defined(__powerpc64__) || defined(__ppc64__)
    return "ppc64";
#elif defined(__s390x__)
    return "s390x";
#elif defined(__wasm__)
    return "wasm32";
#else
    return "unknown";
#endif
}

void opt_detect_platform(OptPlatformInfo *info)
{
    memset(info, 0, sizeof(*info));
    opt_str_copy(info->arch, sizeof(info->arch), detect_compile_arch());
    opt_str_copy(info->hostname, sizeof(info->hostname), "localhost");

#if OPT_TIER_WIN32
    {
        DWORD host_len = (DWORD)sizeof(info->hostname);
        const char *progdata = getenv("ProgramData");
        const char *temp_env = getenv("TEMP");
        const char *windir = getenv("WINDIR");
        BOOL is_admin = FALSE;
        SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
        PSID admin_group = NULL;

        opt_str_copy(info->family, sizeof(info->family), "Windows");
        opt_str_copy(info->os_name, sizeof(info->os_name), "Microsoft Windows");
        opt_str_copy(info->os_version, sizeof(info->os_version), "Windows (Win32 Native)");
        opt_str_copy(info->init_system, sizeof(info->init_system), "Windows SCM");
        {
            const char *local_app = getenv("LOCALAPPDATA");
            const char *choco = getenv("ChocolateyInstall");
            char probe_bin[320];
            opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), "none");
            if (local_app) {
                snprintf(probe_bin, sizeof(probe_bin), "%s\\Microsoft\\WindowsApps\\winget.exe", local_app);
                if (opt_file_exists(probe_bin)) opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), "winget");
            }
            if (strcmp(info->pkg_manager, "none") == 0 && choco) {
                snprintf(probe_bin, sizeof(probe_bin), "%s\\bin\\choco.exe", choco);
                if (opt_file_exists(probe_bin)) opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), "choco");
            }
        }
        info->path_sep = ';';
        info->case_sensitive = 0;

        if (GetComputerNameA(info->hostname, &host_len)) {
            info->hostname[sizeof(info->hostname) - 1] = '\0';
        }
        if (AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_group)) {
            CheckTokenMembership(NULL, admin_group, &is_admin);
            FreeSid(admin_group);
        }
        info->is_elevated = is_admin ? 1 : 0;

        snprintf(info->config_dir, sizeof(info->config_dir), "%s\\Optimizer", progdata ? progdata : "C:\\ProgramData");
        opt_str_copy(info->temp_dir, sizeof(info->temp_dir), temp_env ? temp_env : "C:\\Windows\\Temp");
        snprintf(info->hosts_path, sizeof(info->hosts_path), "%s\\System32\\drivers\\etc\\hosts", windir ? windir : "C:\\Windows");

        /* Read exact Windows ProductName & CurrentBuild from Registry */
        {
            HKEY hkey = NULL;
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hkey) == ERROR_SUCCESS) {
                char prod[128] = {0}, build[32] = {0};
                DWORD sz1 = sizeof(prod), sz2 = sizeof(build);
                if (RegQueryValueExA(hkey, "ProductName", NULL, NULL, (LPBYTE)prod, &sz1) == ERROR_SUCCESS) {
                    RegQueryValueExA(hkey, "CurrentBuild", NULL, NULL, (LPBYTE)build, &sz2);
                    if (atoi(build) >= 22000 && strstr(prod, "Windows 10")) {
                        snprintf(info->os_version, sizeof(info->os_version), "Windows 11 (Build %s)", build);
                    } else if (build[0]) {
                        snprintf(info->os_version, sizeof(info->os_version), "%s (Build %s)", prod, build);
                    } else {
                        opt_str_copy(info->os_version, sizeof(info->os_version), prod);
                    }
                }
                RegCloseKey(hkey);
            }
        }

        info->capabilities =
            OPT_CAP_FILESYSTEM | OPT_CAP_ENV_PATH | OPT_CAP_HOSTS | OPT_CAP_EXEC |
            OPT_CAP_SOCKETS | OPT_CAP_DNS | OPT_CAP_SERVICES | OPT_CAP_PACKAGES |
            OPT_CAP_REGISTRY | OPT_CAP_WIN_FIREWALL | OPT_CAP_WIN_WMI | OPT_CAP_WIN_DISM |
            OPT_CAP_THREADS;
    }
#elif OPT_TIER_POSIX
    {
        struct utsname u;
        const char *home = getenv("HOME");
        const char *xdg = getenv("XDG_CONFIG_HOME");
        const char *tmp = getenv("TMPDIR");
        const char *pkgs[] = { "apt-get", "dnf", "yum", "pacman", "zypper", "apk", "brew", "pkg", "pkg_add", "pkgin", "pkgman", NULL };
        int i;

        memset(&u, 0, sizeof(u));
        if (uname(&u) == 0) {
            opt_str_copy(info->os_name, sizeof(info->os_name), u.sysname);
            snprintf(info->os_version, sizeof(info->os_version), "%s %s", u.sysname, u.release);
            opt_str_copy(info->arch, sizeof(info->arch), u.machine);
            opt_str_copy(info->hostname, sizeof(info->hostname), u.nodename);
        } else {
            opt_str_copy(info->os_name, sizeof(info->os_name), "POSIX");
            opt_str_copy(info->os_version, sizeof(info->os_version), "POSIX");
        }

        if (opt_str_istr(info->os_name, "darwin")) {
            opt_str_copy(info->family, sizeof(info->family), "macOS");
            info->case_sensitive = 0;
        } else if (opt_str_istr(info->os_name, "linux")) {
            if (opt_file_exists("/system/build.prop")) opt_str_copy(info->family, sizeof(info->family), "Android");
            else opt_str_copy(info->family, sizeof(info->family), "Linux");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "freebsd")) {
            opt_str_copy(info->family, sizeof(info->family), "FreeBSD");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "openbsd")) {
            opt_str_copy(info->family, sizeof(info->family), "OpenBSD");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "netbsd")) {
            opt_str_copy(info->family, sizeof(info->family), "NetBSD");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "sunos") || opt_str_istr(info->os_name, "solaris")) {
            opt_str_copy(info->family, sizeof(info->family), "Solaris");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "aix")) {
            opt_str_copy(info->family, sizeof(info->family), "AIX");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "hp-ux")) {
            opt_str_copy(info->family, sizeof(info->family), "HP-UX");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "haiku")) {
            opt_str_copy(info->family, sizeof(info->family), "Haiku");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "qnx")) {
            opt_str_copy(info->family, sizeof(info->family), "QNX");
            info->case_sensitive = 1;
        } else if (opt_str_istr(info->os_name, "os/390") || opt_str_istr(info->os_name, "z/os")) {
            opt_str_copy(info->family, sizeof(info->family), "z/OS");
            info->case_sensitive = 1;
        } else {
            opt_str_copy(info->family, sizeof(info->family), "GenericPosix");
            info->case_sensitive = 1;
        }

        info->path_sep = ':';
        info->is_elevated = (geteuid() == 0) ? 1 : 0;

        if (opt_dir_exists("/run/systemd/system") || posix_cmd_exists("systemctl"))
            opt_str_copy(info->init_system, sizeof(info->init_system), "systemd");
        else if (posix_cmd_exists("launchctl"))
            opt_str_copy(info->init_system, sizeof(info->init_system), "launchd");
        else if (posix_cmd_exists("rc-service"))
            opt_str_copy(info->init_system, sizeof(info->init_system), "openrc");
        else if (posix_cmd_exists("service") || opt_dir_exists("/etc/rc.d"))
            opt_str_copy(info->init_system, sizeof(info->init_system), "rc.d");
        else
            opt_str_copy(info->init_system, sizeof(info->init_system), "unknown");

        opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), "none");
        for (i = 0; pkgs[i]; i++) {
            if (posix_cmd_exists(pkgs[i])) {
                opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), pkgs[i]);
                break;
            }
        }

        if (xdg && *xdg) snprintf(info->config_dir, sizeof(info->config_dir), "%s/optimizer", xdg);
        else snprintf(info->config_dir, sizeof(info->config_dir), "%s/.config/optimizer", home ? home : "/tmp");
        opt_str_copy(info->temp_dir, sizeof(info->temp_dir), (tmp && *tmp) ? tmp : "/tmp");
        opt_str_copy(info->hosts_path, sizeof(info->hosts_path), "/etc/hosts");

        info->capabilities =
            OPT_CAP_FILESYSTEM | OPT_CAP_ENV_PATH | OPT_CAP_HOSTS | OPT_CAP_EXEC |
            OPT_CAP_SOCKETS | OPT_CAP_DNS | OPT_CAP_POSIX_PERMS | OPT_CAP_POSIX_INODES |
            OPT_CAP_POSIX_RESOLV | OPT_CAP_THREADS;
        if (opt_dir_exists("/proc")) info->capabilities |= OPT_CAP_POSIX_PROCFS;
        if (strcmp(info->init_system, "unknown") != 0) info->capabilities |= OPT_CAP_SERVICES;
        if (strcmp(info->pkg_manager, "none") != 0) info->capabilities |= OPT_CAP_PACKAGES;
        if (posix_cmd_exists("sysctl")) info->capabilities |= OPT_CAP_SYSCTL;
    }
#else
    /* Bare ISO C99 fallback: DOS, OS/2, AmigaOS, WASI, RTOS, or -DOPT_BARE_C99 */
    {
        const char *temp_env = getenv("TEMP");
        const char *tmp_env = getenv("TMP");
#if defined(__MSDOS__) || defined(__DOS__)
        opt_str_copy(info->family, sizeof(info->family), "DOS");
        info->path_sep = ';';
#elif defined(__OS2__)
        opt_str_copy(info->family, sizeof(info->family), "OS/2");
        info->path_sep = ';';
#elif defined(__AMIGA__)
        opt_str_copy(info->family, sizeof(info->family), "AmigaOS");
        info->path_sep = ';';
#elif defined(__wasi__)
        opt_str_copy(info->family, sizeof(info->family), "WASI");
        info->path_sep = ':';
#else
        opt_str_copy(info->family, sizeof(info->family), "BareC99");
        info->path_sep = getenv("COMSPEC") ? ';' : ':';
#endif
        opt_str_copy(info->os_name, sizeof(info->os_name), "ISO C99 Portable");
        opt_str_copy(info->os_version, sizeof(info->os_version), "ISO C99 Bare Runtime");
        opt_str_copy(info->init_system, sizeof(info->init_system), "none");
        opt_str_copy(info->pkg_manager, sizeof(info->pkg_manager), "none");
        opt_str_copy(info->config_dir, sizeof(info->config_dir), ".");
        opt_str_copy(info->temp_dir, sizeof(info->temp_dir), temp_env ? temp_env : (tmp_env ? tmp_env : "."));
        opt_str_copy(info->hosts_path, sizeof(info->hosts_path), info->path_sep == ';' ? "C:\\Windows\\System32\\drivers\\etc\\hosts" : "/etc/hosts");
        info->case_sensitive = (info->path_sep == ':');
        info->is_elevated = 0;
        info->capabilities = OPT_CAP_FILESYSTEM | OPT_CAP_ENV_PATH | OPT_CAP_HOSTS;
    }
#endif
}

void opt_get_process_metrics(uint64_t *ram_mb, int *handles_or_fds)
{
    if (ram_mb) *ram_mb = 0;
    if (handles_or_fds) *handles_or_fds = 0;

#if OPT_TIER_WIN32
    {
        PROCESS_MEMORY_COUNTERS pmc;
        HANDLE h = GetCurrentProcess();
        if (GetProcessMemoryInfo(h, &pmc, sizeof(pmc)) && ram_mb) {
            *ram_mb = (uint64_t)(pmc.WorkingSetSize / (1024ULL * 1024ULL));
        }
        if (handles_or_fds) {
            DWORD hcount = 0;
            if (GetProcessHandleCount(h, &hcount)) *handles_or_fds = (int)hcount;
        }
    }
#elif OPT_TIER_POSIX
    {
        FILE *fp = fopen("/proc/self/status", "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                if (strncmp(line, "VmRSS:", 6) == 0 && ram_mb) {
                    unsigned long kb = 0;
                    if (sscanf(line + 6, "%lu", &kb) == 1) *ram_mb = kb / 1024ULL;
                    break;
                }
            }
            fclose(fp);
        }
        if (handles_or_fds) {
            DIR *d = opendir("/proc/self/fd");
            if (d) {
                int count = 0;
                struct dirent *de;
                while ((de = readdir(d)) != NULL) {
                    if (de->d_name[0] != '.') count++;
                }
                closedir(d);
                *handles_or_fds = count;
            }
        }
    }
#endif
}

void opt_detect_hardware(const OptPlatformInfo *info, OptHardwareInfo *hw)
{
    memset(hw, 0, sizeof(*hw));
    hw->cpu_cores = 1;
    opt_get_process_metrics(&hw->proc_ram_mb, &hw->proc_handles);

#if OPT_TIER_WIN32
    {
        SYSTEM_INFO si;
        MEMORYSTATUSEX ms;
        ULARGE_INTEGER avail, total, free_b;
        GetSystemInfo(&si);
        hw->cpu_cores = (int)(si.dwNumberOfProcessors > 0 ? si.dwNumberOfProcessors : 1);
        ms.dwLength = sizeof(ms);
        if (GlobalMemoryStatusEx(&ms)) {
            hw->ram_total_mb = (uint64_t)(ms.ullTotalPhys / (1024ULL * 1024ULL));
            hw->ram_avail_mb = (uint64_t)(ms.ullAvailPhys / (1024ULL * 1024ULL));
        }
        if (GetDiskFreeSpaceExA("C:\\", &avail, &total, &free_b)) {
            hw->disk_total_gb = (uint64_t)(total.QuadPart / (1024ULL * 1024ULL * 1024ULL));
            hw->disk_free_gb = (uint64_t)(avail.QuadPart / (1024ULL * 1024ULL * 1024ULL));
        }
    }
#elif OPT_TIER_POSIX
    {
        long cores = sysconf(_SC_NPROCESSORS_ONLN);
        struct statvfs vfs;
        FILE *fp;
        if (cores > 0) hw->cpu_cores = (int)cores;

        fp = fopen("/proc/meminfo", "r");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                unsigned long kb = 0;
                if (strncmp(line, "MemTotal:", 9) == 0 && sscanf(line + 9, "%lu", &kb) == 1)
                    hw->ram_total_mb = kb / 1024ULL;
                else if (strncmp(line, "MemAvailable:", 13) == 0 && sscanf(line + 13, "%lu", &kb) == 1)
                    hw->ram_avail_mb = kb / 1024ULL;
            }
            fclose(fp);
        } else {
            /* macOS / FreeBSD / OpenBSD / NetBSD sysctl RAM fallback */
            char out[128];
            int rc = -1;
            if ((opt_run_command("sysctl -n hw.memsize 2>/dev/null", out, sizeof(out), &rc) && rc == 0 && out[0]) ||
                (opt_run_command("sysctl -n hw.physmem 2>/dev/null", out, sizeof(out), &rc) && rc == 0 && out[0])) {
                unsigned long long bytes = strtoull(out, NULL, 10);
                if (bytes > 0) hw->ram_total_mb = (uint64_t)(bytes / (1024ULL * 1024ULL));
            }
        }
        if (statvfs("/", &vfs) == 0) {
            uint64_t frsize = (uint64_t)(vfs.f_frsize > 0 ? vfs.f_frsize : vfs.f_bsize);
            hw->disk_total_gb = (uint64_t)((vfs.f_blocks * frsize) / (1024ULL * 1024ULL * 1024ULL));
            hw->disk_free_gb = (uint64_t)((vfs.f_bavail * frsize) / (1024ULL * 1024ULL * 1024ULL));
        }
    }
#endif
    (void)info;
}

int opt_run_command(const char *cmd, char *out, size_t out_cap, int *exit_code)
{
    if (out && out_cap > 0) out[0] = '\0';
    if (exit_code) *exit_code = -1;
    if (!cmd || !*cmd) return 0;

#if OPT_TIER_WIN32
    {
        FILE *fp = _popen(cmd, "r");
        OptBuf b;
        char chunk[512];
        int rc;
        if (!fp) return 0;
        opt_buf_init(&b, out, out_cap);
        while (fgets(chunk, sizeof(chunk), fp)) {
            if (out && out_cap > 0) opt_buf_append_str(&b, chunk);
        }
        rc = _pclose(fp);
        if (exit_code) *exit_code = rc;
        return 1;
    }
#elif OPT_TIER_POSIX
    {
        FILE *fp = popen(cmd, "r");
        OptBuf b;
        char chunk[512];
        int st;
        if (!fp) return 0;
        opt_buf_init(&b, out, out_cap);
        while (fgets(chunk, sizeof(chunk), fp)) {
            if (out && out_cap > 0) opt_buf_append_str(&b, chunk);
        }
        st = pclose(fp);
        if (exit_code) {
            if (st != -1 && WIFEXITED(st)) *exit_code = WEXITSTATUS(st);
            else *exit_code = -1;
        }
        return 1;
    }
#else
    return 0;
#endif
}

int opt_flush_dns_cache(const OptPlatformInfo *info)
{
    if (!info || !(info->capabilities & OPT_CAP_EXEC)) return 0;
#if OPT_TIER_WIN32
    {
        int rc = -1;
        char out[256];
        return opt_run_command("ipconfig /flushdns 2>&1", out, sizeof(out), &rc) && rc == 0;
    }
#elif OPT_TIER_POSIX
    {
        int rc = -1;
        char out[256];
        if (opt_str_icmp(info->family, "macOS") == 0)
            return opt_run_command("dscacheutil -flushcache 2>&1 && killall -HUP mDNSResponder 2>&1", out, sizeof(out), &rc) && rc == 0;
        if (opt_run_command("resolvectl flush-caches 2>&1", out, sizeof(out), &rc) && rc == 0) return 1;
        if (opt_run_command("systemd-resolve --flush-caches 2>&1", out, sizeof(out), &rc) && rc == 0) return 1;
        if (opt_run_command("nscd -i hosts 2>&1", out, sizeof(out), &rc) && rc == 0) return 1;
        return 0;
    }
#else
    return 0;
#endif
}

int opt_dns_lookup_ms(const char *host, uint64_t *latency_ms)
{
    uint64_t t0;
    if (latency_ms) *latency_ms = 0;
    if (!host || !opt_is_safe_ident(host)) return 0;

#if OPT_TIER_WIN32
    {
        WSADATA wsa;
        struct addrinfo hints, *res = NULL;
        int ok = 0;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 0;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        t0 = opt_now_ms();
        if (getaddrinfo(host, NULL, &hints, &res) == 0 && res != NULL) {
            ok = 1;
            freeaddrinfo(res);
        }
        if (latency_ms) *latency_ms = opt_now_ms() - t0;
        WSACleanup();
        return ok;
    }
#elif OPT_TIER_POSIX
    {
        struct addrinfo hints, *res = NULL;
        int ok = 0;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        t0 = opt_now_ms();
        if (getaddrinfo(host, NULL, &hints, &res) == 0 && res != NULL) {
            ok = 1;
            freeaddrinfo(res);
        }
        if (latency_ms) *latency_ms = opt_now_ms() - t0;
        return ok;
    }
#else
    (void)t0;
    return 0;
#endif
}
