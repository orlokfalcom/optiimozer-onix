#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "opt_platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ctype.h>

#if defined(OPT_OS_WINDOWS)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #include <direct.h>
  #include <process.h>
  #include <sys/stat.h>
  #pragma comment(lib, "ws2_32.lib")
  #pragma comment(lib, "advapi32.lib")
#elif defined(OPT_OS_POSIX)
  #include <unistd.h>
  #include <sys/types.h>
  #include <sys/stat.h>
  #include <sys/utsname.h>
  #include <sys/statvfs.h>
  #include <sys/socket.h>
  #include <sys/wait.h>
  #include <netdb.h>
  #include <arpa/inet.h>
  #include <fcntl.h>
  #include <errno.h>
  #if defined(OPT_OS_MACOS) || defined(OPT_OS_FREEBSD) || defined(OPT_OS_OPENBSD) || defined(OPT_OS_NETBSD)
    #include <sys/sysctl.h>
  #endif
#endif

static OptPlatformInfo g_platform;
static int g_platform_inited = 0;
static unsigned int g_tmp_seq = 0;

static void safe_copy(char *dst, size_t dst_size, const char *src) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void trim_crlf(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\r' || s[n - 1] == '\n' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

static void strip_trailing_sep(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 1 && (s[n - 1] == '/' || s[n - 1] == '\\')) {
        if (n == 3 && s[1] == ':') break; /* preserve "C:\" */
        s[--n] = '\0';
    }
}

static int is_safe_ip_str(const char *s) {
    if (!s || !s[0] || strlen(s) > 64) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isxdigit(c) || c == '.' || c == ':')) return 0;
    }
    return 1;
}

static int is_safe_ident(const char *s, int allow_space) {
    if (!s || !s[0] || strlen(s) > 128) return 0;
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '@' || (allow_space && c == ' ')) continue;
        return 0;
    }
    return 1;
}

uint64_t opt_time_ms(void) {
#if defined(OPT_OS_WINDOWS)
    LARGE_INTEGER freq, counter;
    if (QueryPerformanceFrequency(&freq) && QueryPerformanceCounter(&counter) && freq.QuadPart > 0) {
        uint64_t f = (uint64_t)freq.QuadPart;
        uint64_t c = (uint64_t)counter.QuadPart;
        return (c / f) * 1000ULL + ((c % f) * 1000ULL) / f;
    }
    return (uint64_t)GetTickCount64();
#elif defined(OPT_OS_POSIX) && defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return (uint64_t)time(NULL) * 1000ULL;
#else
    return (uint64_t)((double)clock() * 1000.0 / (double)CLOCKS_PER_SEC);
#endif
}

void opt_sleep_ms(uint32_t ms) {
#if defined(OPT_OS_WINDOWS)
    Sleep(ms);
#elif defined(OPT_OS_POSIX)
    usleep((useconds_t)ms * 1000U);
#else
    uint64_t target = opt_time_ms() + ms;
    while (opt_time_ms() < target) { /* busy wait fallback on bare C99 */ }
#endif
}

int opt_file_exists(const char *path) {
    if (!path || !path[0]) return 0;
#if defined(OPT_OS_WINDOWS)
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY));
#elif defined(OPT_OS_POSIX)
    struct stat st;
    return (stat(path, &st) == 0 && S_ISREG(st.st_mode));
#else
    FILE *f = fopen(path, "rb");
    if (f) { fclose(f); return 1; }
    return 0;
#endif
}

int opt_dir_exists(const char *path) {
    if (!path || !path[0]) return 0;
#if defined(OPT_OS_WINDOWS)
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY));
#elif defined(OPT_OS_POSIX)
    struct stat st;
    return (stat(path, &st) == 0 && S_ISDIR(st.st_mode));
#else
    return 0;
#endif
}

int opt_mkdir_p(const char *path) {
    if (!path || !path[0]) return 0;
    char tmp[512];
    safe_copy(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\')) {
        tmp[--len] = '\0';
    }
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
            char saved = tmp[i];
            tmp[i] = '\0';
#if defined(OPT_OS_WINDOWS)
            if (!(i == 2 && tmp[1] == ':')) _mkdir(tmp);
#elif defined(OPT_OS_POSIX)
            mkdir(tmp, 0755);
#endif
            tmp[i] = saved;
        }
    }
#if defined(OPT_OS_WINDOWS)
    _mkdir(tmp);
    return opt_dir_exists(tmp);
#elif defined(OPT_OS_POSIX)
    mkdir(tmp, 0755);
    return opt_dir_exists(tmp);
#else
    return 1;
#endif
}

int opt_copy_file(const char *src, const char *dst) {
    if (!src || !dst) return 0;
    FILE *in = fopen(src, "rb");
    if (!in) return 0;
    FILE *out = fopen(dst, "wb");
    if (!out) { fclose(in); return 0; }
    char buf[8192];
    size_t n;
    int ok = 1;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) { ok = 0; break; }
    }
    if (ferror(in)) ok = 0;
    fclose(in);
    if (fclose(out) != 0) ok = 0;
    return ok;
}

int opt_atomic_write(const char *path, const char *data, size_t len) {
    if (!path || !data) return 0;
    char tmp[600];
    unsigned long pid_val = 0;
#if defined(OPT_OS_WINDOWS)
    pid_val = (unsigned long)GetCurrentProcessId();
#elif defined(OPT_OS_POSIX)
    pid_val = (unsigned long)getpid();
#endif
    snprintf(tmp, sizeof(tmp), "%s.%lu.%u.opt.tmp", path, pid_val, ++g_tmp_seq);
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        /* fallback direct write if directory blocks temp file creation */
        f = fopen(path, "wb");
        if (!f) return 0;
        size_t w = fwrite(data, 1, len, f);
        int cl = fclose(f);
        return (w == len && cl == 0);
    }
    size_t written = fwrite(data, 1, len, f);
    fflush(f);
    if (fclose(f) != 0 || written != len) {
        remove(tmp);
        return 0;
    }
#if defined(OPT_OS_WINDOWS)
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        remove(path);
        if (rename(tmp, path) != 0) { remove(tmp); return 0; }
    }
#else
    if (rename(tmp, path) != 0) {
        remove(tmp);
        return 0;
    }
#endif
    return 1;
}

int opt_run_cmd(const char *cmd, OptCommandResult *out) {
    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    out->exit_code = -1;
    if (!cmd || !cmd[0]) return 0;

#if defined(OPT_OS_WINDOWS)
    FILE *fp = _popen(cmd, "r");
    if (!fp) return 0;
    size_t total = 0;
    char chunk[256];
    while (fgets(chunk, (int)sizeof(chunk), fp) != NULL) {
        size_t clen = strlen(chunk);
        if (total + clen < sizeof(out->output) - 1) {
            memcpy(out->output + total, chunk, clen);
            total += clen;
        }
    }
    out->output[total] = '\0';
    out->exit_code = _pclose(fp);
    trim_crlf(out->output);
    return (out->exit_code == 0);
#elif defined(OPT_OS_POSIX)
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;
    size_t total = 0;
    char chunk[256];
    while (fgets(chunk, (int)sizeof(chunk), fp) != NULL) {
        size_t clen = strlen(chunk);
        if (total + clen < sizeof(out->output) - 1) {
            memcpy(out->output + total, chunk, clen);
            total += clen;
        }
    }
    out->output[total] = '\0';
    int status = pclose(fp);
    out->exit_code = (status != -1 && WIFEXITED(status)) ? WEXITSTATUS(status) : -1;
    trim_crlf(out->output);
    return (out->exit_code == 0);
#else
    (void)cmd;
    safe_copy(out->output, sizeof(out->output), "shell execution unavailable in bare ISO C99 mode");
    return 0;
#endif
}

void opt_json_escape(const char *src, char *dst, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 7 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        switch (c) {
            case '\"': dst[j++] = '\\'; dst[j++] = '\"'; break;
            case '\\': dst[j++] = '\\'; dst[j++] = '\\'; break;
            case '\b': dst[j++] = '\\'; dst[j++] = 'b'; break;
            case '\f': dst[j++] = '\\'; dst[j++] = 'f'; break;
            case '\n': dst[j++] = '\\'; dst[j++] = 'n'; break;
            case '\r': dst[j++] = '\\'; dst[j++] = 'r'; break;
            case '\t': dst[j++] = '\\'; dst[j++] = 't'; break;
            default:
                if (c < 0x20) {
                    int n = snprintf(dst + j, dst_size - j, "\\u%04x", (unsigned int)c);
                    if (n > 0 && j + (size_t)n < dst_size) j += (size_t)n;
                } else {
                    dst[j++] = (char)c;
                }
                break;
        }
    }
    dst[j] = '\0';
}

void opt_capabilities_to_str(uint64_t caps, char *buf, size_t buf_size) {
    static const struct { uint64_t bit; const char *name; } table[] = {
        { OPT_CAP_FILESYSTEM,      "FileSystem" },
        { OPT_CAP_HOSTS_FILE,      "HostsFile" },
        { OPT_CAP_ENV_VARS,        "EnvVars" },
        { OPT_CAP_SHELL_EXEC,      "ShellExec" },
        { OPT_CAP_NETWORK_SOCKETS, "NetworkSockets" },
        { OPT_CAP_DNS_CONTROL,     "DnsControl" },
        { OPT_CAP_SERVICES,        "Services" },
        { OPT_CAP_STARTUP,         "Startup" },
        { OPT_CAP_HARDWARE,        "Hardware" },
        { OPT_CAP_FILE_LOCKS,      "FileLocks" },
        { OPT_CAP_CLEANER,         "Cleaner" },
        { OPT_CAP_PACKAGES,        "Packages" },
        { OPT_CAP_SYSCTL,          "Sysctl" },
        { OPT_CAP_WIN_REGISTRY,    "WinRegistry" },
        { OPT_CAP_WIN_FIREWALL,    "WinFirewall" },
        { OPT_CAP_POSIX_PERMS,     "PosixPerms" },
        { OPT_CAP_THREADS,         "ParallelThreads" },
        { OPT_CAP_HTTP_SERVER,     "EmbeddedWebServer" },
        { OPT_CAP_ANSI_TUI,        "AnsiTUI" }
    };
    if (!buf || buf_size == 0) return;
    buf[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((caps & table[i].bit) == table[i].bit) {
            int n = snprintf(buf + pos, buf_size - pos, "%s%s", pos > 0 ? ", " : "", table[i].name);
            if (n > 0 && pos + (size_t)n < buf_size) pos += (size_t)n;
            else break;
        }
    }
}

static const char *detect_compile_arch(void) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__amd64__)
    return "x86_64";
#elif defined(__aarch64__) || defined(_M_ARM64)
    return "arm64";
#elif defined(__i386__) || defined(_M_IX86)
    return "x86";
#elif defined(__arm__) || defined(_M_ARM)
    return "arm32";
#elif defined(__riscv) && (__riscv_xlen == 64)
    return "riscv64";
#elif defined(__riscv)
    return "riscv32";
#elif defined(__powerpc64__) || defined(__ppc64__)
    return "ppc64";
#elif defined(__powerpc__) || defined(__ppc__)
    return "ppc32";
#elif defined(__s390x__)
    return "s390x";
#elif defined(__sparc__)
    return "sparc";
#elif defined(__mips__)
    return "mips";
#elif defined(__m68k__)
    return "m68k";
#elif defined(__wasm64__)
    return "wasm64";
#elif defined(__wasm32__)
    return "wasm32";
#else
    return (sizeof(void *) == 8) ? "generic-64" : "generic-32";
#endif
}

#if defined(OPT_OS_WINDOWS)
static int win_is_elevated(void) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return 0;
    TOKEN_ELEVATION elev;
    DWORD size = sizeof(elev);
    int elevated = 0;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &size)) {
        elevated = elev.TokenIsElevated ? 1 : 0;
    }
    CloseHandle(token);
    return elevated;
}

int opt_win_reg_read_dword(int hklm, const char *subkey, const char *value_name, uint32_t *out_val) {
    HKEY root = hklm ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = NULL;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    DWORD type = 0, size = sizeof(uint64_t);
    uint64_t data = 0;
    LONG rc = RegQueryValueExA(key, value_name, NULL, &type, (LPBYTE)&data, &size);
    RegCloseKey(key);
    if (rc == ERROR_SUCCESS && (type == REG_DWORD || type == REG_QWORD)) {
        if (out_val) *out_val = (uint32_t)data;
        return 1;
    }
    return 0;
}

int opt_win_reg_write_dword(int hklm, const char *subkey, const char *value_name, uint32_t val) {
    HKEY root = hklm ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = NULL;
    if (RegCreateKeyExA(root, subkey, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL) != ERROR_SUCCESS) return 0;
    DWORD d = (DWORD)val;
    LONG rc = RegSetValueExA(key, value_name, 0, REG_DWORD, (const BYTE *)&d, sizeof(d));
    RegCloseKey(key);
    return (rc == ERROR_SUCCESS);
}

int opt_win_reg_read_string(int hklm, const char *subkey, const char *value_name, char *out_buf, size_t out_size) {
    if (!out_buf || out_size == 0) return 0;
    HKEY root = hklm ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = NULL;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) return 0;
    DWORD type = 0, size = (DWORD)(out_size - 1);
    LONG rc = RegQueryValueExA(key, value_name, NULL, &type, (LPBYTE)out_buf, &size);
    RegCloseKey(key);
    if (rc == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ)) {
        if (size < out_size) out_buf[size] = '\0';
        else out_buf[out_size - 1] = '\0';
        return 1;
    }
    return 0;
}

int opt_win_reg_delete_value(int hklm, const char *subkey, const char *value_name) {
    HKEY root = hklm ? HKEY_LOCAL_MACHINE : HKEY_CURRENT_USER;
    HKEY key = NULL;
    if (RegOpenKeyExA(root, subkey, 0, KEY_SET_VALUE, &key) != ERROR_SUCCESS) return 0;
    LONG rc = RegDeleteValueA(key, value_name);
    RegCloseKey(key);
    return (rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND);
}
#endif

void opt_platform_init(OptPlatformInfo *info) {
    if (!info) return;
    memset(info, 0, sizeof(*info));
    safe_copy(info->arch, sizeof(info->arch), detect_compile_arch());
    info->is_64bit = (sizeof(void *) == 8) ? 1 : 0;
    info->cpu_cores = 1;

#if defined(OPT_OS_WINDOWS)
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);

        info->family = OPT_FAMILY_WINDOWS;
        safe_copy(info->family_name, sizeof(info->family_name), "Windows");

        char prod[128] = "Windows", build[64] = "";
        opt_win_reg_read_string(1, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "ProductName", prod, sizeof(prod));
        opt_win_reg_read_string(1, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", build, sizeof(build));
        if (atoi(build) >= 22000 && strstr(prod, "Windows 10")) {
            char fixed[128];
            snprintf(fixed, sizeof(fixed), "Windows 11%s", strstr(prod, "Windows 10") + 10);
            safe_copy(prod, sizeof(prod), fixed);
        }
        snprintf(info->os_name, sizeof(info->os_name), "%s (Build %s)", prod, build[0] ? build : "unknown");
        snprintf(info->kernel, sizeof(info->kernel), "Windows NT Build %s", build[0] ? build : "unknown");

        DWORD hlen = (DWORD)sizeof(info->hostname);
        if (!GetComputerNameA(info->hostname, &hlen)) safe_copy(info->hostname, sizeof(info->hostname), "windows-host");

        SYSTEM_INFO si;
        GetSystemInfo(&si);
        info->cpu_cores = (int)(si.dwNumberOfProcessors > 0 ? si.dwNumberOfProcessors : 1);
        info->is_elevated = win_is_elevated();
        info->case_sensitive_fs = 0;

        safe_copy(info->init_system, sizeof(info->init_system), "Windows SCM");
        const char *local_app = getenv("LOCALAPPDATA");
        char winget_path[320] = "";
        if (local_app) snprintf(winget_path, sizeof(winget_path), "%s\\Microsoft\\WindowsApps\\winget.exe", local_app);
        if (winget_path[0] && opt_file_exists(winget_path)) safe_copy(info->pkg_manager, sizeof(info->pkg_manager), "winget");
        else if (opt_file_exists("C:\\ProgramData\\chocolatey\\bin\\choco.exe")) safe_copy(info->pkg_manager, sizeof(info->pkg_manager), "choco");
        else safe_copy(info->pkg_manager, sizeof(info->pkg_manager), "direct-installer");

        char sysdir[256] = "C:\\Windows\\System32";
        GetSystemDirectoryA(sysdir, (UINT)sizeof(sysdir));
        snprintf(info->hosts_path, sizeof(info->hosts_path), "%s\\drivers\\etc\\hosts", sysdir);

        const char *progdata = getenv("ProgramData");
        if (!progdata || !progdata[0]) progdata = local_app ? local_app : ".";
        snprintf(info->data_dir, sizeof(info->data_dir), "%s\\OptimizerUniversal", progdata);

        DWORD tlen = GetTempPathA((DWORD)sizeof(info->temp_dir), info->temp_dir);
        if (tlen == 0) safe_copy(info->temp_dir, sizeof(info->temp_dir), "C:\\Windows\\Temp");
        strip_trailing_sep(info->temp_dir);

        char winroot[16] = "C:\\";
        if (sysdir[0] && sysdir[1] == ':') { winroot[0] = sysdir[0]; winroot[1] = ':'; winroot[2] = '\\'; winroot[3] = '\0'; }
        safe_copy(info->root_path, sizeof(info->root_path), winroot);

        info->capabilities =
            OPT_CAP_FILESYSTEM | OPT_CAP_HOSTS_FILE | OPT_CAP_ENV_VARS | OPT_CAP_SHELL_EXEC |
            OPT_CAP_NETWORK_SOCKETS | OPT_CAP_DNS_CONTROL | OPT_CAP_SERVICES | OPT_CAP_STARTUP |
            OPT_CAP_HARDWARE | OPT_CAP_FILE_LOCKS | OPT_CAP_CLEANER | OPT_CAP_PACKAGES |
            OPT_CAP_WIN_REGISTRY | OPT_CAP_WIN_FIREWALL | OPT_CAP_THREADS | OPT_CAP_HTTP_SERVER | OPT_CAP_ANSI_TUI;
    }
#elif defined(OPT_OS_POSIX)
    {
        struct utsname u;
        memset(&u, 0, sizeof(u));
        uname(&u);
        snprintf(info->kernel, sizeof(info->kernel), "%s %s", u.sysname, u.release);
        if (u.machine[0]) safe_copy(info->arch, sizeof(info->arch), u.machine);
        if (gethostname(info->hostname, sizeof(info->hostname) - 1) != 0) safe_copy(info->hostname, sizeof(info->hostname), "posix-host");

#if defined(OPT_OS_LINUX)
        info->family = OPT_FAMILY_LINUX; safe_copy(info->family_name, sizeof(info->family_name), "Linux");
#elif defined(OPT_OS_MACOS)
        info->family = OPT_FAMILY_MACOS; safe_copy(info->family_name, sizeof(info->family_name), "macOS");
#elif defined(OPT_OS_FREEBSD)
        info->family = OPT_FAMILY_FREEBSD; safe_copy(info->family_name, sizeof(info->family_name), "FreeBSD");
#elif defined(OPT_OS_OPENBSD)
        info->family = OPT_FAMILY_OPENBSD; safe_copy(info->family_name, sizeof(info->family_name), "OpenBSD");
#elif defined(OPT_OS_NETBSD)
        info->family = OPT_FAMILY_NETBSD; safe_copy(info->family_name, sizeof(info->family_name), "NetBSD");
#elif defined(OPT_OS_SOLARIS)
        info->family = OPT_FAMILY_SOLARIS; safe_copy(info->family_name, sizeof(info->family_name), "Solaris");
#elif defined(OPT_OS_AIX)
        info->family = OPT_FAMILY_AIX; safe_copy(info->family_name, sizeof(info->family_name), "AIX");
#elif defined(OPT_OS_HPUX)
        info->family = OPT_FAMILY_HPUX; safe_copy(info->family_name, sizeof(info->family_name), "HP-UX");
#elif defined(OPT_OS_HAIKU)
        info->family = OPT_FAMILY_HAIKU; safe_copy(info->family_name, sizeof(info->family_name), "Haiku");
#elif defined(OPT_OS_QNX)
        info->family = OPT_FAMILY_QNX; safe_copy(info->family_name, sizeof(info->family_name), "QNX");
#elif defined(OPT_OS_ANDROID)
        info->family = OPT_FAMILY_ANDROID; safe_copy(info->family_name, sizeof(info->family_name), "Android");
#elif defined(OPT_OS_IOS)
        info->family = OPT_FAMILY_IOS; safe_copy(info->family_name, sizeof(info->family_name), "iOS");
#elif defined(OPT_OS_ZOS)
        info->family = OPT_FAMILY_ZOS; safe_copy(info->family_name, sizeof(info->family_name), "z/OS");
#else
        info->family = OPT_FAMILY_POSIX_GENERIC; safe_copy(info->family_name, sizeof(info->family_name), "POSIX");
#endif
        snprintf(info->os_name, sizeof(info->os_name), "%s %s", u.sysname[0] ? u.sysname : info->family_name, u.release);
#if defined(OPT_OS_LINUX)
        FILE *osr = fopen("/etc/os-release", "r");
        if (osr) {
            char line[256];
            while (fgets(line, sizeof(line), osr)) {
                if (strncmp(line, "PRETTY_NAME=", 12) == 0) {
                    char *v = line + 12;
                    trim_crlf(v);
                    if (*v == '"') v++;
                    size_t n = strlen(v);
                    if (n > 0 && v[n - 1] == '"') v[n - 1] = '\0';
                    safe_copy(info->os_name, sizeof(info->os_name), v);
                    break;
                }
            }
            fclose(osr);
        }
#endif
        long cores = sysconf(_SC_NPROCESSORS_ONLN);
        info->cpu_cores = (cores > 0) ? (int)cores : 1;
        info->is_elevated = (geteuid() == 0) ? 1 : 0;
        info->is_container = (opt_file_exists("/.dockerenv") || opt_file_exists("/run/.containerenv")) ? 1 : 0;
        info->case_sensitive_fs = (info->family == OPT_FAMILY_MACOS) ? 0 : 1;

        if (info->family == OPT_FAMILY_MACOS) safe_copy(info->init_system, sizeof(info->init_system), "launchd");
        else if (opt_dir_exists("/run/systemd/system")) safe_copy(info->init_system, sizeof(info->init_system), "systemd");
        else if (opt_dir_exists("/run/openrc")) safe_copy(info->init_system, sizeof(info->init_system), "openrc");
        else if (opt_dir_exists("/etc/rc.d")) safe_copy(info->init_system, sizeof(info->init_system), "rc.d");
        else safe_copy(info->init_system, sizeof(info->init_system), "posix-init");

        static const char *pms[] = { "apt", "dnf", "pacman", "zypper", "apk", "brew", "pkg", "pkg_add", "pkgman", "flatpak", NULL };
        safe_copy(info->pkg_manager, sizeof(info->pkg_manager), "none");
        for (int i = 0; pms[i]; i++) {
            char cmd[64];
            OptCommandResult r;
            snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", pms[i]);
            if (opt_run_cmd(cmd, &r)) { safe_copy(info->pkg_manager, sizeof(info->pkg_manager), pms[i]); break; }
        }

        if (info->family == OPT_FAMILY_HAIKU) safe_copy(info->hosts_path, sizeof(info->hosts_path), "/boot/system/settings/network/hosts");
        else safe_copy(info->hosts_path, sizeof(info->hosts_path), "/etc/hosts");

        const char *xdg = getenv("XDG_CONFIG_HOME");
        const char *home = getenv("HOME");
        if (xdg && xdg[0]) snprintf(info->data_dir, sizeof(info->data_dir), "%s/optimizer-universal", xdg);
        else if (home && home[0]) snprintf(info->data_dir, sizeof(info->data_dir), "%s/.config/optimizer-universal", home);
        else safe_copy(info->data_dir, sizeof(info->data_dir), "/tmp/optimizer-universal");

        const char *tmp = getenv("TMPDIR");
        safe_copy(info->temp_dir, sizeof(info->temp_dir), (tmp && tmp[0]) ? tmp : "/tmp");
        strip_trailing_sep(info->temp_dir);
        safe_copy(info->root_path, sizeof(info->root_path), "/");

        info->capabilities =
            OPT_CAP_FILESYSTEM | OPT_CAP_HOSTS_FILE | OPT_CAP_ENV_VARS | OPT_CAP_SHELL_EXEC |
            OPT_CAP_NETWORK_SOCKETS | OPT_CAP_DNS_CONTROL | OPT_CAP_SERVICES | OPT_CAP_STARTUP |
            OPT_CAP_HARDWARE | OPT_CAP_FILE_LOCKS | OPT_CAP_CLEANER | OPT_CAP_SYSCTL |
            OPT_CAP_POSIX_PERMS | OPT_CAP_THREADS | OPT_CAP_HTTP_SERVER | OPT_CAP_ANSI_TUI;
        if (strcmp(info->pkg_manager, "none") != 0) info->capabilities |= OPT_CAP_PACKAGES;
    }
#else
    {
        /* Pure ISO C99 Universal Fallback: MS-DOS, OS/2, AmigaOS, WASI, RTOS, Bare Targets */
#if defined(OPT_OS_DOS)
        info->family = OPT_FAMILY_DOS; safe_copy(info->family_name, sizeof(info->family_name), "DOS");
        safe_copy(info->os_name, sizeof(info->os_name), "MS-DOS / FreeDOS");
        safe_copy(info->hosts_path, sizeof(info->hosts_path), "C:\\HOSTS");
#elif defined(OPT_OS_OS2)
        info->family = OPT_FAMILY_OS2; safe_copy(info->family_name, sizeof(info->family_name), "OS/2");
        safe_copy(info->os_name, sizeof(info->os_name), "IBM OS/2 / ArcaOS");
        safe_copy(info->hosts_path, sizeof(info->hosts_path), "C:\\MPTN\\ETC\\HOSTS");
#elif defined(OPT_OS_AMIGA)
        info->family = OPT_FAMILY_AMIGA; safe_copy(info->family_name, sizeof(info->family_name), "AmigaOS");
        safe_copy(info->os_name, sizeof(info->os_name), "AmigaOS");
        safe_copy(info->hosts_path, sizeof(info->hosts_path), "DEVS:Internet/hosts");
#elif defined(OPT_OS_WASI)
        info->family = OPT_FAMILY_WASI; safe_copy(info->family_name, sizeof(info->family_name), "WASI");
        safe_copy(info->os_name, sizeof(info->os_name), "WebAssembly (WASI)");
        safe_copy(info->hosts_path, sizeof(info->hosts_path), "/etc/hosts");
#else
        info->family = OPT_FAMILY_BARE_C99; safe_copy(info->family_name, sizeof(info->family_name), "ISO-C99");
        safe_copy(info->os_name, sizeof(info->os_name), "Generic ISO C99 Target");
        safe_copy(info->hosts_path, sizeof(info->hosts_path), "./hosts");
#endif
        safe_copy(info->kernel, sizeof(info->kernel), "ISO C99 Standard Library");
        safe_copy(info->hostname, sizeof(info->hostname), "universal-node");
        safe_copy(info->init_system, sizeof(info->init_system), "none");
        safe_copy(info->pkg_manager, sizeof(info->pkg_manager), "none");
        safe_copy(info->data_dir, sizeof(info->data_dir), "./optimizer_data");
        safe_copy(info->temp_dir, sizeof(info->temp_dir), "./tmp");
        safe_copy(info->root_path, sizeof(info->root_path), ".");
        info->capabilities = OPT_CAP_FILESYSTEM | OPT_CAP_HOSTS_FILE | OPT_CAP_ENV_VARS | OPT_CAP_CLEANER | OPT_CAP_ANSI_TUI;
    }
#endif

    opt_mkdir_p(info->data_dir);
    g_platform = *info;
    g_platform_inited = 1;
}

const OptPlatformInfo *opt_platform_get(void) {
    if (!g_platform_inited) {
        OptPlatformInfo tmp;
        opt_platform_init(&tmp);
    }
    return &g_platform;
}

void opt_platform_get_hardware(OptHardwareInfo *hw) {
    if (!hw) return;
    memset(hw, 0, sizeof(*hw));
    const OptPlatformInfo *p = opt_platform_get();
    hw->logical_cores = p->cpu_cores;
    safe_copy(hw->cpu_brand, sizeof(hw->cpu_brand), p->arch);

#if defined(OPT_OS_WINDOWS)
    opt_win_reg_read_string(1, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "ProcessorNameString", hw->cpu_brand, sizeof(hw->cpu_brand));
    trim_crlf(hw->cpu_brand);

    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        hw->ram_total_mb = (uint64_t)(ms.ullTotalPhys / (1024ULL * 1024ULL));
        hw->ram_avail_mb = (uint64_t)(ms.ullAvailPhys / (1024ULL * 1024ULL));
    }

    ULARGE_INTEGER avail, total, free_bytes;
    if (GetDiskFreeSpaceExA(p->root_path, &avail, &total, &free_bytes) && total.QuadPart > 0) {
        hw->disk_total_gb = (uint64_t)(total.QuadPart / (1024ULL * 1024ULL * 1024ULL));
        hw->disk_free_gb = (uint64_t)(avail.QuadPart / (1024ULL * 1024ULL * 1024ULL));
        hw->disk_free_pct = ((double)avail.QuadPart * 100.0) / (double)total.QuadPart;
    }
    hw->uptime_sec = (uint64_t)(GetTickCount64() / 1000ULL);
#elif defined(OPT_OS_POSIX)
    struct statvfs vfs;
    if (statvfs(p->root_path, &vfs) == 0 && vfs.f_blocks > 0) {
        uint64_t total_b = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
        uint64_t avail_b = (uint64_t)vfs.f_bavail * (uint64_t)vfs.f_frsize;
        hw->disk_total_gb = total_b / (1024ULL * 1024ULL * 1024ULL);
        hw->disk_free_gb = avail_b / (1024ULL * 1024ULL * 1024ULL);
        hw->disk_free_pct = total_b > 0 ? ((double)avail_b * 100.0) / (double)total_b : 0.0;
    }
#if defined(OPT_OS_LINUX)
    FILE *cpu = fopen("/proc/cpuinfo", "r");
    if (cpu) {
        char line[256];
        while (fgets(line, sizeof(line), cpu)) {
            if (strncmp(line, "model name", 10) == 0) {
                char *colon = strchr(line, ':');
                if (colon) {
                    colon++;
                    while (*colon == ' ' || *colon == '\t') colon++;
                    trim_crlf(colon);
                    safe_copy(hw->cpu_brand, sizeof(hw->cpu_brand), colon);
                    break;
                }
            }
        }
        fclose(cpu);
    }
    FILE *mem = fopen("/proc/meminfo", "r");
    if (mem) {
        char line[256];
        while (fgets(line, sizeof(line), mem)) {
            unsigned long kb = 0;
            if (sscanf(line, "MemTotal: %lu kB", &kb) == 1) hw->ram_total_mb = kb / 1024ULL;
            else if (sscanf(line, "MemAvailable: %lu kB", &kb) == 1) hw->ram_avail_mb = kb / 1024ULL;
        }
        fclose(mem);
    }
    FILE *up = fopen("/proc/uptime", "r");
    if (up) {
        double sec = 0.0;
        if (fscanf(up, "%lf", &sec) == 1) hw->uptime_sec = (uint64_t)sec;
        fclose(up);
    }
#elif defined(OPT_OS_MACOS)
    size_t sz = sizeof(hw->cpu_brand);
    sysctlbyname("machdep.cpu.brand_string", hw->cpu_brand, &sz, NULL, 0);
    uint64_t memsize = 0; sz = sizeof(memsize);
    if (sysctlbyname("hw.memsize", &memsize, &sz, NULL, 0) == 0) hw->ram_total_mb = memsize / (1024ULL * 1024ULL);
#endif
#endif
}

int opt_flush_dns(char *msg, size_t msg_size) {
#if defined(OPT_OS_WINDOWS)
    OptCommandResult r;
    if (opt_run_cmd("ipconfig /flushdns", &r)) { safe_copy(msg, msg_size, "Windows DNS cache flushed."); return 1; }
    safe_copy(msg, msg_size, "Failed to flush Windows DNS cache.");
    return 0;
#elif defined(OPT_OS_MACOS)
    OptCommandResult r;
    if (opt_run_cmd("dscacheutil -flushcache && killall -HUP mDNSResponder 2>/dev/null || true", &r)) { safe_copy(msg, msg_size, "macOS DNS cache flushed."); return 1; }
    return 0;
#elif defined(OPT_OS_POSIX)
    OptCommandResult r;
    if (opt_run_cmd("resolvectl flush-caches 2>/dev/null || systemd-resolve --flush-caches 2>/dev/null || nscd -i hosts 2>/dev/null", &r)) {
        safe_copy(msg, msg_size, "POSIX DNS cache flushed.");
        return 1;
    }
    safe_copy(msg, msg_size, "No local DNS cache daemon found to flush.");
    return 0;
#else
    safe_copy(msg, msg_size, "DNS cache flush unsupported on bare ISO C99 target.");
    return 0;
#endif
}

int opt_set_dns(const char *iface, const char *dns1, const char *dns2, char *msg, size_t msg_size) {
    if (!is_safe_ip_str(dns1)) { safe_copy(msg, msg_size, "Valid primary DNS IP required."); return 0; }
    if (dns2 && dns2[0] && !is_safe_ip_str(dns2)) { safe_copy(msg, msg_size, "Invalid secondary DNS IP."); return 0; }
    if (iface && iface[0] && !is_safe_ident(iface, 1)) { safe_copy(msg, msg_size, "Invalid interface name."); return 0; }
#if defined(OPT_OS_WINDOWS)
    OptCommandResult r;
    char cmd[512];
    if (!iface || !iface[0]) { safe_copy(msg, msg_size, "Interface name required on Windows (e.g. \"Ethernet\" or \"Wi-Fi\")."); return 0; }
    snprintf(cmd, sizeof(cmd), "netsh interface ipv4 set dnsservers name=\"%s\" static %s primary", iface, dns1);
    if (!opt_run_cmd(cmd, &r)) { safe_copy(msg, msg_size, r.output[0] ? r.output : "netsh failed (elevation required)."); return 0; }
    if (dns2 && dns2[0]) {
        snprintf(cmd, sizeof(cmd), "netsh interface ipv4 add dnsservers name=\"%s\" %s index=2", iface, dns2);
        opt_run_cmd(cmd, &r);
    }
    safe_copy(msg, msg_size, "DNS updated via netsh.");
    return 1;
#elif defined(OPT_OS_MACOS)
    OptCommandResult r;
    char cmd[512];
    if (!iface || !iface[0]) iface = "Wi-Fi";
    snprintf(cmd, sizeof(cmd), "networksetup -setdnsservers \"%s\" %s %s", iface, dns1, (dns2 && dns2[0]) ? dns2 : "");
    if (opt_run_cmd(cmd, &r)) { safe_copy(msg, msg_size, "DNS updated via networksetup."); return 1; }
    safe_copy(msg, msg_size, r.output);
    return 0;
#elif defined(OPT_OS_POSIX)
    (void)iface;
    char content[256];
    int n = snprintf(content, sizeof(content), "# Managed by Optimizer Universal\nnameserver %s\n%s%s%s",
                     dns1, (dns2 && dns2[0]) ? "nameserver " : "", (dns2 && dns2[0]) ? dns2 : "", (dns2 && dns2[0]) ? "\n" : "");
    if (n > 0 && (size_t)n < sizeof(content) && opt_atomic_write("/etc/resolv.conf", content, (size_t)n)) {
        safe_copy(msg, msg_size, "Updated /etc/resolv.conf.");
        return 1;
    }
    safe_copy(msg, msg_size, "Permission denied writing /etc/resolv.conf.");
    return 0;
#else
    (void)iface; (void)dns2;
    safe_copy(msg, msg_size, "DNS configuration unsupported on bare target.");
    return 0;
#endif
}

int opt_reset_dns(const char *iface, char *msg, size_t msg_size) {
    if (iface && iface[0] && !is_safe_ident(iface, 1)) { safe_copy(msg, msg_size, "Invalid interface name."); return 0; }
#if defined(OPT_OS_WINDOWS)
    OptCommandResult r;
    char cmd[320];
    if (!iface || !iface[0]) { safe_copy(msg, msg_size, "Interface name required."); return 0; }
    snprintf(cmd, sizeof(cmd), "netsh interface ipv4 set dnsservers name=\"%s\" dhcp", iface);
    if (opt_run_cmd(cmd, &r)) { safe_copy(msg, msg_size, "DNS reset to DHCP."); return 1; }
    safe_copy(msg, msg_size, r.output);
    return 0;
#elif defined(OPT_OS_MACOS)
    OptCommandResult r;
    char cmd[320];
    if (!iface || !iface[0]) iface = "Wi-Fi";
    snprintf(cmd, sizeof(cmd), "networksetup -setdnsservers \"%s\" Empty", iface);
    if (opt_run_cmd(cmd, &r)) { safe_copy(msg, msg_size, "DNS reset to automatic."); return 1; }
    return 0;
#else
    (void)iface;
    safe_copy(msg, msg_size, "Reset DNS requires OS network manager (nmcli/dhclient).");
    return 0;
#endif
}

int opt_service_action(const char *name, const char *action, char *msg, size_t msg_size) {
    if (!is_safe_ident(name, 0) || !action) { safe_copy(msg, msg_size, "Invalid service name."); return 0; }
    if (strcmp(action, "start") != 0 && strcmp(action, "stop") != 0 && strcmp(action, "status") != 0) {
        safe_copy(msg, msg_size, "Unsupported action (use start|stop|status).");
        return 0;
    }
#if defined(OPT_OS_WINDOWS)
    OptCommandResult r;
    char cmd[320];
    if (strcmp(action, "start") == 0) snprintf(cmd, sizeof(cmd), "sc start \"%s\"", name);
    else if (strcmp(action, "stop") == 0) snprintf(cmd, sizeof(cmd), "sc stop \"%s\"", name);
    else snprintf(cmd, sizeof(cmd), "sc query \"%s\"", name);
    int ok = opt_run_cmd(cmd, &r);
    safe_copy(msg, msg_size, r.output[0] ? r.output : (ok ? "OK" : "Service command failed."));
    return ok;
#elif defined(OPT_OS_POSIX)
    OptCommandResult r;
    char cmd[320];
    const OptPlatformInfo *p = opt_platform_get();
    if (strcmp(p->init_system, "systemd") == 0) snprintf(cmd, sizeof(cmd), "systemctl %s %s 2>&1", action, name);
    else if (strcmp(p->init_system, "launchd") == 0) snprintf(cmd, sizeof(cmd), "launchctl %s %s 2>&1", strcmp(action, "start") == 0 ? "start" : "stop", name);
    else snprintf(cmd, sizeof(cmd), "service %s %s 2>&1", name, action);
    int ok = opt_run_cmd(cmd, &r);
    safe_copy(msg, msg_size, r.output[0] ? r.output : (ok ? "OK" : "Service command failed."));
    return ok;
#else
    safe_copy(msg, msg_size, "Service management unsupported on bare ISO C99 target.");
    return 0;
#endif
}

int opt_dns_lookup_ms(const char *host, uint64_t *latency_ms, char *ip_out, size_t ip_out_size) {
    if (latency_ms) *latency_ms = 0;
    if (ip_out && ip_out_size > 0) ip_out[0] = '\0';
#if defined(OPT_OS_WINDOWS) || defined(OPT_OS_POSIX)
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    uint64_t t0 = opt_time_ms();
    int rc = getaddrinfo(host, NULL, &hints, &res);
    uint64_t t1 = opt_time_ms();
    if (latency_ms) *latency_ms = (t1 >= t0) ? (t1 - t0) : 0;
    if (rc != 0 || !res) return 0;
    if (ip_out && ip_out_size > 0) {
        void *addr = NULL;
        if (res->ai_family == AF_INET) addr = &((struct sockaddr_in *)res->ai_addr)->sin_addr;
        else if (res->ai_family == AF_INET6) addr = &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr;
        if (addr) inet_ntop(res->ai_family, addr, ip_out, (socklen_t)ip_out_size);
    }
    freeaddrinfo(res);
    return 1;
#else
    (void)host;
    return 0;
#endif
}

int opt_tcp_ping_ms(const char *host, int port, uint64_t *latency_ms) {
    if (latency_ms) *latency_ms = 0;
#if defined(OPT_OS_WINDOWS) || defined(OPT_OS_POSIX)
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", (port > 0 && port <= 65535) ? port : 443);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return 0;

    uint64_t t0 = opt_time_ms();
    int ok = 0;
#if defined(OPT_OS_WINDOWS)
    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s != INVALID_SOCKET) {
        DWORD timeout = 3000;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout));
        if (connect(s, res->ai_addr, (int)res->ai_addrlen) == 0) ok = 1;
        closesocket(s);
    }
#else
    int s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s >= 0) {
        struct timeval tv;
        tv.tv_sec = 3; tv.tv_usec = 0;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(s, res->ai_addr, res->ai_addrlen) == 0) ok = 1;
        close(s);
    }
#endif
    uint64_t t1 = opt_time_ms();
    if (latency_ms) *latency_ms = (t1 >= t0) ? (t1 - t0) : 0;
    freeaddrinfo(res);
    return ok;
#else
    (void)host; (void)port;
    return 0;
#endif
}
