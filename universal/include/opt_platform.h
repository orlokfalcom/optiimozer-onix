#ifndef OPT_PLATFORM_H
#define OPT_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define OPT_VERSION "18.0-universal"

/* Compile-time OS family detection with explicit OPT_BARE_C99 override for legacy/RTOS/WASI */
#if defined(OPT_BARE_C99)
  #define OPT_OS_BARE 1
#elif defined(_WIN32) || defined(_WIN64)
  #define OPT_OS_WINDOWS 1
#elif defined(__APPLE__) && defined(__MACH__)
  #include <TargetConditionals.h>
  #if defined(TARGET_OS_IPHONE) && TARGET_OS_IPHONE
    #define OPT_OS_IOS 1
  #else
    #define OPT_OS_MACOS 1
  #endif
  #define OPT_OS_POSIX 1
#elif defined(__ANDROID__)
  #define OPT_OS_ANDROID 1
  #define OPT_OS_POSIX 1
#elif defined(__linux__)
  #define OPT_OS_LINUX 1
  #define OPT_OS_POSIX 1
#elif defined(__FreeBSD__) || defined(__DragonFly__)
  #define OPT_OS_FREEBSD 1
  #define OPT_OS_POSIX 1
#elif defined(__OpenBSD__)
  #define OPT_OS_OPENBSD 1
  #define OPT_OS_POSIX 1
#elif defined(__NetBSD__)
  #define OPT_OS_NETBSD 1
  #define OPT_OS_POSIX 1
#elif defined(__sun) || defined(__SVR4)
  #define OPT_OS_SOLARIS 1
  #define OPT_OS_POSIX 1
#elif defined(_AIX)
  #define OPT_OS_AIX 1
  #define OPT_OS_POSIX 1
#elif defined(__hpux)
  #define OPT_OS_HPUX 1
  #define OPT_OS_POSIX 1
#elif defined(__HAIKU__)
  #define OPT_OS_HAIKU 1
  #define OPT_OS_POSIX 1
#elif defined(__QNX__) || defined(__QNXNTO__)
  #define OPT_OS_QNX 1
  #define OPT_OS_POSIX 1
#elif defined(__MVS__)
  #define OPT_OS_ZOS 1
  #define OPT_OS_POSIX 1
#elif defined(__wasi__) || defined(__EMSCRIPTEN__)
  #define OPT_OS_WASI 1
  #define OPT_OS_BARE 1
#elif defined(__MSDOS__) || defined(__DOS__) || defined(_MSDOS)
  #define OPT_OS_DOS 1
  #define OPT_OS_BARE 1
#elif defined(__OS2__)
  #define OPT_OS_OS2 1
  #define OPT_OS_BARE 1
#elif defined(__AMIGA__) || defined(__amigaos4__)
  #define OPT_OS_AMIGA 1
  #define OPT_OS_BARE 1
#elif defined(__unix__) || defined(__unix)
  #define OPT_OS_POSIX_GENERIC 1
  #define OPT_OS_POSIX 1
#else
  #define OPT_OS_BARE 1
#endif

typedef enum {
    OPT_FAMILY_UNKNOWN = 0,
    OPT_FAMILY_WINDOWS,
    OPT_FAMILY_LINUX,
    OPT_FAMILY_MACOS,
    OPT_FAMILY_FREEBSD,
    OPT_FAMILY_OPENBSD,
    OPT_FAMILY_NETBSD,
    OPT_FAMILY_SOLARIS,
    OPT_FAMILY_AIX,
    OPT_FAMILY_HPUX,
    OPT_FAMILY_HAIKU,
    OPT_FAMILY_QNX,
    OPT_FAMILY_ANDROID,
    OPT_FAMILY_IOS,
    OPT_FAMILY_DOS,
    OPT_FAMILY_OS2,
    OPT_FAMILY_AMIGA,
    OPT_FAMILY_ZOS,
    OPT_FAMILY_WASI,
    OPT_FAMILY_POSIX_GENERIC,
    OPT_FAMILY_BARE_C99
} OptOsFamily;

/* Capability bitmask: every feature/probe gates on capabilities, never crashing on unsupported OSes */
#define OPT_CAP_FILESYSTEM        (1ULL << 0)
#define OPT_CAP_HOSTS_FILE        (1ULL << 1)
#define OPT_CAP_ENV_VARS          (1ULL << 2)
#define OPT_CAP_SHELL_EXEC        (1ULL << 3)
#define OPT_CAP_NETWORK_SOCKETS   (1ULL << 4)
#define OPT_CAP_DNS_CONTROL       (1ULL << 5)
#define OPT_CAP_SERVICES          (1ULL << 6)
#define OPT_CAP_STARTUP           (1ULL << 7)
#define OPT_CAP_HARDWARE          (1ULL << 8)
#define OPT_CAP_FILE_LOCKS        (1ULL << 9)
#define OPT_CAP_CLEANER           (1ULL << 10)
#define OPT_CAP_PACKAGES          (1ULL << 11)
#define OPT_CAP_SYSCTL            (1ULL << 12)
#define OPT_CAP_WIN_REGISTRY      (1ULL << 13)
#define OPT_CAP_WIN_FIREWALL      (1ULL << 14)
#define OPT_CAP_POSIX_PERMS       (1ULL << 15)
#define OPT_CAP_THREADS           (1ULL << 16)
#define OPT_CAP_HTTP_SERVER       (1ULL << 17)
#define OPT_CAP_ANSI_TUI          (1ULL << 18)

typedef struct {
    OptOsFamily family;
    char family_name[32];
    char os_name[128];
    char kernel[128];
    char arch[32];
    char hostname[128];
    char init_system[32];
    char pkg_manager[32];
    char hosts_path[256];
    char data_dir[256];
    char temp_dir[256];
    char root_path[64];
    int cpu_cores;
    int is_64bit;
    int is_elevated;
    int is_container;
    int case_sensitive_fs;
    uint64_t capabilities;
} OptPlatformInfo;

typedef struct {
    char cpu_brand[128];
    int logical_cores;
    uint64_t ram_total_mb;
    uint64_t ram_avail_mb;
    uint64_t disk_total_gb;
    uint64_t disk_free_gb;
    double disk_free_pct;
    uint64_t uptime_sec;
} OptHardwareInfo;

typedef struct {
    int exit_code;
    int timed_out;
    char output[4096];
} OptCommandResult;

/* Platform lifecycle & detection */
void opt_platform_init(OptPlatformInfo *info);
const OptPlatformInfo *opt_platform_get(void);
void opt_platform_get_hardware(OptHardwareInfo *hw);
uint64_t opt_time_ms(void);
void opt_sleep_ms(uint32_t ms);

/* Path, filesystem & process utilities */
int opt_file_exists(const char *path);
int opt_dir_exists(const char *path);
int opt_mkdir_p(const char *path);
int opt_copy_file(const char *src, const char *dst);
int opt_atomic_write(const char *path, const char *data, size_t len);
int opt_run_cmd(const char *cmd, OptCommandResult *out);
void opt_json_escape(const char *src, char *dst, size_t dst_size);
void opt_capabilities_to_str(uint64_t caps, char *buf, size_t buf_size);

/* Capability-aware system helpers */
int opt_flush_dns(char *msg, size_t msg_size);
int opt_set_dns(const char *iface, const char *dns1, const char *dns2, char *msg, size_t msg_size);
int opt_reset_dns(const char *iface, char *msg, size_t msg_size);
int opt_service_action(const char *name, const char *action, char *msg, size_t msg_size);
int opt_dns_lookup_ms(const char *host, uint64_t *latency_ms, char *ip_out, size_t ip_out_size);
int opt_tcp_ping_ms(const char *host, int port, uint64_t *latency_ms);

#if defined(OPT_OS_WINDOWS)
int opt_win_reg_read_dword(int hklm, const char *subkey, const char *value_name, uint32_t *out_val);
int opt_win_reg_write_dword(int hklm, const char *subkey, const char *value_name, uint32_t val);
int opt_win_reg_read_string(int hklm, const char *subkey, const char *value_name, char *out_buf, size_t out_size);
int opt_win_reg_delete_value(int hklm, const char *subkey, const char *value_name);
#endif

#endif /* OPT_PLATFORM_H */
