#ifndef OPT_TYPES_H
#define OPT_TYPES_H

#define _CRT_SECURE_NO_WARNINGS
#if !defined(_WIN32) && !defined(OPT_BARE_C99)
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <ctype.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define OPT_VERSION "18.0-universal"

/* Three clean compilation tiers */
#if defined(OPT_BARE_C99)
  #define OPT_TIER_BARE 1
  #define OPT_TIER_WIN32 0
  #define OPT_TIER_POSIX 0
#elif defined(_WIN32) || defined(_WIN64)
  #define OPT_TIER_BARE 0
  #define OPT_TIER_WIN32 1
  #define OPT_TIER_POSIX 0
#elif defined(__unix__) || defined(__APPLE__) || defined(__linux__) || defined(__HAIKU__) || defined(__QNX__) || defined(__MVS__) || defined(__ANDROID__)
  #define OPT_TIER_BARE 0
  #define OPT_TIER_WIN32 0
  #define OPT_TIER_POSIX 1
#else
  #define OPT_TIER_BARE 1
  #define OPT_TIER_WIN32 0
  #define OPT_TIER_POSIX 0
#endif

/* Capability flags */
#define OPT_CAP_NONE            0ULL
#define OPT_CAP_FILESYSTEM      (1ULL << 0)
#define OPT_CAP_ENV_PATH        (1ULL << 1)
#define OPT_CAP_HOSTS           (1ULL << 2)
#define OPT_CAP_EXEC            (1ULL << 3)
#define OPT_CAP_SOCKETS         (1ULL << 4)
#define OPT_CAP_DNS             (1ULL << 5)
#define OPT_CAP_SERVICES        (1ULL << 6)
#define OPT_CAP_PACKAGES        (1ULL << 7)
#define OPT_CAP_REGISTRY        (1ULL << 8)
#define OPT_CAP_WIN_FIREWALL    (1ULL << 9)
#define OPT_CAP_WIN_WMI         (1ULL << 10)
#define OPT_CAP_WIN_DISM        (1ULL << 11)
#define OPT_CAP_POSIX_PERMS     (1ULL << 12)
#define OPT_CAP_POSIX_INODES    (1ULL << 13)
#define OPT_CAP_POSIX_PROCFS    (1ULL << 14)
#define OPT_CAP_POSIX_RESOLV    (1ULL << 15)
#define OPT_CAP_SYSCTL          (1ULL << 16)
#define OPT_CAP_THREADS         (1ULL << 17)

typedef enum {
    OPT_SEV_INFO = 0,
    OPT_SEV_WARNING = 1,
    OPT_SEV_CRITICAL = 2
} OptSeverity;

typedef enum {
    OPT_SAFE_AUTO = 0,
    OPT_SAFE_MODERATE = 1,
    OPT_SAFE_MANUAL = 2
} OptFixSafety;

typedef enum {
    OPT_STATUS_DETECTED = 0,
    OPT_STATUS_FIXED = 1,
    OPT_STATUS_FAILED = 2,
    OPT_STATUS_SIMULATED = 3
} OptFaultStatus;

typedef struct {
    char family[32];
    char os_name[64];
    char os_version[128];
    char arch[32];
    char hostname[128];
    char init_system[32];
    char pkg_manager[32];
    char config_dir[256];
    char temp_dir[256];
    char hosts_path[256];
    char path_sep;
    int case_sensitive;
    int is_elevated;
    uint64_t capabilities;
} OptPlatformInfo;

typedef struct {
    int cpu_cores;
    uint64_t ram_total_mb;
    uint64_t ram_avail_mb;
    uint64_t disk_total_gb;
    uint64_t disk_free_gb;
    uint64_t proc_ram_mb;
    int proc_handles;
} OptHardwareInfo;

typedef struct {
    char rule_id[48];
    char category[32];
    OptSeverity severity;
    OptFixSafety safety;
    OptFaultStatus status;
    char title[160];
    char root_cause[256];
    char evidence[256];
    char action[256];
    char fix_result[256];
    char rollback_id[64];
} OptFinding;

typedef struct {
    char probe_id[32];
    char probe_name[96];
    int heavy;
    int skipped;
    char skip_reason[64];
    uint64_t duration_ms;
    int findings_count;
} OptProbeSummary;

#define OPT_MAX_FINDINGS 64
#define OPT_MAX_PROBES   32

typedef struct {
    int fast_mode;
    int dry_run;
    int max_workers;
} OptScanOptions;

typedef struct {
    int health_score;
    uint64_t scan_duration_ms;
    int fast_mode;
    int dry_run;
    int workers_used;
    int critical_count;
    int warning_count;
    int info_count;
    int fixed_count;
    int finding_count;
    OptFinding findings[OPT_MAX_FINDINGS];
    int probe_count;
    OptProbeSummary probes[OPT_MAX_PROBES];
} OptDiagReport;

/* Safe saturating string buffer (eliminates size_t underflow from pos += snprintf) */
typedef struct {
    char *data;
    size_t cap;
    size_t len;
    int truncated;
} OptBuf;

typedef struct {
    char host[128];
    int port;
    char path[256];
    int is_https;
} OptParsedUrl;

typedef struct {
    int score_delta;
    int new_count;
    int resolved_count;
    char new_rules[16][48];
    char resolved_rules[16][48];
} OptDiagDiff;

#define OPT_MAX_FLEET_NODES 32

typedef struct {
    char target[160];
    char transport[16]; /* "http" or "ssh" */
    int reachable;
    int http_status;
    int health_score;
    int critical_count;
    int warning_count;
    int fixed_count;
    uint64_t latency_ms;
    char platform[48];
    char hostname[128];
    char error[160];
} OptFleetNodeResult;

typedef struct {
    int node_count;
    int reachable_count;
    int avg_health_score;
    int min_health_score;
    int total_critical;
    int total_warning;
    int total_fixed;
    uint64_t total_duration_ms;
    OptFleetNodeResult nodes[OPT_MAX_FLEET_NODES];
} OptFleetReport;

/* Utility functions (opt_util.c) */
void opt_buf_init(OptBuf *b, char *storage, size_t cap);
void opt_buf_append_str(OptBuf *b, const char *s);
void opt_buf_appendf(OptBuf *b, const char *fmt, ...);
void opt_buf_append_json_str(OptBuf *b, const char *s);
void opt_json_escape(const char *src, char *dst, size_t dst_cap);
void opt_str_copy(char *dst, size_t dst_cap, const char *src);
int opt_str_icmp(const char *a, const char *b);
const char *opt_str_istr(const char *haystack, const char *needle);
int opt_is_valid_ipv4(const char *s);
int opt_is_valid_ipv6(const char *s);
int opt_is_valid_ip(const char *s);
int opt_is_safe_ident(const char *s);
int opt_is_safe_header_token(const char *s);
int opt_is_safe_path(const char *s);
int opt_is_safe_ssh_target(const char *s);
int opt_parse_http_url(const char *url, OptParsedUrl *out);
char *opt_strtok_r(char *str, const char *delim, char **saveptr);
void opt_shell_quote_posix(const char *src, char *dst, size_t dst_cap);
uint64_t opt_now_ms(void);
void opt_sleep_ms(uint64_t ms);
int opt_write_file_atomic(const char *path, const char *data, size_t len);
int opt_mkdir_simple(const char *path);
void opt_generate_ephemeral_token(char *out, size_t cap);
int opt_const_time_eq(const char *a, const char *b);

/* Platform functions (opt_platform.c) */
void opt_detect_platform(OptPlatformInfo *info);
void opt_detect_hardware(const OptPlatformInfo *info, OptHardwareInfo *hw);
int opt_run_command(const char *cmd, char *out, size_t out_cap, int *exit_code);
void opt_get_process_metrics(uint64_t *ram_mb, int *handles_or_fds);
int opt_flush_dns_cache(const OptPlatformInfo *info);
int opt_dns_lookup_ms(const char *host, uint64_t *latency_ms);
int opt_dir_exists(const char *path);
int opt_file_exists(const char *path);

/* Diagnostics & Rollback (opt_diag.c) */
void opt_diag_scan(const OptPlatformInfo *info, const OptScanOptions *opts, OptDiagReport *report);
int opt_diag_autofix(const OptPlatformInfo *info, OptDiagReport *report, int dry_run);
int opt_diag_definitive_repair(const OptPlatformInfo *info, OptDiagReport *after_report, int include_moderate, int dry_run, int fast_mode, OptDiagDiff *out_diff, int *out_before_score);
void opt_diag_diff(const OptDiagReport *baseline, const OptDiagReport *current, OptDiagDiff *diff);
void opt_diag_format_json(const OptPlatformInfo *info, const OptDiagReport *report, OptBuf *out);
void opt_diag_format_markdown(const OptPlatformInfo *info, const OptDiagReport *report, OptBuf *out);
void opt_diag_format_prometheus(const OptPlatformInfo *info, const OptHardwareInfo *hw, const OptDiagReport *report, OptBuf *out);
int opt_diag_export(const OptPlatformInfo *info, const OptDiagReport *report, const char *path);
int opt_run_watch(const OptPlatformInfo *info, const OptScanOptions *opts, int interval_sec, int max_cycles, int threshold, int auto_fix, int as_json);
int opt_rollback_backup_file(const OptPlatformInfo *info, const char *rule_id, const char *file_path, char *out_id, size_t out_id_cap);
int opt_rollback_list(const OptPlatformInfo *info, OptBuf *out, int as_json);
int opt_rollback_restore_last(const OptPlatformInfo *info, char *msg, size_t msg_cap);
int opt_hosts_line_valid(const char *line);

/* Fleet Remote Agent Orchestrator (opt_fleet.c) */
int opt_fleet_scan_targets(const char *http_nodes_csv, const char *ssh_nodes_csv, const char *action, const char *auth_token, int fast_mode, int dry_run, OptFleetReport *report);
void opt_fleet_format_json(const OptFleetReport *report, OptBuf *out);
void opt_fleet_format_markdown(const OptFleetReport *report, OptBuf *out);
int opt_cmd_fleet(const OptPlatformInfo *info, int argc, char **argv, const char *nodes_csv, const char *ssh_csv, const char *auth_token, int fast_mode, int dry_run, int as_json);

/* Modules (opt_modules.c) */
int opt_cmd_info(const OptPlatformInfo *info, int as_json);
int opt_cmd_capabilities(const OptPlatformInfo *info, int as_json);
int opt_cmd_hardware(const OptPlatformInfo *info, int as_json);
int opt_cmd_hosts(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run);
int opt_cmd_dns(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run);
int opt_cmd_services(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run);
int opt_cmd_startup(const OptPlatformInfo *info, int as_json);
int opt_cmd_cleaner(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run);
int opt_cmd_locks(const OptPlatformInfo *info, int argc, char **argv, int as_json);
int opt_cmd_ping(const OptPlatformInfo *info, int argc, char **argv, int as_json);
int opt_cmd_apply(const OptPlatformInfo *info, const char *template_path, int as_json, int dry_run);
void opt_essentials_format(const OptPlatformInfo *info, const char *target_os, int as_json, OptBuf *out);
void opt_essentials_format_ex(const OptPlatformInfo *info, const char *target_os, int missing_only, int as_json, OptBuf *out);
int opt_cmd_essentials(const OptPlatformInfo *info, const char *target_os, int missing_only, int as_json);

/* Interactive ANSI TUI (opt_tui.c) */
int opt_run_tui(const OptPlatformInfo *info);

/* Embedded HTTP/1.1 Web Dashboard Server (opt_server.c) */
int opt_run_server(const OptPlatformInfo *info, const char *bind_host, int port);
int opt_run_server_ex(const OptPlatformInfo *info, const char *bind_host, int port, const char *auth_token, int require_auth);

#endif /* OPT_TYPES_H */
