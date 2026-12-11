#include "opt_types.h"

#if OPT_TIER_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif OPT_TIER_POSIX
#include <pthread.h>
#include <sys/stat.h>
#endif

typedef struct {
    const char *id;
    const char *name;
    uint64_t required_caps;
    int heavy;
    void (*fn)(const OptPlatformInfo *info, OptFinding *out, int *out_count, int max_out);
} OptProbeDef;

static void add_finding(OptFinding *arr, int *count, int max_out,
    const char *rule_id, const char *category, OptSeverity sev, OptFixSafety safety,
    const char *title, const char *root_cause, const char *evidence, const char *action)
{
    OptFinding *f;
    if (!arr || !count || *count >= max_out) return;
    f = &arr[*count];
    memset(f, 0, sizeof(*f));
    opt_str_copy(f->rule_id, sizeof(f->rule_id), rule_id);
    opt_str_copy(f->category, sizeof(f->category), category);
    f->severity = sev;
    f->safety = safety;
    f->status = OPT_STATUS_DETECTED;
    opt_str_copy(f->title, sizeof(f->title), title);
    opt_str_copy(f->root_cause, sizeof(f->root_cause), root_cause);
    opt_str_copy(f->evidence, sizeof(f->evidence), evidence);
    opt_str_copy(f->action, sizeof(f->action), action);
    (*count)++;
}

/* Exact hosts line validator (ignores # comments, validates IP + host tokens) */
int opt_hosts_line_valid(const char *line)
{
    char buf[512];
    char *hash, *p, *tok, *save = NULL;
    int tok_count = 0;

    if (!line) return 1;
    opt_str_copy(buf, sizeof(buf), line);
    hash = strchr(buf, '#');
    if (hash) *hash = '\0';

    p = buf;
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p == '\0') return 1;

    tok = opt_strtok_r(p, " \t\r\n", &save);
    while (tok) {
        if (tok_count == 0) {
            if (!opt_is_valid_ip(tok)) return 0;
        } else {
            const char *c;
            for (c = tok; *c; c++) {
                if (!(isalnum((unsigned char)*c) || *c == '.' || *c == '-' || *c == '_')) return 0;
            }
        }
        tok_count++;
        tok = opt_strtok_r(NULL, " \t\r\n", &save);
    }
    return tok_count >= 2;
}

/* =========================================================================
 * ROLLBACK MANAGER (Atomic File Checkpoints)
 * ========================================================================= */
static void rollback_dir_path(const OptPlatformInfo *info, char *dst, size_t cap)
{
    char sep = (info && info->path_sep == ';') ? '\\' : '/';
    snprintf(dst, cap, "%s%cRepairBackups", info ? info->config_dir : ".", sep);
}

static void rollback_index_path(const OptPlatformInfo *info, char *dst, size_t cap)
{
    char dir[300];
    char sep = (info && info->path_sep == ';') ? '\\' : '/';
    rollback_dir_path(info, dir, sizeof(dir));
    snprintf(dst, cap, "%s%cuniversal_rollback.log", dir, sep);
}

int opt_rollback_backup_file(const OptPlatformInfo *info, const char *rule_id, const char *file_path, char *out_id, size_t out_id_cap)
{
    char dir[300], idx_path[340], bak_path[380], id[64];
    char sep = (info && info->path_sep == ';') ? '\\' : '/';
    FILE *src_fp, *idx_fp;
    char *buf;
    long fsz;

    if (!info || !file_path || !opt_file_exists(file_path)) return 0;
    opt_mkdir_simple(info->config_dir);
    rollback_dir_path(info, dir, sizeof(dir));
    opt_mkdir_simple(dir);

    snprintf(id, sizeof(id), "%lu-%s", (unsigned long)time(NULL), rule_id ? rule_id : "FIX");
    snprintf(bak_path, sizeof(bak_path), "%s%c%s.bak", dir, sep, id);

    src_fp = fopen(file_path, "rb");
    if (!src_fp) return 0;
    fseek(src_fp, 0, SEEK_END);
    fsz = ftell(src_fp);
    if (fsz < 0 || fsz > 16 * 1024 * 1024) { fclose(src_fp); return 0; }
    fseek(src_fp, 0, SEEK_SET);
    buf = (char *)malloc((size_t)fsz + 1);
    if (!buf) { fclose(src_fp); return 0; }
    if (fsz > 0 && fread(buf, 1, (size_t)fsz, src_fp) != (size_t)fsz) {
        free(buf);
        fclose(src_fp);
        return 0;
    }
    fclose(src_fp);

    if (!opt_write_file_atomic(bak_path, buf, (size_t)fsz)) {
        free(buf);
        return 0;
    }
    free(buf);

    rollback_index_path(info, idx_path, sizeof(idx_path));
    idx_fp = fopen(idx_path, "ab");
    if (idx_fp) {
        fprintf(idx_fp, "%s|%s|%s\n", id, file_path, bak_path);
        fclose(idx_fp);
    }
    if (out_id && out_id_cap > 0) opt_str_copy(out_id, out_id_cap, id);
    return 1;
}

int opt_rollback_list(const OptPlatformInfo *info, OptBuf *out, int as_json)
{
    char idx_path[340], line[768];
    FILE *fp;
    int count = 0;

    rollback_index_path(info, idx_path, sizeof(idx_path));
    fp = fopen(idx_path, "rb");
    if (as_json) opt_buf_append_str(out, "{\"checkpoints\":[");
    if (fp) {
        while (fgets(line, sizeof(line), fp)) {
            char *p1 = strchr(line, '|');
            char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
            char *nl;
            if (!p1 || !p2) continue;
            *p1 = '\0';
            *p2 = '\0';
            nl = strpbrk(p2 + 1, "\r\n");
            if (nl) *nl = '\0';
            if (as_json) {
                if (count > 0) opt_buf_append_str(out, ",");
                opt_buf_append_str(out, "{\"id\":");
                opt_buf_append_json_str(out, line);
                opt_buf_append_str(out, ",\"target\":");
                opt_buf_append_json_str(out, p1 + 1);
                opt_buf_append_str(out, ",\"backup\":");
                opt_buf_append_json_str(out, p2 + 1);
                opt_buf_append_str(out, "}");
            } else {
                opt_buf_appendf(out, "  [%s] %s <- %s\n", line, p1 + 1, p2 + 1);
            }
            count++;
        }
        fclose(fp);
    }
    if (as_json) opt_buf_append_str(out, "]}");
    else if (count == 0) opt_buf_append_str(out, "  No rollback checkpoints found.\n");
    return count;
}

int opt_rollback_restore_last(const OptPlatformInfo *info, char *msg, size_t msg_cap)
{
    char idx_path[340], line[768], last_id[64] = {0}, last_target[300] = {0}, last_bak[380] = {0};
    FILE *fp, *bfp;
    long fsz;
    char *buf;

    rollback_index_path(info, idx_path, sizeof(idx_path));
    fp = fopen(idx_path, "rb");
    if (!fp) {
        opt_str_copy(msg, msg_cap, "No rollback checkpoint index found.");
        return 0;
    }
    while (fgets(line, sizeof(line), fp)) {
        char *p1 = strchr(line, '|');
        char *p2 = p1 ? strchr(p1 + 1, '|') : NULL;
        char *nl;
        if (!p1 || !p2) continue;
        *p1 = '\0';
        *p2 = '\0';
        nl = strpbrk(p2 + 1, "\r\n");
        if (nl) *nl = '\0';
        opt_str_copy(last_id, sizeof(last_id), line);
        opt_str_copy(last_target, sizeof(last_target), p1 + 1);
        opt_str_copy(last_bak, sizeof(last_bak), p2 + 1);
    }
    fclose(fp);

    if (!last_id[0] || !opt_file_exists(last_bak)) {
        opt_str_copy(msg, msg_cap, "No restorable checkpoint backup file available.");
        return 0;
    }

    bfp = fopen(last_bak, "rb");
    if (!bfp) {
        opt_str_copy(msg, msg_cap, "Cannot open backup file.");
        return 0;
    }
    fseek(bfp, 0, SEEK_END);
    fsz = ftell(bfp);
    fseek(bfp, 0, SEEK_SET);
    buf = (char *)malloc((size_t)fsz + 1);
    if (!buf) { fclose(bfp); return 0; }
    if (fsz > 0 && fread(buf, 1, (size_t)fsz, bfp) != (size_t)fsz) {
        free(buf);
        fclose(bfp);
        return 0;
    }
    fclose(bfp);

    if (!opt_write_file_atomic(last_target, buf, (size_t)fsz)) {
        free(buf);
        opt_str_copy(msg, msg_cap, "Failed to restore target file (check permissions).");
        return 0;
    }
    free(buf);
    snprintf(msg, msg_cap, "Restored checkpoint %s to %s", last_id, last_target);
    return 1;
}

/* =========================================================================
 * DIAGNOSTIC PROBES (Universal, POSIX, Windows)
 * ========================================================================= */
static void probe_hosts(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    FILE *fp;
    char line[512];
    int line_no = 0, bad_count = 0;
    char sample[160] = {0};

    if (!opt_file_exists(info->hosts_path)) {
        add_finding(out, cnt, max_out, "NET_HOSTS_MISSING", "Network", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            "System hosts file is missing",
            "Missing hosts file breaks local hostname resolution.",
            info->hosts_path,
            "Recreate clean default hosts file.");
        return;
    }

    fp = fopen(info->hosts_path, "rb");
    if (!fp) return;
    while (fgets(line, sizeof(line), fp)) {
        line_no++;
        if (!opt_hosts_line_valid(line)) {
            bad_count++;
            if (!sample[0]) {
                char *nl = strpbrk(line, "\r\n");
                if (nl) *nl = '\0';
                snprintf(sample, sizeof(sample), "Line %d: %.120s", line_no, line);
            }
        }
    }
    fclose(fp);

    if (bad_count > 0) {
        char title[160];
        snprintf(title, sizeof(title), "Hosts file contains %d malformed entry(ies)", bad_count);
        add_finding(out, cnt, max_out, "NET_HOSTS_MALFORMED", "Network", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            title,
            "Invalid syntax in hosts file can cause DNS anomalies.",
            sample,
            "Back up hosts once and comment out malformed lines safely.");
    }
}

static void probe_env_path(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    const char *raw = getenv("PATH");
    char copy[4096];
    char sep_str[2];
    char *tok;
    char seen[128][256];
    int seen_count = 0, dup_count = 0, missing_count = 0, has_dot = 0;
    char sample[192] = {0};

    if (!raw || !*raw) return;
    opt_str_copy(copy, sizeof(copy), raw);
    sep_str[0] = info->path_sep;
    sep_str[1] = '\0';

    {
        char *save = NULL;
        tok = opt_strtok_r(copy, sep_str, &save);
        while (tok) {
            int i, is_dup = 0;
            while (*tok == ' ') tok++;
            if (strcmp(tok, ".") == 0 || strcmp(tok, "./") == 0 || strcmp(tok, ".\\") == 0) {
                has_dot = 1;
            } else if (*tok) {
                for (i = 0; i < seen_count; i++) {
                    int eq = info->case_sensitive ? (strcmp(seen[i], tok) == 0) : (opt_str_icmp(seen[i], tok) == 0);
                    if (eq) { is_dup = 1; break; }
                }
                if (is_dup) {
                    dup_count++;
                    if (!sample[0]) opt_str_copy(sample, sizeof(sample), tok);
                } else if (seen_count < 128) {
                    opt_str_copy(seen[seen_count++], sizeof(seen[0]), tok);
                    if (!strchr(tok, '%') && !strchr(tok, '$') && (info->capabilities & OPT_CAP_EXEC) && !opt_dir_exists(tok)) {
                        missing_count++;
                        if (!sample[0]) opt_str_copy(sample, sizeof(sample), tok);
                    }
                }
            }
            tok = opt_strtok_r(NULL, sep_str, &save);
        }
    }

    if (has_dot) {
        add_finding(out, cnt, max_out, "ENV_PATH_INSECURE_DOT", "RegistryAndShell", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
            "Insecure current-directory ('.') entry in PATH",
            "Allows binary hijacking when running commands from untrusted folders.",
            "PATH contains '.'",
            "Remove '.' from system/shell PATH configuration.");
    }
    if (dup_count > 0 || missing_count > 0) {
        char title[160];
        snprintf(title, sizeof(title), "PATH contains %d duplicate(s) and %d missing folder(s)", dup_count, missing_count);
        add_finding(out, cnt, max_out, "ENV_PATH_HYGIENE", "RegistryAndShell", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
            title,
            "Stale or duplicate PATH entries slow command lookups.",
            sample[0] ? sample : "Duplicate/missing entries",
            "Remove dead and duplicate entries from environment PATH.");
    }
}

static void probe_storage_ram(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    OptHardwareInfo hw;
    opt_detect_hardware(info, &hw);

    if (hw.disk_total_gb > 0 && hw.disk_free_gb < 10) {
        char title[160], ev[160];
        snprintf(title, sizeof(title), "Low free disk space on system volume (%llu GB free)", (unsigned long long)hw.disk_free_gb);
        snprintf(ev, sizeof(ev), "Free: %llu GB / Total: %llu GB", (unsigned long long)hw.disk_free_gb, (unsigned long long)hw.disk_total_gb);
        add_finding(out, cnt, max_out, "DISK_LOW_SPACE", "Storage",
            hw.disk_free_gb < 4 ? OPT_SEV_CRITICAL : OPT_SEV_WARNING, OPT_SAFE_AUTO,
            title,
            "Low disk space degrades OS stability and blocks updates.",
            ev,
            "Clean temporary files and crash dumps.");
    }

    if (hw.ram_total_mb > 0) {
        double used_pct = 100.0 * (1.0 - ((double)hw.ram_avail_mb / (double)hw.ram_total_mb));
        if (used_pct >= 90.0) {
            char title[160], ev[160];
            snprintf(title, sizeof(title), "High system RAM pressure (%.0f%% in use)", used_pct);
            snprintf(ev, sizeof(ev), "Available: %llu MB / Total: %llu MB", (unsigned long long)hw.ram_avail_mb, (unsigned long long)hw.ram_total_mb);
            add_finding(out, cnt, max_out, "UNI_RAM_PRESSURE", "Storage",
                used_pct >= 96.0 ? OPT_SEV_CRITICAL : OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                title,
                "Low available physical memory causes heavy paging or OOM termination.",
                ev,
                "Close memory-intensive processes or inspect background leaks.");
        }
    }
}

static void probe_dns_latency(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    uint64_t ms = 0;
    int ok;
    (void)info;
    ok = opt_dns_lookup_ms("one.one.one.one", &ms);
    if (!ok) {
        add_finding(out, cnt, max_out, "NET_DNS_FAILED", "Network", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            "DNS resolution test failed for one.one.one.one",
            "Offline network, stale DNS cache, or unreachable DNS server.",
            "getaddrinfo(one.one.one.one) failed",
            "Flush OS DNS cache and verify network adapter DNS configuration.");
    } else if (ms > 1500) {
        char title[160], ev[128];
        snprintf(title, sizeof(title), "High DNS resolution latency (%llu ms)", (unsigned long long)ms);
        snprintf(ev, sizeof(ev), "one.one.one.one resolved in %llu ms", (unsigned long long)ms);
        add_finding(out, cnt, max_out, "NET_DNS_SLOW", "Network", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            title,
            "Slow upstream DNS resolver or bloated local resolver cache.",
            ev,
            "Flush DNS cache or switch to a low-latency DNS provider.");
    }
}

static void probe_process_pressure(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    uint64_t ram_mb = 0;
    int handles = 0;
    (void)info;
    opt_get_process_metrics(&ram_mb, &handles);
    if (ram_mb > 256 || handles > 1024) {
        char ev[128];
        snprintf(ev, sizeof(ev), "Process RAM=%llu MB, Handles/FDs=%d", (unsigned long long)ram_mb, handles);
        add_finding(out, cnt, max_out, "UNI_PROC_PRESSURE", "AppRuntime", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
            "Elevated Optimizer native process resource footprint",
            "Unexpected handle/FD growth or memory retention.",
            ev,
            "Inspect open handles or restart long-running daemon mode.");
    }
}

#if OPT_TIER_POSIX
static void probe_posix_services(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[1024];
    int rc = -1;
    if (strcmp(info->init_system, "systemd") == 0) {
        if (opt_run_command("systemctl --failed --no-legend --plain 2>/dev/null", cmd_out, sizeof(cmd_out), &rc) && rc == 0 && cmd_out[0]) {
            add_finding(out, cnt, max_out, "POSIX_FAILED_UNITS", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
                "Failed systemd unit(s) detected",
                "One or more system daemons exited abnormally.",
                cmd_out,
                "Inspect failed units via systemctl status and restart.");
        }
    }
}

static void probe_posix_resolv(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    FILE *fp;
    char line[256];
    int has_ns = 0;
    (void)info;
    fp = fopen("/etc/resolv.conf", "r");
    if (!fp) {
        add_finding(out, cnt, max_out, "POSIX_RESOLV_MISSING", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
            "/etc/resolv.conf is missing",
            "POSIX resolver has no nameserver configuration.",
            "/etc/resolv.conf not found",
            "Verify systemd-resolved or NetworkManager configuration.");
        return;
    }
    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p && isspace((unsigned char)*p)) p++;
        if (strncmp(p, "nameserver", 10) == 0 && isspace((unsigned char)p[10])) { has_ns = 1; break; }
    }
    fclose(fp);
    if (!has_ns) {
        add_finding(out, cnt, max_out, "POSIX_RESOLV_EMPTY", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
            "/etc/resolv.conf contains no nameserver directive",
            "DNS queries cannot be forwarded without a configured nameserver.",
            "/etc/resolv.conf",
            "Add a valid nameserver (e.g. 1.1.1.1) or restart network manager.");
    }
}

static void probe_posix_inodes(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[2048];
    int rc = -1;
    (void)info;
    if (opt_run_command("df -Pi 2>/dev/null", cmd_out, sizeof(cmd_out), &rc) && rc == 0) {
        char *save = NULL;
        char *line = opt_strtok_r(cmd_out, "\n", &save);
        line = opt_strtok_r(NULL, "\n", &save); /* skip header */
        while (line) {
            char fs[128], pct_str[32], mnt[128];
            unsigned long tot, used, avail;
            if (sscanf(line, "%127s %lu %lu %lu %31s %127s", fs, &tot, &used, &avail, pct_str, mnt) == 6) {
                int pct = atoi(pct_str);
                if (pct >= 90) {
                    char title[160], ev[160];
                    snprintf(title, sizeof(title), "High inode usage on %s (%d%%)", mnt, pct);
                    snprintf(ev, sizeof(ev), "%s mounted on %s (%s)", fs, mnt, pct_str);
                    add_finding(out, cnt, max_out, "POSIX_INODE_HIGH", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                        title, "Filesystem inode exhaustion blocks file creation.", ev,
                        "Remove stale temporary or cache files on the affected mount.");
                    break;
                }
            }
            line = opt_strtok_r(NULL, "\n", &save);
        }
    }
}

static void probe_posix_perms(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    const char *files[] = { "/etc/hosts", "/etc/passwd", "/etc/sudoers", NULL };
    int i;
    (void)info;
    for (i = 0; files[i]; i++) {
        struct stat st;
        if (stat(files[i], &st) == 0 && (st.st_mode & S_IWOTH)) {
            char title[160];
            snprintf(title, sizeof(title), "Critical file %s is world-writable", files[i]);
            add_finding(out, cnt, max_out, "POSIX_WORLD_WRITABLE", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                title,
                "Any local user can tamper with this critical system file.",
                files[i],
                "Remove world-write permission via chmod o-w.");
        }
    }
}

static void probe_posix_pkg(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[1024];
    int rc = -1;
    if (strcmp(info->pkg_manager, "apt-get") == 0) {
        if (opt_run_command("dpkg --audit 2>/dev/null", cmd_out, sizeof(cmd_out), &rc) && rc == 0 && cmd_out[0]) {
            add_finding(out, cnt, max_out, "POSIX_PKG_BROKEN", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
                "dpkg --audit reported unconfigured/broken packages",
                "Interrupted apt/dpkg transaction.",
                cmd_out,
                "Run dpkg --configure -a to complete pending package configuration.");
        }
    } else if (strcmp(info->pkg_manager, "pacman") == 0 && opt_file_exists("/var/lib/pacman/db.lck")) {
        add_finding(out, cnt, max_out, "POSIX_PKG_LOCKED", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
            "Stale pacman database lock detected",
            "Leftover /var/lib/pacman/db.lck blocks package operations.",
            "/var/lib/pacman/db.lck",
            "Verify pacman is not running and remove db.lck.");
    }
}
#endif

#if OPT_TIER_WIN32
static int win_reg_dword_nonzero(HKEY root, const char *subkey, const char *val)
{
    HKEY hk = NULL;
    DWORD data = 0, sz = sizeof(data), type = 0;
    int hit = 0;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, val, NULL, &type, (LPBYTE)&data, &sz) == ERROR_SUCCESS && type == REG_DWORD && data != 0)
            hit = 1;
        RegCloseKey(hk);
    }
    return hit;
}

static void probe_win_policies(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    struct { const char *name; const char *path; const char *val; } checks[] = {
        { "Task Manager", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableTaskMgr" },
        { "Command Prompt", "Software\\Policies\\Microsoft\\Windows\\System", "DisableCMD" },
        { "Control Panel", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoControlPanel" },
        { "Registry Editor", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableRegistryTools" },
        { "Run Dialog", "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoRun" }
    };
    int i, blocked = 0;
    char ev[256] = {0};
    OptBuf eb;
    (void)info;
    opt_buf_init(&eb, ev, sizeof(ev));

    for (i = 0; i < (int)(sizeof(checks) / sizeof(checks[0])); i++) {
        if (win_reg_dword_nonzero(HKEY_CURRENT_USER, checks[i].path, checks[i].val) ||
            win_reg_dword_nonzero(HKEY_LOCAL_MACHINE, checks[i].path, checks[i].val)) {
            if (blocked > 0) opt_buf_append_str(&eb, ", ");
            opt_buf_append_str(&eb, checks[i].name);
            blocked++;
        }
    }
    if (blocked > 0) {
        char title[160];
        snprintf(title, sizeof(title), "Restricted Windows admin tool(s) detected (%d)", blocked);
        add_finding(out, cnt, max_out, "WIN_POLICY_LOCKOUT", "SystemPolicies", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
            title,
            "Registry lockout policies disable essential Windows administration tools.",
            ev,
            "Reset lockout policies to 0 in Registry.");
    }
}

static void probe_win_firewall(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    const char *profiles[] = { "DomainProfile", "StandardProfile", "PublicProfile" };
    int i, off = 0;
    (void)info;
    for (i = 0; i < 3; i++) {
        char path[160];
        HKEY hk = NULL;
        DWORD data = 1, sz = sizeof(data), type = 0;
        snprintf(path, sizeof(path), "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\%s", profiles[i]);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "EnableFirewall", NULL, &type, (LPBYTE)&data, &sz) == ERROR_SUCCESS && type == REG_DWORD && data == 0)
                off++;
            RegCloseKey(hk);
        }
    }
    if (off > 0) {
        char title[160];
        snprintf(title, sizeof(title), "Windows Firewall disabled on %d profile(s)", off);
        add_finding(out, cnt, max_out, "WIN_FIREWALL_OFF", "SystemPolicies", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
            title,
            "Network firewall profiles are turned off.",
            "EnableFirewall == 0",
            "Re-enable Windows Defender Firewall via netsh advfirewall.");
    }
}

static void probe_win_ifeo_shell(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    const char *bins[] = { "taskmgr.exe", "cmd.exe", "regedit.exe", "explorer.exe", "powershell.exe", "msconfig.exe", NULL };
    int i, hijacks = 0;
    char ev[256] = {0};
    OptBuf eb;
    HKEY hk = NULL;
    (void)info;
    opt_buf_init(&eb, ev, sizeof(ev));

    for (i = 0; bins[i]; i++) {
        char sub[192], dbg[256] = {0};
        DWORD sz = sizeof(dbg), type = 0;
        snprintf(sub, sizeof(sub), "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\%s", bins[i]);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, sub, 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "Debugger", NULL, &type, (LPBYTE)dbg, &sz) == ERROR_SUCCESS && dbg[0]) {
                if (!opt_str_istr(dbg, "procexp") && !opt_str_istr(dbg, "SystemInformer")) {
                    if (hijacks > 0) opt_buf_append_str(&eb, "; ");
                    opt_buf_appendf(&eb, "%s->%s", bins[i], dbg);
                    hijacks++;
                }
            }
            RegCloseKey(hk);
        }
    }
    if (hijacks > 0) {
        char title[160];
        snprintf(title, sizeof(title), "IFEO Debugger hijack detected on %d critical binary(ies)", hijacks);
        add_finding(out, cnt, max_out, "REG_IFEO_HIJACK", "RegistryAndShell", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
            title, "IFEO Debugger redirects block launching Windows administrative binaries.", ev,
            "Delete invalid Debugger values from Image File Execution Options.");
    }

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        char sh[256] = {0};
        DWORD sz = sizeof(sh), type = 0;
        if (RegQueryValueExA(hk, "Shell", NULL, &type, (LPBYTE)sh, &sz) == ERROR_SUCCESS && sh[0] && opt_str_icmp(sh, "explorer.exe") != 0) {
            add_finding(out, cnt, max_out, "REG_WINLOGON_SHELL", "RegistryAndShell", OPT_SEV_CRITICAL, OPT_SAFE_MODERATE,
                "Winlogon Shell value is altered from explorer.exe",
                "Desktop shell launches a non-standard program instead of explorer.exe.",
                sh, "Restore Winlogon\\Shell to explorer.exe.");
        }
        RegCloseKey(hk);
    }
}

static void probe_win_proxy(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    HKEY hk = NULL;
    DWORD enabled = 0, sz = sizeof(enabled), type = 0;
    char server[256] = {0};
    DWORD ssz = sizeof(server);
    (void)info;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, "ProxyEnable", NULL, &type, (LPBYTE)&enabled, &sz) == ERROR_SUCCESS && enabled == 1) {
            RegQueryValueExA(hk, "ProxyServer", NULL, NULL, (LPBYTE)server, &ssz);
            if (server[0] && (strstr(server, "127.0.0.1") || strstr(server, "localhost"))) {
                add_finding(out, cnt, max_out, "NET_LOCAL_PROXY_ACTIVE", "Network", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                    "Local loopback Windows proxy is enabled",
                    "Loopback system proxy often remains after a proxy/VPN tool exits abnormally.",
                    server, "Disable ProxyEnable in HKCU Internet Settings.");
            }
        }
        RegCloseKey(hk);
    }
}

static void probe_win_wmi_dism(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[512];
    int rc = -1;
    if (!info->is_elevated) return;
    if (opt_run_command("winmgmt /verifyrepository 2>&1", cmd_out, sizeof(cmd_out), &rc)) {
        if (rc != 0 && rc != 5 && !opt_str_istr(cmd_out, "access is denied") && !opt_str_istr(cmd_out, "acesso negado")) {
            add_finding(out, cnt, max_out, "SYS_WMI_INCONSISTENT", "SystemIntegrity", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                "WMI Repository inconsistency detected",
                "WMI verification failed.",
                cmd_out,
                "Run winmgmt /salvagerepository to repair WMI.");
        }
    }
    if (opt_run_command("dism.exe /Online /Cleanup-Image /CheckHealth 2>&1", cmd_out, sizeof(cmd_out), &rc)) {
        if (rc != 740 && (opt_str_istr(cmd_out, "repairable") || opt_str_istr(cmd_out, "corrupt"))) {
            add_finding(out, cnt, max_out, "SYS_DISM_CORRUPTION", "SystemIntegrity", OPT_SEV_CRITICAL, OPT_SAFE_MODERATE,
                "Windows Component Store corruption flagged by DISM",
                "DISM /CheckHealth detected repairable image corruption.",
                cmd_out,
                "Run DISM /Online /Cleanup-Image /RestoreHealth and sfc /scannow.");
        }
    }
}
#endif

/* ---- Extreme Universal Probes: Loopback, Hosts Lock, Clock Sanity, Proxy Env ---- */
static void probe_loopback_integrity(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    uint64_t ms = 0;
    (void)info;
    if (!opt_dns_lookup_ms("localhost", &ms)) {
        add_finding(out, cnt, max_out, "NET_LOCALHOST_BROKEN", "NetworkAndDns", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
            "Localhost loopback DNS resolution failed",
            "Resolving 'localhost' failed; local IPC, dev servers, databases, and loopback services may fail.",
            "localhost lookup returned failure",
            "Flush OS DNS cache and inspect system hosts file for 127.0.0.1 localhost.");
    } else if (ms > 500) {
        char ev[96];
        snprintf(ev, sizeof(ev), "localhost resolution took %llu ms", (unsigned long long)ms);
        add_finding(out, cnt, max_out, "NET_LOCALHOST_SLOW", "NetworkAndDns", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            "Localhost resolution is abnormally slow",
            "Loopback resolution exceeded 500ms, indicating DNS timeout before local fallback.",
            ev,
            "Flush DNS cache and ensure 127.0.0.1 localhost is configured.");
    }
}

static void probe_hosts_lock(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    if (!info || !info->hosts_path[0] || !opt_file_exists(info->hosts_path)) return;
#if OPT_TIER_WIN32
    {
        DWORD attrs = GetFileAttributesA(info->hosts_path);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            add_finding(out, cnt, max_out, "NET_HOSTS_READONLY", "NetworkAndDns", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                "System hosts file is locked Read-Only",
                "Read-only attribute blocks Optimizer and administrators from updating hosts entries.",
                info->hosts_path,
                "Clear the Read-Only attribute on the hosts file.");
        }
    }
#elif OPT_TIER_POSIX
    {
        struct stat st;
        if (stat(info->hosts_path, &st) == 0 && (st.st_mode & 0200) == 0) {
            add_finding(out, cnt, max_out, "NET_HOSTS_READONLY", "NetworkAndDns", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                "System hosts file lacks owner write permission",
                "Missing owner write bit prevents hosts repairs and updates.",
                info->hosts_path,
                "Restore owner write bit (chmod u+w) on hosts file.");
        }
    }
#endif
}

static void probe_clock_sanity(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    time_t now = time(NULL);
    struct tm tm_buf;
    int tm_ok = 0;
    (void)info;
#if OPT_TIER_WIN32
    tm_ok = (localtime_s(&tm_buf, &now) == 0);
#elif OPT_TIER_POSIX
    tm_ok = (localtime_r(&now, &tm_buf) != NULL);
#else
    {
        struct tm *lt = localtime(&now);
        if (lt) { tm_buf = *lt; tm_ok = 1; }
    }
#endif
    if (tm_ok) {
        int year = tm_buf.tm_year + 1900;
        if (year < 2024 || year > 2040) {
            char ev[96];
            snprintf(ev, sizeof(ev), "Detected system year: %d", year);
            add_finding(out, cnt, max_out, "SYS_CLOCK_SKEW", "SystemIntegrity", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                "System clock is severely out of range",
                "An invalid system clock breaks TLS certificates, HTTPS connections, OAuth tokens, and package verification.",
                ev,
                "Synchronize system clock via NTP / w32tm / timedatectl.");
        }
    }
}

static void probe_proxy_env(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    static const char *vars[] = { "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy" };
    int i;
    (void)info;
    for (i = 0; i < 4; i++) {
        const char *val = getenv(vars[i]);
        if (val && *val) {
            OptParsedUrl u;
            if (!opt_parse_http_url(val, &u)) {
                char ev[192];
                snprintf(ev, sizeof(ev), "%s=%s", vars[i], val);
                add_finding(out, cnt, max_out, "NET_PROXY_ENV_INVALID", "NetworkAndDns", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                    "Malformed proxy environment variable detected",
                    "An invalid HTTP_PROXY/HTTPS_PROXY variable breaks CLI tools, package managers, and API clients.",
                    ev,
                    "Unset or correct the malformed proxy environment variable.");
                break;
            }
        }
    }
}

#if OPT_TIER_WIN32
static void probe_win_tls_hardening(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    HKEY hk = NULL;
    DWORD val = 0, sz = sizeof(val);
    (void)info;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
        0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, "Enabled", NULL, NULL, (LPBYTE)&val, &sz) == ERROR_SUCCESS && val == 0) {
            add_finding(out, cnt, max_out, "SEC_WIN_TLS12_DISABLED", "SecurityAndPolicies", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                "Windows SCHANNEL TLS 1.2 Client is explicitly disabled",
                "Disabling TLS 1.2 breaks HTTPS connections, Windows Update, winget, and modern APIs.",
                "HKLM\\...\\SCHANNEL\\Protocols\\TLS 1.2\\Client\\Enabled = 0",
                "Re-enable SCHANNEL TLS 1.2 Client (Enabled=1, DisabledByDefault=0).");
        }
        RegCloseKey(hk);
    }
}
#endif

static void probe_pkg_locks(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    (void)info;
#if OPT_TIER_WIN32
    {
        HKEY hk = NULL;
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            char cmd_out[256];
            int rc = -1;
            RegCloseKey(hk);
            if (opt_run_command("tasklist /FI \"IMAGENAME eq msiexec.exe\" /NH 2>&1", cmd_out, sizeof(cmd_out), &rc) &&
                !opt_str_istr(cmd_out, "msiexec.exe")) {
                add_finding(out, cnt, max_out, "PKG_WIN_MSI_STALE_LOCK", "RegistryAndShell", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                    "Stale Windows Installer (MSI) InProgress lock detected",
                    "A leftover Installer\\InProgress registry key blocks software installations with Error 1618.",
                    "HKLM\\...\\Installer\\InProgress exists with no active msiexec.exe",
                    "Remove stale Windows Installer InProgress lock key.");
            }
        }
    }
#elif OPT_TIER_POSIX
    {
        static const char *locks[] = { "/var/lib/dpkg/lock-frontend", "/var/lib/pacman/db.lck", "/var/cache/dnf/metadata_lock.pid" };
        int i;
        time_t now = time(NULL);
        for (i = 0; i < 3; i++) {
            struct stat st;
            if (stat(locks[i], &st) == 0 && (now - st.st_mtime) > 1800) {
                add_finding(out, cnt, max_out, "PKG_POSIX_STALE_LOCK", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
                    "Stale package manager lock file detected",
                    "An abandoned lock file older than 30 minutes blocks package updates and repairs.",
                    locks[i],
                    "Back up and remove stale lock file, then run package manager recovery.");
                break;
            }
        }
    }
#endif
}

#if OPT_TIER_WIN32
static void probe_win_reg_conflicts(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    HKEY hk = NULL;
    char buf[512];
    DWORD sz = sizeof(buf), dw = 0, dwsz = sizeof(dw);
    (void)info;

    if (RegOpenKeyExA(HKEY_CLASSES_ROOT, "exefile\\shell\\open\\command", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, "", NULL, NULL, (LPBYTE)buf, &sz) == ERROR_SUCCESS && sz > 1) {
            buf[sizeof(buf) - 1] = '\0';
            if (opt_str_icmp(buf, "\"%1\" %*") != 0) {
                add_finding(out, cnt, max_out, "REG_EXE_ASSOCIATION_CORRUPT", "RegistryAndShell", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                    "Corrupted or hijacked .exe Registry association",
                    "HKCR\\exefile\\shell\\open\\command does not equal '\"%1\" %*', breaking executable launches.",
                    buf,
                    "Restore default '\"%1\" %*' executable open command.");
            }
        }
        RegCloseKey(hk);
    }

    hk = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        sz = sizeof(buf);
        buf[0] = '\0';
        if (RegQueryValueExA(hk, "LoadAppInit_DLLs", NULL, NULL, (LPBYTE)&dw, &dwsz) == ERROR_SUCCESS && dw != 0 &&
            RegQueryValueExA(hk, "AppInit_DLLs", NULL, NULL, (LPBYTE)buf, &sz) == ERROR_SUCCESS && buf[0] != '\0') {
            add_finding(out, cnt, max_out, "REG_APPINIT_DLL_CONFLICT", "RegistryAndShell", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                "Active AppInit_DLLs global DLL injection conflict",
                "Global AppInit_DLLs injection causes app crashes and software conflicts across desktop processes.",
                buf,
                "Disable LoadAppInit_DLLs and clear AppInit_DLLs.");
        }
        RegCloseKey(hk);
    }
}
#endif

#if OPT_TIER_POSIX
static void probe_posix_lib_symlinks(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[512];
    int rc = -1;
    (void)info;
    if (opt_dir_exists("/usr/local/bin") &&
        opt_run_command("find /usr/local/bin -maxdepth 1 -xtype l 2>/dev/null", cmd_out, sizeof(cmd_out), &rc) &&
        cmd_out[0] != '\0') {
        add_finding(out, cnt, max_out, "POSIX_BROKEN_SYMLINKS", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_AUTO,
            "Broken executable symlinks in /usr/local/bin",
            "Dangling symlinks cause command lookup failures and software conflicts.",
            cmd_out,
            "Remove broken symlinks from /usr/local/bin.");
    }
}
#endif

static void probe_missing_sysfiles(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    if (!info) return;
#if OPT_TIER_WIN32
    {
        const char *sysroot = getenv("SystemRoot");
        static const char *bins[] = { "cmd.exe", "svchost.exe", "dism.exe", "sfc.exe", "netsh.exe", "ws2_32.dll", "kernel32.dll", NULL };
        char missing[256] = {0}, full[320];
        int i, mcnt = 0;
        if (sysroot && *sysroot) {
            for (i = 0; bins[i] != NULL; i++) {
                snprintf(full, sizeof(full), "%s\\System32\\%s", sysroot, bins[i]);
                if (!opt_file_exists(full)) {
                    if (mcnt > 0) strncat(missing, ", ", sizeof(missing) - strlen(missing) - 1);
                    strncat(missing, bins[i], sizeof(missing) - strlen(missing) - 1);
                    mcnt++;
                }
            }
            if (mcnt > 0) {
                add_finding(out, cnt, max_out, "SYS_MISSING_CRITICAL_BINARIES", "SystemIntegrity", OPT_SEV_CRITICAL, OPT_SAFE_MODERATE,
                    "Missing critical Windows system binaries",
                    "Missing OS binaries cause boot errors, broken commands, and application crashes.",
                    missing,
                    "Run DISM /Online /Cleanup-Image /RestoreHealth and sfc /scannow.");
            }
            snprintf(full, sizeof(full), "%s\\System32\\vcruntime140.dll", sysroot);
            if (!opt_file_exists(full)) {
                add_finding(out, cnt, max_out, "SYS_MISSING_VCRUNTIME_DLL", "AppRuntime", OPT_SEV_WARNING, OPT_SAFE_MODERATE,
                    "Missing Visual C++ runtime (vcruntime140.dll)",
                    "Native apps fail to launch when vcruntime140.dll is absent.",
                    full,
                    "Install Microsoft Visual C++ 2015-2022 Redistributable via winget.");
            }
        }
        if (info->hosts_path[0] && !opt_file_exists(info->hosts_path)) {
            add_finding(out, cnt, max_out, "SYS_MISSING_HOSTS_FILE", "NetworkAndDns", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                "System hosts file is missing",
                "Missing hosts file breaks local hostname resolution.",
                info->hosts_path,
                "Recreate RFC-compliant system hosts file with localhost loopback.");
        }
    }
#elif OPT_TIER_POSIX
    {
        if (!opt_file_exists("/etc/hosts") || !opt_file_exists("/etc/resolv.conf")) {
            add_finding(out, cnt, max_out, "SYS_MISSING_POSIX_FILES", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                "Missing critical POSIX network config (/etc/hosts or /etc/resolv.conf)",
                "Missing /etc/hosts or /etc/resolv.conf breaks DNS and local networking.",
                !opt_file_exists("/etc/hosts") ? "/etc/hosts" : "/etc/resolv.conf",
                "Recreate missing /etc/hosts and /etc/resolv.conf atomically.");
        }
    }
#endif
}

#if OPT_TIER_WIN32
static void probe_win_shell_uac(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    HKEY hk = NULL;
    char buf[512];
    DWORD sz = sizeof(buf), dw = 0, dwsz = sizeof(dw);
    (void)info;

    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        buf[0] = '\0';
        if (RegQueryValueExA(hk, "Userinit", NULL, NULL, (LPBYTE)buf, &sz) == ERROR_SUCCESS && buf[0] != '\0') {
            buf[sizeof(buf) - 1] = '\0';
            if (!opt_str_istr(buf, "userinit.exe")) {
                add_finding(out, cnt, max_out, "REG_WINLOGON_USERINIT_CORRUPT", "RegistryAndShell", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                    "Corrupted Winlogon Userinit value (sign-in loop risk)",
                    "Missing userinit.exe in Winlogon causes immediate logoff loops on Windows login.",
                    buf,
                    "Restore default Winlogon Userinit path.");
            }
        }
        RegCloseKey(hk);
    }

    hk = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\W32Time", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
        if (RegQueryValueExA(hk, "Start", NULL, NULL, (LPBYTE)&dw, &dwsz) == ERROR_SUCCESS && dw == 4) {
            add_finding(out, cnt, max_out, "SVC_W32TIME_DISABLED", "WindowsServices", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                "Windows Time service (W32Time) is disabled",
                "Clock drift breaks HTTPS/TLS certificates and Windows Update.",
                "HKLM\\...\\Services\\W32Time\\Start = 4",
                "Re-enable W32Time and trigger NTP synchronization.");
        }
        RegCloseKey(hk);
    }
}
#endif

static void probe_smart_health(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    char cmd_out[512];
    int rc = -1;
    (void)info;
#if OPT_TIER_WIN32
    if (opt_run_command("wmic diskdrive get status 2>&1", cmd_out, sizeof(cmd_out), &rc) && rc == 0) {
        if (opt_str_istr(cmd_out, "Pred Fail") || opt_str_istr(cmd_out, "Degraded") || opt_str_istr(cmd_out, "Error")) {
            add_finding(out, cnt, max_out, "HW_DISK_SMART_FAILURE", "SystemIntegrity", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                "Disk drive SMART predictive failure warning detected",
                "Storage hardware reported Pred Fail / Degraded status via WMI.",
                cmd_out,
                "Back up all critical files immediately and replace the failing drive.");
        }
    }
#elif OPT_TIER_POSIX
    if (opt_run_command("smartctl -H /dev/sda 2>/dev/null", cmd_out, sizeof(cmd_out), &rc)) {
        if (opt_str_istr(cmd_out, "FAILED")) {
            add_finding(out, cnt, max_out, "HW_DISK_SMART_FAILURE", "PosixSystem", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                "SMART health test FAILED on /dev/sda",
                "Storage drive reported imminent hardware failure via smartctl.",
                cmd_out,
                "Back up all critical data immediately and replace the affected disk.");
        }
    }
#endif
}

static void probe_sec_hardening(const OptPlatformInfo *info, OptFinding *out, int *cnt, int max_out)
{
    (void)info;
#if OPT_TIER_WIN32
    {
        HKEY hk = NULL;
        DWORD dw = 0, sz = sizeof(dw);
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
            if (RegQueryValueExA(hk, "SMB1", NULL, NULL, (LPBYTE)&dw, &sz) == ERROR_SUCCESS && dw == 1) {
                add_finding(out, cnt, max_out, "SEC_SMBV1_ENABLED", "SecurityAndPolicies", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                    "Legacy insecure SMBv1 protocol is enabled",
                    "SMBv1 is vulnerable to remote worm/ransomware exploits.",
                    "HKLM\\...\\LanmanServer\\Parameters\\SMB1 = 1",
                    "Disable SMBv1 (SMB1 = 0).");
            }
            RegCloseKey(hk);
        }
    }
#elif OPT_TIER_POSIX
    {
        FILE *fp = fopen("/etc/ssh/sshd_config", "rb");
        if (fp) {
            char line[256];
            while (fgets(line, sizeof(line), fp)) {
                char *p = line;
                while (*p == ' ' || *p == '\t') p++;
                if (*p == '#' || *p == '\0') continue;
                if (opt_str_istr(p, "PermitRootLogin") && opt_str_istr(p, "yes")) {
                    add_finding(out, cnt, max_out, "SEC_SSH_ROOT_LOGIN", "PosixSystem", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                        "SSH server allows direct root login (PermitRootLogin yes)",
                        "Allowing direct root password login increases brute-force compromise risk.",
                        line,
                        "Set 'PermitRootLogin prohibit-password' or 'no' in /etc/ssh/sshd_config.");
                    break;
                }
            }
            fclose(fp);
        }
    }
#endif
}

/* Heavy probes placed first to maximize I/O overlap in parallel batches */
static const OptProbeDef g_probes[] = {
#if OPT_TIER_WIN32
    { "WIN_WMI_DISM", "WMI & Component Store (DISM)", OPT_CAP_WIN_WMI, 1, probe_win_wmi_dism },
#endif
#if OPT_TIER_POSIX
    { "POSIX_PKG", "POSIX Package Manager Health", OPT_CAP_PACKAGES, 1, probe_posix_pkg },
#endif
    { "UNI_SMART", "SSD/HDD SMART Predictive Failure", OPT_CAP_EXEC, 1, probe_smart_health },
    { "UNI_DNS", "DNS Resolution & Latency", OPT_CAP_DNS, 1, probe_dns_latency },
    { "UNI_STORAGE", "Disk Space & RAM Pressure", OPT_CAP_FILESYSTEM, 1, probe_storage_ram },
    { "UNI_MISSING_SYS", "Missing & Corrupted Critical System Files", OPT_CAP_FILESYSTEM, 0, probe_missing_sysfiles },
    { "UNI_SEC_HARDEN", "Security Hardening (SMBv1 / SSH Root)", OPT_CAP_NONE, 0, probe_sec_hardening },
    { "UNI_HOSTS", "Hosts File Token Integrity", OPT_CAP_HOSTS, 0, probe_hosts },
    { "UNI_HOSTS_LOCK", "Hosts File Read-Only Write Lock", OPT_CAP_HOSTS, 0, probe_hosts_lock },
    { "UNI_LOOPBACK", "Localhost Loopback Integrity", OPT_CAP_DNS, 0, probe_loopback_integrity },
    { "UNI_CLOCK", "System Clock & TLS Time Sanity", OPT_CAP_NONE, 0, probe_clock_sanity },
    { "UNI_PROXY_ENV", "Proxy Environment Variables Audit", OPT_CAP_NONE, 0, probe_proxy_env },
    { "UNI_PKG_LOCKS", "Package Manager & Installer Lock Conflicts", OPT_CAP_FILESYSTEM, 0, probe_pkg_locks },
    { "UNI_PATH", "Environment PATH Hygiene", OPT_CAP_ENV_PATH, 0, probe_env_path },
    { "UNI_PROC", "Process Memory & Handle Pressure", OPT_CAP_NONE, 0, probe_process_pressure },
#if OPT_TIER_POSIX
    { "POSIX_SVC", "POSIX Failed Services", OPT_CAP_SERVICES, 0, probe_posix_services },
    { "POSIX_RESOLV", "POSIX /etc/resolv.conf Integrity", OPT_CAP_POSIX_RESOLV, 0, probe_posix_resolv },
    { "POSIX_INODES", "POSIX Inode Exhaustion", OPT_CAP_POSIX_INODES, 0, probe_posix_inodes },
    { "POSIX_PERMS", "POSIX World-Writable Critical Files", OPT_CAP_POSIX_PERMS, 0, probe_posix_perms },
    { "POSIX_SYMLINKS", "POSIX Broken Symlinks & Library Conflicts", OPT_CAP_POSIX_PERMS, 0, probe_posix_lib_symlinks },
#endif
#if OPT_TIER_WIN32
    { "WIN_POL", "Windows Policy Lockouts", OPT_CAP_REGISTRY, 0, probe_win_policies },
    { "WIN_FW", "Windows Firewall Profiles", OPT_CAP_WIN_FIREWALL, 0, probe_win_firewall },
    { "WIN_IFEO", "IFEO Hijacks & Winlogon Shell", OPT_CAP_REGISTRY, 0, probe_win_ifeo_shell },
    { "WIN_PROXY", "Windows System Proxy Health", OPT_CAP_REGISTRY, 0, probe_win_proxy },
    { "WIN_TLS", "Windows SCHANNEL TLS 1.2 Hardening", OPT_CAP_REGISTRY, 0, probe_win_tls_hardening },
    { "WIN_REG_CONF", "Windows Registry Associations & AppInit Conflicts", OPT_CAP_REGISTRY, 0, probe_win_reg_conflicts },
    { "WIN_SHELL_UAC", "Windows Shell Userinit & Time Sync Integrity", OPT_CAP_REGISTRY, 0, probe_win_shell_uac },
#endif
    { NULL, NULL, 0, 0, NULL }
};

typedef struct {
    const OptPlatformInfo *info;
    const OptProbeDef *probe;
    OptFinding findings[8];
    int finding_count;
    OptProbeSummary summary;
} ProbeTask;

static void exec_probe_task(ProbeTask *t)
{
    uint64_t t0 = opt_now_ms();
    t->finding_count = 0;
    t->probe->fn(t->info, t->findings, &t->finding_count, 8);
    t->summary.duration_ms = opt_now_ms() - t0;
    t->summary.findings_count = t->finding_count;
}

#if OPT_TIER_WIN32
static DWORD WINAPI win_probe_thread(LPVOID param)
{
    exec_probe_task((ProbeTask *)param);
    return 0;
}
#elif OPT_TIER_POSIX
static void *posix_probe_thread(void *param)
{
    exec_probe_task((ProbeTask *)param);
    return NULL;
}
#endif

static void recalc_report_stats(OptDiagReport *r)
{
    int i, score = 100;
    r->critical_count = r->warning_count = r->info_count = r->fixed_count = 0;
    for (i = 0; i < r->finding_count; i++) {
        if (r->findings[i].status == OPT_STATUS_FIXED) {
            r->fixed_count++;
            continue;
        }
        if (r->findings[i].severity == OPT_SEV_CRITICAL) { r->critical_count++; score -= 18; }
        else if (r->findings[i].severity == OPT_SEV_WARNING) { r->warning_count++; score -= 8; }
        else { r->info_count++; score -= 2; }
    }
    if (score < 0) score = 0;
    r->health_score = score;
}

void opt_diag_scan(const OptPlatformInfo *info, const OptScanOptions *opts, OptDiagReport *report)
{
    ProbeTask tasks[OPT_MAX_PROBES];
    int run_indices[OPT_MAX_PROBES];
    int total_probes = 0, run_count = 0, i, workers;
    uint64_t total_t0 = opt_now_ms();
    int fast_mode = opts ? opts->fast_mode : 0;
    int dry_run = opts ? opts->dry_run : 0;

    memset(report, 0, sizeof(*report));
    report->fast_mode = fast_mode;
    report->dry_run = dry_run;

    workers = (opts && opts->max_workers > 0) ? opts->max_workers : 4;
    if (workers < 1) workers = 1;
    if (workers > 8) workers = 8;
#if OPT_TIER_BARE
    workers = 1;
#endif
    report->workers_used = workers;

    for (i = 0; g_probes[i].id != NULL && total_probes < OPT_MAX_PROBES; i++) {
        ProbeTask *t = &tasks[total_probes];
        memset(t, 0, sizeof(*t));
        t->info = info;
        t->probe = &g_probes[i];
        opt_str_copy(t->summary.probe_id, sizeof(t->summary.probe_id), g_probes[i].id);
        opt_str_copy(t->summary.probe_name, sizeof(t->summary.probe_name), g_probes[i].name);
        t->summary.heavy = g_probes[i].heavy;

        if (fast_mode && g_probes[i].heavy) {
            t->summary.skipped = 1;
            opt_str_copy(t->summary.skip_reason, sizeof(t->summary.skip_reason), "Skipped in --fast mode");
        } else if ((info->capabilities & g_probes[i].required_caps) != g_probes[i].required_caps) {
            t->summary.skipped = 1;
            snprintf(t->summary.skip_reason, sizeof(t->summary.skip_reason), "Unsupported on %s", info->family);
        } else {
            run_indices[run_count++] = total_probes;
        }
        total_probes++;
    }

    /* Execute runnable probes in bounded parallel batches */
    if (workers <= 1 || run_count <= 1) {
        for (i = 0; i < run_count; i++) exec_probe_task(&tasks[run_indices[i]]);
    } else {
#if OPT_TIER_WIN32
        int pos = 0;
        while (pos < run_count) {
            HANDLE handles[8];
            int batch = run_count - pos;
            int k, created = 0;
            if (batch > workers) batch = workers;
            for (k = 0; k < batch; k++) {
                HANDLE h = CreateThread(NULL, 0, win_probe_thread, &tasks[run_indices[pos + k]], 0, NULL);
                if (h) handles[created++] = h;
                else exec_probe_task(&tasks[run_indices[pos + k]]);
            }
            if (created > 0) {
                WaitForMultipleObjects((DWORD)created, handles, TRUE, INFINITE);
                for (k = 0; k < created; k++) CloseHandle(handles[k]);
            }
            pos += batch;
        }
#elif OPT_TIER_POSIX
        int pos = 0;
        while (pos < run_count) {
            pthread_t tids[8];
            int started[8];
            int batch = run_count - pos;
            int k;
            if (batch > workers) batch = workers;
            for (k = 0; k < batch; k++) {
                if (pthread_create(&tids[k], NULL, posix_probe_thread, &tasks[run_indices[pos + k]]) == 0) {
                    started[k] = 1;
                } else {
                    started[k] = 0;
                    exec_probe_task(&tasks[run_indices[pos + k]]);
                }
            }
            for (k = 0; k < batch; k++) {
                if (started[k]) pthread_join(tids[k], NULL);
            }
            pos += batch;
        }
#else
        for (i = 0; i < run_count; i++) exec_probe_task(&tasks[run_indices[i]]);
#endif
    }

    /* Aggregate telemetry + deduplicated findings */
    for (i = 0; i < total_probes; i++) {
        int j;
        report->probes[report->probe_count++] = tasks[i].summary;
        for (j = 0; j < tasks[i].finding_count; j++) {
            int k, dup = 0;
            for (k = 0; k < report->finding_count; k++) {
                if (strcmp(report->findings[k].rule_id, tasks[i].findings[j].rule_id) == 0 &&
                    strcmp(report->findings[k].title, tasks[i].findings[j].title) == 0) {
                    dup = 1;
                    break;
                }
            }
            if (!dup && report->finding_count < OPT_MAX_FINDINGS) {
                report->findings[report->finding_count++] = tasks[i].findings[j];
            }
        }
    }

    report->scan_duration_ms = opt_now_ms() - total_t0;
    recalc_report_stats(report);
}

static int apply_safe_fix(const OptPlatformInfo *info, OptFinding *f)
{
    if (strcmp(f->rule_id, "NET_DNS_FAILED") == 0 || strcmp(f->rule_id, "NET_DNS_SLOW") == 0 ||
        strcmp(f->rule_id, "NET_LOCALHOST_BROKEN") == 0 || strcmp(f->rule_id, "NET_LOCALHOST_SLOW") == 0) {
        if (opt_flush_dns_cache(info)) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Flushed OS DNS cache.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "DNS flush requires elevated privileges or unsupported OS tool.");
        return 0;
    }

    if (strcmp(f->rule_id, "NET_HOSTS_READONLY") == 0 && info && info->hosts_path[0]) {
#if OPT_TIER_WIN32
        DWORD attrs = GetFileAttributesA(info->hosts_path);
        if (attrs != INVALID_FILE_ATTRIBUTES && SetFileAttributesA(info->hosts_path, attrs & ~FILE_ATTRIBUTE_READONLY)) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Cleared Read-Only attribute on system hosts file.");
            return 1;
        }
#elif OPT_TIER_POSIX
        if (opt_is_safe_path(info->hosts_path)) {
            char q[300], cmd[340], out[128];
            int rc = -1;
            opt_shell_quote_posix(info->hosts_path, q, sizeof(q));
            snprintf(cmd, sizeof(cmd), "chmod u+w %s 2>&1", q);
            if (opt_run_command(cmd, out, sizeof(out), &rc) && rc == 0) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Restored owner write permission on hosts file.");
                return 1;
            }
        }
#endif
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to clear hosts lock (administrator/root required).");
        return 0;
    }

    if (strcmp(f->rule_id, "NET_HOSTS_MALFORMED") == 0) {
        FILE *fp;
        char line[512];
        size_t cap = 65536;
        char *out_buf = (char *)malloc(cap);
        OptBuf b;
        int fixed_lines = 0;
        if (!out_buf) return 0;
        opt_buf_init(&b, out_buf, cap);

        /* Single backup checkpoint (no duplicate backup) */
        opt_rollback_backup_file(info, f->rule_id, info->hosts_path, f->rollback_id, sizeof(f->rollback_id));

        fp = fopen(info->hosts_path, "rb");
        if (!fp) { free(out_buf); return 0; }
        while (fgets(line, sizeof(line), fp)) {
            if (!opt_hosts_line_valid(line)) {
                opt_buf_append_str(&b, "# [Auto-Fixed malformed line] ");
                fixed_lines++;
            }
            opt_buf_append_str(&b, line);
        }
        fclose(fp);
        if (opt_write_file_atomic(info->hosts_path, b.data, b.len)) {
            snprintf(f->fix_result, sizeof(f->fix_result), "Commented out %d malformed hosts line(s).", fixed_lines);
            free(out_buf);
            return 1;
        }
        free(out_buf);
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to write hosts file (administrator/root required).");
        return 0;
    }

#if OPT_TIER_POSIX
    if (strcmp(f->rule_id, "POSIX_WORLD_WRITABLE") == 0 && opt_is_safe_path(f->evidence)) {
        char q[300], cmd[340], out[128];
        int rc = -1;
        opt_shell_quote_posix(f->evidence, q, sizeof(q));
        snprintf(cmd, sizeof(cmd), "chmod o-w %s 2>&1", q);
        if (opt_run_command(cmd, out, sizeof(out), &rc) && rc == 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Removed world-writable bit (chmod o-w).");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "chmod o-w failed (root required).");
        return 0;
    }
#endif

#if OPT_TIER_WIN32
    if (strcmp(f->rule_id, "WIN_POLICY_LOCKOUT") == 0) {
        struct { const char *path; const char *val; } fixes[] = {
            { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableTaskMgr" },
            { "Software\\Policies\\Microsoft\\Windows\\System", "DisableCMD" },
            { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoControlPanel" },
            { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableRegistryTools" },
            { "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoRun" }
        };
        int i, cleared = 0;
        DWORD zero = 0;
        for (i = 0; i < (int)(sizeof(fixes) / sizeof(fixes[0])); i++) {
            HKEY hk = NULL;
            if (RegOpenKeyExA(HKEY_CURRENT_USER, fixes[i].path, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                if (RegSetValueExA(hk, fixes[i].val, 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero)) == ERROR_SUCCESS) cleared++;
                RegCloseKey(hk);
            }
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, fixes[i].path, 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
                if (RegSetValueExA(hk, fixes[i].val, 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero)) == ERROR_SUCCESS) cleared++;
                RegCloseKey(hk);
            }
        }
        snprintf(f->fix_result, sizeof(f->fix_result), "Reset %d Windows lockout policy value(s).", cleared);
        return cleared > 0;
    }

    if (strcmp(f->rule_id, "NET_LOCAL_PROXY_ACTIVE") == 0) {
        HKEY hk = NULL;
        DWORD zero = 0;
        if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            LSTATUS st = RegSetValueExA(hk, "ProxyEnable", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
            RegCloseKey(hk);
            if (st == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Disabled local loopback proxy.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to update Internet Settings proxy key.");
        return 0;
    }

    if (strcmp(f->rule_id, "SYS_WMI_INCONSISTENT") == 0) {
        char out[256];
        int rc = -1;
        if (opt_run_command("winmgmt /salvagerepository 2>&1", out, sizeof(out), &rc) && rc == 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "WMI repository salvaged.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "WMI salvage failed.");
        return 0;
    }

    if (strcmp(f->rule_id, "SEC_WIN_TLS12_DISABLED") == 0) {
        HKEY hk = NULL;
        DWORD one = 1, zero = 0;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE,
            "SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.2\\Client",
            0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            LSTATUS s1 = RegSetValueExA(hk, "Enabled", 0, REG_DWORD, (const BYTE *)&one, sizeof(one));
            LSTATUS s2 = RegSetValueExA(hk, "DisabledByDefault", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
            RegCloseKey(hk);
            if (s1 == ERROR_SUCCESS && s2 == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Re-enabled SCHANNEL TLS 1.2 Client.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to update SCHANNEL TLS 1.2 key (administrator required).");
        return 0;
    }

    if (strcmp(f->rule_id, "PKG_WIN_MSI_STALE_LOCK") == 0) {
        if (RegDeleteKeyA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\InProgress") == ERROR_SUCCESS) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Cleared stale Windows Installer InProgress lock.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to clear Installer InProgress lock (administrator required).");
        return 0;
    }

    if (strcmp(f->rule_id, "REG_EXE_ASSOCIATION_CORRUPT") == 0) {
        HKEY hk = NULL;
        const char *def_cmd = "\"%1\" %*";
        if (RegCreateKeyExA(HKEY_CLASSES_ROOT, "exefile\\shell\\open\\command", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            LSTATUS st = RegSetValueExA(hk, "", 0, REG_SZ, (const BYTE *)def_cmd, (DWORD)(strlen(def_cmd) + 1));
            RegCloseKey(hk);
            if (st == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Restored default .exe Registry open command.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to restore .exe Registry association.");
        return 0;
    }

    if (strcmp(f->rule_id, "REG_APPINIT_DLL_CONFLICT") == 0) {
        HKEY hk = NULL;
        DWORD zero = 0;
        const char *empty = "";
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            LSTATUS s1 = RegSetValueExA(hk, "LoadAppInit_DLLs", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
            LSTATUS s2 = RegSetValueExA(hk, "AppInit_DLLs", 0, REG_SZ, (const BYTE *)empty, 1);
            RegCloseKey(hk);
            if (s1 == ERROR_SUCCESS && s2 == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Disabled AppInit_DLLs global injection.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to clear AppInit_DLLs.");
        return 0;
    }
#endif

    if (strcmp(f->rule_id, "SYS_MISSING_HOSTS_FILE") == 0 && info && info->hosts_path[0]) {
        const char *def_hosts = "# Restored by Optimizer Universal Definitive Repair\n127.0.0.1 localhost\n::1 localhost\n";
        if (opt_write_file_atomic(info->hosts_path, def_hosts, strlen(def_hosts))) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Recreated clean system hosts file.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to recreate hosts file (admin/root required).");
        return 0;
    }

#if OPT_TIER_POSIX
    if (strcmp(f->rule_id, "SYS_MISSING_POSIX_FILES") == 0) {
        int restored = 0;
        if (!opt_file_exists("/etc/hosts")) {
            const char *h = "127.0.0.1 localhost\n::1 localhost\n";
            if (opt_write_file_atomic("/etc/hosts", h, strlen(h))) restored++;
        }
        if (!opt_file_exists("/etc/resolv.conf")) {
            const char *r = "nameserver 1.1.1.1\nnameserver 9.9.9.9\n";
            if (opt_write_file_atomic("/etc/resolv.conf", r, strlen(r))) restored++;
        }
        if (restored > 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Recreated missing POSIX /etc/hosts or /etc/resolv.conf.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Root required to recreate /etc/hosts or /etc/resolv.conf.");
        return 0;
    }
#endif

#if OPT_TIER_WIN32
    if (strcmp(f->rule_id, "REG_WINLOGON_USERINIT_CORRUPT") == 0) {
        HKEY hk = NULL;
        const char *def_ui = "C:\\Windows\\system32\\userinit.exe,";
        if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", 0, KEY_SET_VALUE, &hk) == ERROR_SUCCESS) {
            LSTATUS st = RegSetValueExA(hk, "Userinit", 0, REG_SZ, (const BYTE *)def_ui, (DWORD)(strlen(def_ui) + 1));
            RegCloseKey(hk);
            if (st == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Restored default Winlogon Userinit.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to update Winlogon Userinit.");
        return 0;
    }

    if (strcmp(f->rule_id, "SVC_W32TIME_DISABLED") == 0) {
        char out[256];
        int rc = -1;
        if (opt_run_command("sc config W32Time start= auto && net start W32Time 2>&1", out, sizeof(out), &rc) && rc == 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Re-enabled and started W32Time.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to re-enable W32Time.");
        return 0;
    }

    if (strcmp(f->rule_id, "SYS_MISSING_CRITICAL_BINARIES") == 0 || strcmp(f->rule_id, "SYS_DISM_CORRUPTION") == 0) {
        char out[256];
        int rc = -1;
        if (opt_run_command("dism.exe /Online /Cleanup-Image /RestoreHealth && sfc /scannow 2>&1", out, sizeof(out), &rc) && rc == 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Completed DISM RestoreHealth + SFC /scannow.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "DISM/SFC requires elevated Administrator privileges.");
        return 0;
    }

    if (strcmp(f->rule_id, "SYS_MISSING_VCRUNTIME_DLL") == 0) {
        char out[256];
        int rc = -1;
        if (opt_run_command("winget install --id Microsoft.VCRedist.2015+.x64 --exact --accept-package-agreements --accept-source-agreements 2>&1", out, sizeof(out), &rc) && rc == 0) {
            opt_str_copy(f->fix_result, sizeof(f->fix_result), "Installed Visual C++ 2015-2022 Redistributable.");
            return 1;
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "winget VCRedist install failed.");
        return 0;
    }

    if (strcmp(f->rule_id, "SEC_SMBV1_ENABLED") == 0) {
        HKEY hk = NULL;
        DWORD zero = 0;
        if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters", 0, NULL, 0, KEY_SET_VALUE, NULL, &hk, NULL) == ERROR_SUCCESS) {
            LSTATUS st = RegSetValueExA(hk, "SMB1", 0, REG_DWORD, (const BYTE *)&zero, sizeof(zero));
            RegCloseKey(hk);
            if (st == ERROR_SUCCESS) {
                opt_str_copy(f->fix_result, sizeof(f->fix_result), "Disabled legacy SMBv1 protocol.");
                return 1;
            }
        }
        opt_str_copy(f->fix_result, sizeof(f->fix_result), "Failed to disable SMBv1 (admin required).");
        return 0;
    }
#endif

    opt_str_copy(f->fix_result, sizeof(f->fix_result), "No automatic handler for this rule in current mode.");
    return 0;
}

int opt_diag_autofix(const OptPlatformInfo *info, OptDiagReport *report, int dry_run)
{
    int i, fixed = 0;
    if (!report) return 0;
    for (i = 0; i < report->finding_count; i++) {
        OptFinding *f = &report->findings[i];
        if (f->safety != OPT_SAFE_AUTO || f->status == OPT_STATUS_FIXED) continue;
        if (dry_run) {
            f->status = OPT_STATUS_SIMULATED;
            snprintf(f->fix_result, sizeof(f->fix_result), "[DRY-RUN] Would apply: %.200s", f->action);
            fixed++;
        } else {
            if (apply_safe_fix(info, f)) {
                f->status = OPT_STATUS_FIXED;
                fixed++;
            } else {
                f->status = OPT_STATUS_FAILED;
            }
        }
    }
    recalc_report_stats(report);
    return fixed;
}

int opt_diag_definitive_repair(const OptPlatformInfo *info, OptDiagReport *after_report, int include_moderate, int dry_run, int fast_mode, OptDiagDiff *out_diff, int *out_before_score)
{
    OptScanOptions opts;
    OptDiagReport before;
    int i, repaired = 0;

    if (!info || !after_report) return 0;
    opts.fast_mode = fast_mode;
    opts.dry_run = dry_run;
    opts.max_workers = 4;

    /* Phase 1: Full deep scan */
    opt_diag_scan(info, &opts, &before);
    if (out_before_score) *out_before_score = before.health_score;

    /* Phase 2: Repair all SafeAuto + Moderate (if requested) findings */
    for (i = 0; i < before.finding_count; i++) {
        OptFinding *f = &before.findings[i];
        if (f->status == OPT_STATUS_FIXED) continue;
        if (f->safety == OPT_SAFE_MANUAL) continue;
        if (f->safety == OPT_SAFE_MODERATE && !include_moderate) continue;

        if (dry_run) {
            f->status = OPT_STATUS_SIMULATED;
            snprintf(f->fix_result, sizeof(f->fix_result), "[DRY-RUN DEFINITIVE] Would apply: %.190s", f->action);
            repaired++;
        } else {
            if (apply_safe_fix(info, f)) {
                f->status = OPT_STATUS_FIXED;
                repaired++;
            } else {
                f->status = OPT_STATUS_FAILED;
            }
        }
    }
    recalc_report_stats(&before);

    /* Phase 3: Closed-loop verification re-scan */
    if (dry_run) {
        *after_report = before;
        if (out_diff) memset(out_diff, 0, sizeof(*out_diff));
    } else {
        opt_diag_scan(info, &opts, after_report);
        if (out_diff) opt_diag_diff(&before, after_report, out_diff);
    }
    return repaired;
}

static const char *sev_str(OptSeverity s)
{
    if (s == OPT_SEV_CRITICAL) return "Critical";
    if (s == OPT_SEV_WARNING) return "Warning";
    return "Info";
}

static const char *status_str(OptFaultStatus s)
{
    if (s == OPT_STATUS_FIXED) return "Fixed";
    if (s == OPT_STATUS_FAILED) return "Failed";
    if (s == OPT_STATUS_SIMULATED) return "Simulated";
    return "Detected";
}

void opt_diag_format_json(const OptPlatformInfo *info, const OptDiagReport *r, OptBuf *out)
{
    int i;
    opt_buf_append_str(out, "{\"version\":");
    opt_buf_append_json_str(out, OPT_VERSION);
    opt_buf_append_str(out, ",\"platform\":");
    opt_buf_append_json_str(out, info->family);
    opt_buf_append_str(out, ",\"osVersion\":");
    opt_buf_append_json_str(out, info->os_version);
    opt_buf_append_str(out, ",\"hostname\":");
    opt_buf_append_json_str(out, info->hostname);
    opt_buf_appendf(out, ",\"healthScore\":%d,\"scanDurationMs\":%llu,\"fastMode\":%s,\"dryRun\":%s,\"workers\":%d",
        r->health_score, (unsigned long long)r->scan_duration_ms,
        r->fast_mode ? "true" : "false", r->dry_run ? "true" : "false", r->workers_used);
    opt_buf_appendf(out, ",\"criticalCount\":%d,\"warningCount\":%d,\"infoCount\":%d,\"fixedCount\":%d",
        r->critical_count, r->warning_count, r->info_count, r->fixed_count);

    opt_buf_append_str(out, ",\"findings\":[");
    for (i = 0; i < r->finding_count; i++) {
        const OptFinding *f = &r->findings[i];
        if (i > 0) opt_buf_append_str(out, ",");
        opt_buf_append_str(out, "{\"ruleId\":"); opt_buf_append_json_str(out, f->rule_id);
        opt_buf_append_str(out, ",\"category\":"); opt_buf_append_json_str(out, f->category);
        opt_buf_append_str(out, ",\"severity\":"); opt_buf_append_json_str(out, sev_str(f->severity));
        opt_buf_append_str(out, ",\"status\":"); opt_buf_append_json_str(out, status_str(f->status));
        opt_buf_append_str(out, ",\"title\":"); opt_buf_append_json_str(out, f->title);
        opt_buf_append_str(out, ",\"rootCause\":"); opt_buf_append_json_str(out, f->root_cause);
        opt_buf_append_str(out, ",\"evidence\":"); opt_buf_append_json_str(out, f->evidence);
        opt_buf_append_str(out, ",\"action\":"); opt_buf_append_json_str(out, f->action);
        opt_buf_append_str(out, ",\"fixResult\":"); opt_buf_append_json_str(out, f->fix_result);
        opt_buf_append_str(out, ",\"rollbackId\":"); opt_buf_append_json_str(out, f->rollback_id);
        opt_buf_append_str(out, "}");
    }
    opt_buf_append_str(out, "],\"probes\":[");
    for (i = 0; i < r->probe_count; i++) {
        const OptProbeSummary *p = &r->probes[i];
        if (i > 0) opt_buf_append_str(out, ",");
        opt_buf_append_str(out, "{\"id\":"); opt_buf_append_json_str(out, p->probe_id);
        opt_buf_append_str(out, ",\"name\":"); opt_buf_append_json_str(out, p->probe_name);
        opt_buf_appendf(out, ",\"heavy\":%s,\"skipped\":%s,\"durationMs\":%llu,\"findings\":%d",
            p->heavy ? "true" : "false", p->skipped ? "true" : "false",
            (unsigned long long)p->duration_ms, p->findings_count);
        opt_buf_append_str(out, ",\"skipReason\":"); opt_buf_append_json_str(out, p->skip_reason);
        opt_buf_append_str(out, "}");
    }
    opt_buf_append_str(out, "]}");
}

void opt_diag_format_markdown(const OptPlatformInfo *info, const OptDiagReport *r, OptBuf *out)
{
    int i;
    opt_buf_append_str(out, "# Optimizer Universal Diagnostic Report\n\n");
    opt_buf_appendf(out, "- **Platform:** %s (%s)\n", info->family, info->os_version);
    opt_buf_appendf(out, "- **Health Score:** %d/100\n", r->health_score);
    opt_buf_appendf(out, "- **Duration:** %llu ms (workers: %d, fast: %s, dry-run: %s)\n",
        (unsigned long long)r->scan_duration_ms, r->workers_used,
        r->fast_mode ? "yes" : "no", r->dry_run ? "yes" : "no");
    opt_buf_appendf(out, "- **Findings:** %d critical, %d warning, %d info, %d fixed\n\n",
        r->critical_count, r->warning_count, r->info_count, r->fixed_count);

    opt_buf_append_str(out, "## Findings\n");
    if (r->finding_count == 0) {
        opt_buf_append_str(out, "No faults detected.\n\n");
    } else {
        for (i = 0; i < r->finding_count; i++) {
            const OptFinding *f = &r->findings[i];
            opt_buf_appendf(out, "- **[%s] %s** (`%s` | %s): %s\n",
                sev_str(f->severity), f->title, f->rule_id, status_str(f->status), f->root_cause);
        }
        opt_buf_append_str(out, "\n");
    }
    opt_buf_append_str(out, "## Probe Telemetry\n| Probe | Duration (ms) | Status | Findings |\n| --- | ---: | --- | ---: |\n");
    for (i = 0; i < r->probe_count; i++) {
        const OptProbeSummary *p = &r->probes[i];
        opt_buf_appendf(out, "| %s | %llu | %s | %d |\n",
            p->probe_name, (unsigned long long)p->duration_ms,
            p->skipped ? p->skip_reason : "OK", p->findings_count);
    }
}

int opt_diag_export(const OptPlatformInfo *info, const OptDiagReport *report, const char *path)
{
    size_t cap = 131072;
    char *storage = (char *)malloc(cap);
    OptBuf b;
    int ok;
    if (!storage || !path || !*path) { free(storage); return 0; }
    opt_buf_init(&b, storage, cap);
    if (opt_str_istr(path, ".json")) opt_diag_format_json(info, report, &b);
    else if (opt_str_istr(path, ".prom")) {
        OptHardwareInfo hw;
        opt_detect_hardware(info, &hw);
        opt_diag_format_prometheus(info, &hw, report, &b);
    } else opt_diag_format_markdown(info, report, &b);
    ok = opt_write_file_atomic(path, b.data, b.len);
    free(storage);
    return ok;
}

void opt_diag_diff(const OptDiagReport *baseline, const OptDiagReport *current, OptDiagDiff *diff)
{
    int i, j;
    if (!diff) return;
    memset(diff, 0, sizeof(*diff));
    if (!baseline || !current) return;

    diff->score_delta = current->health_score - baseline->health_score;

    for (i = 0; i < current->finding_count; i++) {
        int found = 0;
        if (current->findings[i].status == OPT_STATUS_FIXED) continue;
        for (j = 0; j < baseline->finding_count; j++) {
            if (baseline->findings[j].status == OPT_STATUS_FIXED) continue;
            if (strcmp(current->findings[i].rule_id, baseline->findings[j].rule_id) == 0) {
                found = 1;
                break;
            }
        }
        if (!found && diff->new_count < 16) {
            opt_str_copy(diff->new_rules[diff->new_count++], 48, current->findings[i].rule_id);
        }
    }

    for (i = 0; i < baseline->finding_count; i++) {
        int still_present = 0;
        if (baseline->findings[i].status == OPT_STATUS_FIXED) continue;
        for (j = 0; j < current->finding_count; j++) {
            if (current->findings[j].status == OPT_STATUS_FIXED) continue;
            if (strcmp(baseline->findings[i].rule_id, current->findings[j].rule_id) == 0) {
                still_present = 1;
                break;
            }
        }
        if (!still_present && diff->resolved_count < 16) {
            opt_str_copy(diff->resolved_rules[diff->resolved_count++], 48, baseline->findings[i].rule_id);
        }
    }
}

void opt_diag_format_prometheus(const OptPlatformInfo *info, const OptHardwareInfo *hw, const OptDiagReport *r, OptBuf *out)
{
    int i;
    const char *fam = (info && info->family[0]) ? info->family : "Unknown";
    const char *host = (info && info->hostname[0]) ? info->hostname : "localhost";

    opt_buf_append_str(out, "# HELP optimizer_health_score Overall system health score (0-100)\n");
    opt_buf_append_str(out, "# TYPE optimizer_health_score gauge\n");
    opt_buf_appendf(out, "optimizer_health_score{platform=\"%s\",host=\"%s\"} %d\n", fam, host, r ? r->health_score : 0);

    opt_buf_append_str(out, "# HELP optimizer_scan_duration_ms Total parallel diagnostic scan duration in milliseconds\n");
    opt_buf_append_str(out, "# TYPE optimizer_scan_duration_ms gauge\n");
    opt_buf_appendf(out, "optimizer_scan_duration_ms{platform=\"%s\"} %llu\n", fam, (unsigned long long)(r ? r->scan_duration_ms : 0));

    opt_buf_append_str(out, "# HELP optimizer_findings_total Active diagnostic findings by severity\n");
    opt_buf_append_str(out, "# TYPE optimizer_findings_total gauge\n");
    opt_buf_appendf(out, "optimizer_findings_total{severity=\"critical\"} %d\n", r ? r->critical_count : 0);
    opt_buf_appendf(out, "optimizer_findings_total{severity=\"warning\"} %d\n", r ? r->warning_count : 0);
    opt_buf_appendf(out, "optimizer_findings_total{severity=\"info\"} %d\n", r ? r->info_count : 0);
    opt_buf_appendf(out, "optimizer_findings_total{severity=\"fixed\"} %d\n", r ? r->fixed_count : 0);

    if (hw) {
        opt_buf_append_str(out, "# HELP optimizer_ram_available_mb Available physical RAM in megabytes\n");
        opt_buf_append_str(out, "# TYPE optimizer_ram_available_mb gauge\n");
        opt_buf_appendf(out, "optimizer_ram_available_mb %llu\n", (unsigned long long)hw->ram_avail_mb);
        opt_buf_append_str(out, "# HELP optimizer_disk_free_gb Free root/system disk space in gigabytes\n");
        opt_buf_append_str(out, "# TYPE optimizer_disk_free_gb gauge\n");
        opt_buf_appendf(out, "optimizer_disk_free_gb %llu\n", (unsigned long long)hw->disk_free_gb);
        opt_buf_append_str(out, "# HELP optimizer_process_handles Active process handles or file descriptors\n");
        opt_buf_append_str(out, "# TYPE optimizer_process_handles gauge\n");
        opt_buf_appendf(out, "optimizer_process_handles %d\n", hw->proc_handles);
    }

    if (r) {
        opt_buf_append_str(out, "# HELP optimizer_probe_duration_ms Individual diagnostic probe duration in ms\n");
        opt_buf_append_str(out, "# TYPE optimizer_probe_duration_ms gauge\n");
        for (i = 0; i < r->probe_count; i++) {
            const OptProbeSummary *p = &r->probes[i];
            opt_buf_appendf(out, "optimizer_probe_duration_ms{probe=\"%s\",skipped=\"%s\"} %llu\n",
                p->probe_id, p->skipped ? "true" : "false", (unsigned long long)p->duration_ms);
        }
    }
}

int opt_run_watch(const OptPlatformInfo *info, const OptScanOptions *opts, int interval_sec, int max_cycles, int threshold, int auto_fix, int as_json)
{
    OptDiagReport prev, curr;
    int has_prev = 0;
    int cycle = 0;

    if (interval_sec < 1) interval_sec = 30;
    if (threshold < 0 || threshold > 100) threshold = 85;

    for (;;) {
        OptDiagDiff diff;
        int fixed = 0;
        cycle++;
        opt_diag_scan(info, opts, &curr);

        if (auto_fix && (curr.health_score < threshold || curr.critical_count > 0)) {
            fixed = opt_diag_autofix(info, &curr, opts ? opts->dry_run : 0);
        }

        if (has_prev) {
            opt_diag_diff(&prev, &curr, &diff);
        } else {
            memset(&diff, 0, sizeof(diff));
        }

        if (as_json) {
            char storage[2048];
            OptBuf b;
            opt_buf_init(&b, storage, sizeof(storage));
            opt_buf_appendf(&b,
                "{\"cycle\":%d,\"timestamp\":%llu,\"healthScore\":%d,\"scoreDelta\":%d,\"critical\":%d,\"warning\":%d,\"fixed\":%d,\"newFaults\":%d,\"resolvedFaults\":%d,\"durationMs\":%llu,\"belowThreshold\":%s}\n",
                cycle, (unsigned long long)time(NULL), curr.health_score, diff.score_delta,
                curr.critical_count, curr.warning_count, fixed, diff.new_count, diff.resolved_count,
                (unsigned long long)curr.scan_duration_ms, curr.health_score < threshold ? "true" : "false");
            fputs(b.data, stdout);
        } else {
            printf("[Watch #%d] Score: %d/100 (%+d) | Crit: %d Warn: %d | New: %d Resolved: %d | AutoFixed: %d | %llu ms%s\n",
                cycle, curr.health_score, diff.score_delta, curr.critical_count, curr.warning_count,
                diff.new_count, diff.resolved_count, fixed, (unsigned long long)curr.scan_duration_ms,
                curr.health_score < threshold ? " [ALERT]" : "");
        }
        fflush(stdout);

        prev = curr;
        has_prev = 1;

        if (max_cycles > 0 && cycle >= max_cycles) break;
        opt_sleep_ms((uint64_t)interval_sec * 1000ULL);
    }
    return 0;
}
