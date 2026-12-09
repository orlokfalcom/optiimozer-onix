#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "opt_diag.h"
#include "opt_modules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>

#if defined(OPT_OS_WINDOWS)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#elif defined(OPT_OS_POSIX)
  #include <pthread.h>
#endif

static void s_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= sz) n = sz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void buf_appendf(char *buf, size_t buf_size, size_t *pos, const char *fmt, ...) {
    if (!buf || !pos || *pos >= buf_size) return;
    size_t rem = buf_size - *pos;
    if (rem <= 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, rem, fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if ((size_t)n >= rem) *pos = buf_size - 1;
    else *pos += (size_t)n;
}

/* ============================================================================
 * ATOMIC ROLLBACK ENGINE (Works on ALL OSes via TSV index + file backups)
 * ========================================================================== */
static void rollback_paths(char *dir_out, size_t dsz, char *idx_out, size_t isz) {
    const OptPlatformInfo *p = opt_platform_get();
    snprintf(dir_out, dsz, "%s/rollbacks", p->data_dir);
    opt_mkdir_p(dir_out);
    snprintf(idx_out, isz, "%s/index.tsv", dir_out);
}

int opt_rollback_backup_file(const char *rule_id, const char *file_path, char *out_id, size_t id_size) {
    if (!file_path || !opt_file_exists(file_path)) return 0;
    char dir[320], idx[360], bak[420], id[64];
    rollback_paths(dir, sizeof(dir), idx, sizeof(idx));
    snprintf(id, sizeof(id), "rb-%llu-%u", (unsigned long long)time(NULL), (unsigned int)(opt_time_ms() & 0xFFFF));
    snprintf(bak, sizeof(bak), "%s/%s.bak", dir, id);
    if (!opt_copy_file(file_path, bak)) return 0;

    FILE *f = fopen(idx, "a");
    if (!f) return 0;
    fprintf(f, "%s\tFILE\t%s\t%s\t%s\n", id, rule_id ? rule_id : "RULE", file_path, bak);
    fclose(f);
    if (out_id && id_size > 0) s_copy(out_id, id_size, id);
    return 1;
}

int opt_rollback_record_reg_dword(const char *rule_id, int hklm, const char *subkey, const char *val_name, int existed, uint32_t old_val, char *out_id, size_t id_size) {
    char dir[320], idx[360], id[64];
    rollback_paths(dir, sizeof(dir), idx, sizeof(idx));
    snprintf(id, sizeof(id), "rb-%llu-%u", (unsigned long long)time(NULL), (unsigned int)(opt_time_ms() & 0xFFFF));
    FILE *f = fopen(idx, "a");
    if (!f) return 0;
    fprintf(f, "%s\tREG_DWORD\t%s\t%d|%s|%s|%d|%u\t-\n",
            id, rule_id ? rule_id : "RULE", hklm, subkey ? subkey : "", val_name ? val_name : "", existed, old_val);
    fclose(f);
    if (out_id && id_size > 0) s_copy(out_id, id_size, id);
    return 1;
}

int opt_rollback_list(char *out_buf, size_t buf_size, int as_json) {
    if (!out_buf || buf_size == 0) return 0;
    out_buf[0] = '\0';
    char dir[320], idx[360];
    rollback_paths(dir, sizeof(dir), idx, sizeof(idx));
    FILE *f = fopen(idx, "r");
    size_t pos = 0;
    if (as_json) buf_appendf(out_buf, buf_size, &pos, "[");
    int count = 0;
    if (f) {
        char line[768];
        while (fgets(line, sizeof(line), f)) {
            char *nl = strchr(line, '\n'); if (nl) *nl = '\0';
            char *cr = strchr(line, '\r'); if (cr) *cr = '\0';
            char *t1 = strchr(line, '\t'); if (!t1) continue; *t1++ = '\0';
            char *t2 = strchr(t1, '\t'); if (!t2) continue; *t2++ = '\0';
            char *t3 = strchr(t2, '\t'); if (!t3) continue; *t3++ = '\0';
            char *t4 = strchr(t3, '\t'); if (!t4) continue; *t4++ = '\0';
            if (as_json) {
                char e_id[128], e_type[64], e_rule[128], e_target[512];
                opt_json_escape(line, e_id, sizeof(e_id));
                opt_json_escape(t1, e_type, sizeof(e_type));
                opt_json_escape(t2, e_rule, sizeof(e_rule));
                opt_json_escape(t3, e_target, sizeof(e_target));
                buf_appendf(out_buf, buf_size, &pos, "%s{\"id\":\"%s\",\"type\":\"%s\",\"rule\":\"%s\",\"target\":\"%s\"}",
                            count > 0 ? "," : "", e_id, e_type, e_rule, e_target);
            } else {
                buf_appendf(out_buf, buf_size, &pos, "%s  [%s]  %s -> %s\n", line, t1, t2, t3);
            }
            count++;
            if (pos + 256 >= buf_size) break;
        }
        fclose(f);
    }
    if (as_json) buf_appendf(out_buf, buf_size, &pos, "]");
    else if (count == 0) s_copy(out_buf, buf_size, "No rollback checkpoints recorded yet.\n");
    return count;
}

int opt_rollback_restore(const char *snapshot_id, char *out_msg, size_t msg_size) {
    if (!snapshot_id || !snapshot_id[0]) { s_copy(out_msg, msg_size, "Snapshot ID required."); return 0; }
    char dir[320], idx[360];
    rollback_paths(dir, sizeof(dir), idx, sizeof(idx));
    FILE *f = fopen(idx, "r");
    if (!f) { s_copy(out_msg, msg_size, "Rollback index not found."); return 0; }
    char line[768];
    int ok = 0;
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n'); if (nl) *nl = '\0';
        char *t1 = strchr(line, '\t'); if (!t1) continue; *t1++ = '\0';
        char *t2 = strchr(t1, '\t'); if (!t2) continue; *t2++ = '\0';
        char *t3 = strchr(t2, '\t'); if (!t3) continue; *t3++ = '\0';
        char *t4 = strchr(t3, '\t'); if (!t4) continue; *t4++ = '\0';
        if (strcmp(line, snapshot_id) != 0) continue;

        if (strcmp(t1, "FILE") == 0) {
            if (opt_copy_file(t4, t3)) {
                snprintf(out_msg, msg_size, "Restored file %s from checkpoint %s.", t3, snapshot_id);
                ok = 1;
            } else {
                snprintf(out_msg, msg_size, "Failed to restore %s (check permissions).", t3);
            }
        }
#if defined(OPT_OS_WINDOWS)
        else if (strcmp(t1, "REG_DWORD") == 0) {
            int hklm = 0, existed = 0;
            uint32_t old_val = 0;
            char subkey[256] = "", valname[128] = "";
            if (sscanf(t3, "%d|%255[^|]|%127[^|]|%d|%u", &hklm, subkey, valname, &existed, &old_val) == 5) {
                int r = existed ? opt_win_reg_write_dword(hklm, subkey, valname, old_val)
                                : opt_win_reg_delete_value(hklm, subkey, valname);
                if (r) { snprintf(out_msg, msg_size, "Restored registry value %s\\%s.", subkey, valname); ok = 1; }
                else s_copy(out_msg, msg_size, "Failed to restore registry value (elevation required).");
            }
        }
#endif
        break;
    }
    fclose(f);
    if (!ok && out_msg[0] == '\0') snprintf(out_msg, msg_size, "Checkpoint '%s' not found.", snapshot_id);
    return ok;
}

/* ============================================================================
 * AUTO-FIX HANDLERS
 * ========================================================================== */
static int fix_flush_dns(const char *rule_id, const char *target, char *out_msg, size_t out_size, char *out_rb, size_t rb_size) {
    (void)rule_id; (void)target; (void)out_rb; (void)rb_size;
    return opt_flush_dns(out_msg, out_size);
}

static int fix_clean_temp(const char *rule_id, const char *target, char *out_msg, size_t out_size, char *out_rb, size_t rb_size) {
    (void)rule_id; (void)target; (void)out_rb; (void)rb_size;
    OptCleanStats st;
    opt_cleaner_run(1, &st);
    snprintf(out_msg, out_size, "Removed %llu temp file(s), freed %.2f MB.",
             (unsigned long long)st.deleted_files, (double)st.freed_bytes / (1024.0 * 1024.0));
    return 1;
}

static int fix_restore_hosts_localhost(const char *rule_id, const char *target, char *out_msg, size_t out_size, char *out_rb, size_t rb_size) {
    /* opt_hosts_add creates the atomic rollback backup automatically */
    (void)rule_id; (void)target;
    int ok = opt_hosts_add("127.0.0.1", "localhost", out_msg, out_size);
    if (ok && out_rb && rb_size > 0) {
        const char *rb_tag = strstr(out_msg, "rollback=");
        if (rb_tag) {
            rb_tag += 9;
            const char *end = strchr(rb_tag, ')');
            size_t len = end ? (size_t)(end - rb_tag) : strlen(rb_tag);
            if (len >= rb_size) len = rb_size - 1;
            memcpy(out_rb, rb_tag, len);
            out_rb[len] = '\0';
        }
    }
    return ok;
}

#if defined(OPT_OS_WINDOWS)
static int fix_win_policy_unlock(const char *rule_id, const char *target, char *out_msg, size_t out_size, char *out_rb, size_t rb_size) {
    /* target format: "hklm|subkey|valueName" */
    int hklm = 0;
    char subkey[256] = "", val[128] = "";
    if (sscanf(target, "%d|%255[^|]|%127[^\n]", &hklm, subkey, val) != 3) {
        s_copy(out_msg, out_size, "Invalid policy target.");
        return 0;
    }
    uint32_t oldv = 0;
    int existed = opt_win_reg_read_dword(hklm, subkey, val, &oldv);
    opt_rollback_record_reg_dword(rule_id, hklm, subkey, val, existed, oldv, out_rb, rb_size);
    if (opt_win_reg_write_dword(hklm, subkey, val, 0)) {
        snprintf(out_msg, out_size, "Unlocked policy %s -> %s = 0.", subkey, val);
        return 1;
    }
    s_copy(out_msg, out_size, "Registry write failed (administrator elevation required).");
    return 0;
}
#endif

/* ============================================================================
 * DIAGNOSTIC PROBES (Universal + Windows Native + POSIX Native)
 * ========================================================================== */
typedef struct {
    OptFinding items[8];
    int count;
} ProbeLocalFindings;

static void add_local(ProbeLocalFindings *lf, const char *rule, const char *cat, const char *scope,
                      OptSeverity sev, OptSafety safe, const char *title, const char *desc,
                      const char *cause, const char *evidence, const char *rec,
                      const char *target, OptFixFn fn) {
    if (!lf || lf->count >= 8) return;
    OptFinding *f = &lf->items[lf->count++];
    memset(f, 0, sizeof(*f));
    s_copy(f->rule_id, sizeof(f->rule_id), rule);
    s_copy(f->category, sizeof(f->category), cat);
    s_copy(f->scope, sizeof(f->scope), scope);
    f->severity = sev;
    f->safety = safe;
    f->status = OPT_STAT_DETECTED;
    s_copy(f->title, sizeof(f->title), title);
    s_copy(f->description, sizeof(f->description), desc);
    s_copy(f->root_cause, sizeof(f->root_cause), cause);
    s_copy(f->evidence, sizeof(f->evidence), evidence);
    s_copy(f->recommendation, sizeof(f->recommendation), rec);
    s_copy(f->target, sizeof(f->target), target ? target : "");
    f->fix_fn = fn;
}

/* PROBE 1 (Universal): Hosts file presence & localhost mapping */
static void probe_hosts(ProbeLocalFindings *lf) {
    const OptPlatformInfo *p = opt_platform_get();
    if (!opt_file_exists(p->hosts_path)) {
        add_local(lf, "UNI_HOSTS_MISSING", "NetworkStack", "Universal", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                  "System hosts file is missing",
                  "The local hosts resolution file could not be found.",
                  "File deleted or non-standard OS path.",
                  p->hosts_path,
                  "Create hosts file with standard localhost entry.",
                  p->hosts_path, fix_restore_hosts_localhost);
        return;
    }
    FILE *f = fopen(p->hosts_path, "r");
    if (!f) {
        add_local(lf, "UNI_HOSTS_UNREADABLE", "Security", "Universal", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                  "Hosts file cannot be opened for reading",
                  "Read permission on hosts file is restricted.",
                  "Restrictive ACL/permissions or exclusive file lock.",
                  p->hosts_path, "Verify file ownership and permissions.", p->hosts_path, NULL);
        return;
    }
    char line[512];
    int has_localhost = 0, active_entries = 0;
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '\n' || *s == '\r' || *s == '\0') continue;
        active_entries++;
        /* Check exact whitespace-delimited host tokens after IP */
        char *tok = strtok(s, " \t\r\n");
        if (tok) {
            while ((tok = strtok(NULL, " \t\r\n")) != NULL) {
                if (strcmp(tok, "localhost") == 0) { has_localhost = 1; break; }
            }
        }
    }
    fclose(f);
    if (!has_localhost && active_entries > 0) {
        add_local(lf, "UNI_HOSTS_NO_LOCALHOST", "NetworkStack", "Universal", OPT_SEV_INFO, OPT_SAFE_AUTO,
                  "Hosts file has no explicit localhost entry",
                  "Explicit 127.0.0.1 localhost mapping improves local tool reliability.",
                  "Hosts file replaced by custom blocklist.",
                  p->hosts_path,
                  "Append 127.0.0.1 localhost to hosts file.",
                  p->hosts_path, fix_restore_hosts_localhost);
    }
}

/* PROBE 2 (Universal): Environment PATH hygiene & security */
static void probe_path_env(ProbeLocalFindings *lf) {
    const OptPlatformInfo *p = opt_platform_get();
    const char *raw = getenv("PATH");
    if (!raw || !raw[0]) {
        add_local(lf, "UNI_PATH_EMPTY", "SystemPolicies", "Universal", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                  "PATH environment variable is empty",
                  "Executable lookup will fail across shells and tools.",
                  "Corrupted shell or system environment configuration.",
                  "PATH=(empty)", "Restore default OS PATH entries.", "", NULL);
        return;
    }
    char sep = (p->family == OPT_FAMILY_WINDOWS || p->family == OPT_FAMILY_DOS || p->family == OPT_FAMILY_OS2) ? ';' : ':';
    int missing = 0, insecure_dot = 0, total = 0;
    char sample_missing[256] = "";
    const char *cur = raw;
    while (*cur) {
        const char *next = strchr(cur, sep);
        size_t len = next ? (size_t)(next - cur) : strlen(cur);
        char seg[256];
        if (len >= sizeof(seg)) len = sizeof(seg) - 1;
        memcpy(seg, cur, len);
        seg[len] = '\0';
        total++;
        if (strcmp(seg, ".") == 0) insecure_dot++;
        else if (len > 0 && !opt_dir_exists(seg) && (p->capabilities & OPT_CAP_SHELL_EXEC)) {
            missing++;
            if (strlen(sample_missing) < 180) {
                if (sample_missing[0]) strncat(sample_missing, ", ", sizeof(sample_missing) - strlen(sample_missing) - 1);
                strncat(sample_missing, seg, sizeof(sample_missing) - strlen(sample_missing) - 1);
            }
        }
        if (!next) break;
        cur = next + 1;
    }
    if (insecure_dot > 0 && p->family != OPT_FAMILY_WINDOWS) {
        add_local(lf, "UNI_PATH_INSECURE_DOT", "Security", "Universal", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                  "Insecure '.' entry detected in PATH",
                  "Relative '.' in PATH enables binary hijacking from working directories.",
                  "Shell profile added '.' to PATH.",
                  "PATH contains '.'", "Remove '.' from PATH in shell profile.", "", NULL);
    }
    if (missing >= 3) {
        char ev[384];
        snprintf(ev, sizeof(ev), "%d/%d PATH directories do not exist: %s", missing, total, sample_missing);
        add_local(lf, "UNI_PATH_STALE_ENTRIES", "SystemPolicies", "Universal", OPT_SEV_INFO, OPT_SAFE_MANUAL,
                  "Stale/missing directories detected in PATH",
                  "Non-existent directories in PATH add unnecessary filesystem lookup overhead.",
                  "Uninstalled applications left stale PATH entries.",
                  ev, "Prune stale directories from system/user PATH.", "", NULL);
    }
}

/* PROBE 3 (Universal): Storage space, RAM pressure & Temp bloat */
static void probe_storage_and_memory(ProbeLocalFindings *lf) {
    OptHardwareInfo hw;
    opt_platform_get_hardware(&hw);
    const OptPlatformInfo *p = opt_platform_get();

    if (hw.disk_total_gb > 0 && (hw.disk_free_gb < 10 || hw.disk_free_pct < 8.0)) {
        char ev[256];
        snprintf(ev, sizeof(ev), "%s free=%llu GB / %llu GB (%.1f%%)",
                 p->root_path, (unsigned long long)hw.disk_free_gb, (unsigned long long)hw.disk_total_gb, hw.disk_free_pct);
        add_local(lf, "UNI_DISK_LOW_SPACE", "StorageAndCache", "Universal",
                  hw.disk_free_gb < 4 ? OPT_SEV_CRITICAL : OPT_SEV_WARNING, OPT_SAFE_AUTO,
                  "Low free disk space on primary system volume",
                  "Critically low disk space causes update failures, swap starvation, and crashes.",
                  "Accumulated temporary files, caches, logs, or large user files.",
                  ev, "Clean safe temporary files and free storage space.", p->temp_dir, fix_clean_temp);
    }

    if (hw.ram_total_mb > 0 && hw.ram_avail_mb > 0) {
        double avail_pct = ((double)hw.ram_avail_mb * 100.0) / (double)hw.ram_total_mb;
        if (avail_pct < 10.0) {
            char ev[256];
            snprintf(ev, sizeof(ev), "Available RAM: %llu MB / %llu MB (%.1f%%)",
                     (unsigned long long)hw.ram_avail_mb, (unsigned long long)hw.ram_total_mb, avail_pct);
            add_local(lf, "UNI_RAM_PRESSURE", "ResourcePressure", "Universal",
                      avail_pct < 5.0 ? OPT_SEV_CRITICAL : OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                      "High system memory (RAM) pressure detected",
                      "Available physical RAM is below 10%, causing heavy paging/swapping.",
                      "Memory-intensive processes or memory leaks.",
                      ev, "Inspect top memory consumers and close unused background apps.", "", NULL);
        }
    }

    OptCleanStats cst;
    opt_cleaner_run(0, &cst);
    if (cst.total_bytes > 500ULL * 1024ULL * 1024ULL) {
        char ev[256];
        snprintf(ev, sizeof(ev), "%llu files (%.1f MB) in %s",
                 (unsigned long long)cst.total_files, (double)cst.total_bytes / (1024.0 * 1024.0), p->temp_dir);
        add_local(lf, "UNI_TEMP_BLOAT", "StorageAndCache", "Universal", OPT_SEV_INFO, OPT_SAFE_AUTO,
                  "Temporary directory exceeds 500 MB",
                  "Accumulated temporary files waste storage and slow filesystem indexing.",
                  "Leftover installer caches and crash logs.",
                  ev, "Safely delete unlocked temporary files.", p->temp_dir, fix_clean_temp);
    }
}

/* PROBE 4 (Universal Network): DNS resolution & latency check */
static void probe_dns_health(ProbeLocalFindings *lf) {
    static const char *hosts[] = { "cloudflare.com", "github.com", "example.com" };
    int ok = 0;
    uint64_t max_ms = 0;
    char slowest[64] = "";
    for (int i = 0; i < 3; i++) {
        uint64_t ms = 0;
        char ip[64] = "";
        if (opt_dns_lookup_ms(hosts[i], &ms, ip, sizeof(ip))) {
            ok++;
            if (ms > max_ms) { max_ms = ms; s_copy(slowest, sizeof(slowest), hosts[i]); }
        }
    }
    if (ok == 0) {
        add_local(lf, "UNI_DNS_OFFLINE", "NetworkStack", "Universal", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                  "DNS resolution failed for all test endpoints",
                  "Unable to resolve external hostnames via OS resolver.",
                  "Offline network, broken DNS server, or poisoned local DNS cache.",
                  "0/3 domains resolved (cloudflare.com, github.com, example.com)",
                  "Flush OS DNS cache and verify network/resolver settings.", "", fix_flush_dns);
    } else if (max_ms > 1500) {
        char ev[160];
        snprintf(ev, sizeof(ev), "Peak DNS lookup took %llu ms (%s)", (unsigned long long)max_ms, slowest);
        add_local(lf, "UNI_DNS_SLOW", "NetworkStack", "Universal", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                  "High DNS lookup latency detected",
                  "DNS queries exceeded 1500 ms, slowing down connections.",
                  "Unresponsive primary resolver causing fallback timeout.",
                  ev, "Flush DNS cache or switch to a faster DNS resolver (1.1.1.1 / 9.9.9.9).", "", fix_flush_dns);
    }
}

#if defined(OPT_OS_WINDOWS)
/* PROBE 5 (Windows): Registry Policy Lockouts */
static void probe_win_policies(ProbeLocalFindings *lf) {
    static const struct { int hklm; const char *key; const char *val; const char *label; } checks[] = {
        { 0, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableTaskMgr", "Task Manager disabled by policy" },
        { 0, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "DisableRegistryTools", "Registry Editor disabled by policy" },
        { 0, "Software\\Policies\\Microsoft\\Windows\\System", "DisableCMD", "Command Prompt disabled by policy" },
        { 0, "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer", "NoControlPanel", "Control Panel disabled by policy" }
    };
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        uint32_t v = 0;
        if (opt_win_reg_read_dword(checks[i].hklm, checks[i].key, checks[i].val, &v) && v != 0) {
            char target[320], ev[320], rid[64];
            snprintf(target, sizeof(target), "%d|%s|%s", checks[i].hklm, checks[i].key, checks[i].val);
            snprintf(ev, sizeof(ev), "%s\\%s = %u", checks[i].key, checks[i].val, v);
            snprintf(rid, sizeof(rid), "WIN_POLICY_%s", checks[i].val);
            add_local(lf, rid, "SystemPolicies", "Windows", OPT_SEV_CRITICAL, OPT_SAFE_AUTO,
                      checks[i].label,
                      "A Windows policy restriction is blocking standard administrative tools.",
                      "Group Policy, restriction script, or malware lockout.",
                      ev, "Snapshot current value and reset policy DWORD to 0.", target, fix_win_policy_unlock);
        }
    }
}

/* PROBE 6 (Windows): Firewall Profile Status */
static void probe_win_firewall(ProbeLocalFindings *lf) {
    static const char *profiles[] = { "StandardProfile", "PublicProfile", "DomainProfile" };
    int disabled = 0;
    char names[128] = "";
    for (int i = 0; i < 3; i++) {
        char sub[192];
        snprintf(sub, sizeof(sub), "SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\%s", profiles[i]);
        uint32_t enabled = 1;
        if (opt_win_reg_read_dword(1, sub, "EnableFirewall", &enabled) && enabled == 0) {
            disabled++;
            if (names[0]) strncat(names, ", ", sizeof(names) - strlen(names) - 1);
            strncat(names, profiles[i], sizeof(names) - strlen(names) - 1);
        }
    }
    if (disabled > 0) {
        char ev[256];
        snprintf(ev, sizeof(ev), "Disabled Windows Firewall profiles: %s", names);
        add_local(lf, "WIN_FIREWALL_DISABLED", "Security", "Windows", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                  "One or more Windows Firewall profiles are disabled",
                  "Disabling the host firewall exposes local services to network attacks.",
                  "Manual firewall disablement or third-party security policy.",
                  ev, "Enable Windows Firewall via 'netsh advfirewall set allprofiles state on'.", "", NULL);
    }
}

/* PROBE 7 (Windows): Winlogon Shell & Proxy Hijack Check */
static void probe_win_shell_and_proxy(ProbeLocalFindings *lf) {
    char shell[256] = "";
    if (opt_win_reg_read_string(1, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell", shell, sizeof(shell))) {
        if (shell[0] && _stricmp(shell, "explorer.exe") != 0) {
            add_local(lf, "WIN_SHELL_NONSTANDARD", "RegistryAndShell", "Windows", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                      "Non-standard Windows Shell configured in Winlogon",
                      "Winlogon Shell does not point to explorer.exe, which may indicate hijacking or broken desktop.",
                      "Custom shell replacement or persistence hijack.",
                      shell, "Verify HKLM\\...\\Winlogon\\Shell and restore 'explorer.exe' if unintended.", "", NULL);
        }
    }
    uint32_t proxy_en = 0;
    char proxy_srv[256] = "";
    if (opt_win_reg_read_dword(0, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyEnable", &proxy_en) && proxy_en == 1) {
        opt_win_reg_read_string(0, "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings", "ProxyServer", proxy_srv, sizeof(proxy_srv));
        if (!proxy_srv[0]) {
            add_local(lf, "WIN_PROXY_EMPTY", "NetworkStack", "Windows", OPT_SEV_WARNING, OPT_SAFE_AUTO,
                      "System proxy enabled with empty server address",
                      "ProxyEnable=1 without a valid ProxyServer breaks HTTP/HTTPS apps.",
                      "Incomplete VPN/proxy uninstall.",
                      "ProxyEnable=1, ProxyServer=(empty)",
                      "Reset ProxyEnable to 0.",
                      "0|Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings|ProxyEnable", fix_win_policy_unlock);
        }
    }
}
#endif

#if defined(OPT_OS_POSIX)
/* PROBE (POSIX): /etc/resolv.conf & Failed Services & Inode exhaustion */
static void probe_posix_resolver(ProbeLocalFindings *lf) {
    if (!opt_file_exists("/etc/resolv.conf")) {
        add_local(lf, "POSIX_RESOLV_MISSING", "NetworkStack", "POSIX", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                  "/etc/resolv.conf is missing",
                  "POSIX stub resolver configuration does not exist.",
                  "Broken symlink or removed configuration.",
                  "/etc/resolv.conf", "Configure nameserver entries in /etc/resolv.conf.", "", NULL);
        return;
    }
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f) return;
    char line[256];
    int ns = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "nameserver ", 11) == 0) ns++;
    }
    fclose(f);
    if (ns == 0) {
        add_local(lf, "POSIX_RESOLV_EMPTY", "NetworkStack", "POSIX", OPT_SEV_CRITICAL, OPT_SAFE_MANUAL,
                  "/etc/resolv.conf contains no nameserver entries",
                  "DNS queries cannot be forwarded without a nameserver.",
                  "DHCP/network daemon cleared resolv.conf.",
                  "0 nameserver lines", "Add a valid nameserver (e.g. 1.1.1.1) to /etc/resolv.conf.", "", NULL);
    }
}

static void probe_posix_services(ProbeLocalFindings *lf) {
    const OptPlatformInfo *p = opt_platform_get();
    if (strcmp(p->init_system, "systemd") == 0) {
        OptCommandResult r;
        if (opt_run_cmd("systemctl --failed --no-legend --plain 2>/dev/null", &r) && r.output[0]) {
            add_local(lf, "POSIX_SYSTEMD_FAILED", "Services", "POSIX", OPT_SEV_WARNING, OPT_SAFE_MANUAL,
                      "Failed systemd service units detected",
                      "One or more system daemons exited with failure state.",
                      "Service crash or misconfiguration.",
                      r.output, "Inspect with 'systemctl status <unit>' and restart failed services.", "", NULL);
        }
    }
}
#endif

/* ============================================================================
 * PARALLEL PROBE SCHEDULER (Win32 Threads / POSIX pthreads / Bare Sequential)
 * ========================================================================== */
typedef void (*ProbeFn)(ProbeLocalFindings *);

typedef struct {
    const char *id;
    const char *name;
    uint64_t req_caps;
    int is_heavy;
    ProbeFn fn;
} ProbeDef;

static const ProbeDef g_probes[] = {
    { "UNI_HOSTS",   "Hosts File Integrity & Localhost Check",     OPT_CAP_HOSTS_FILE,       0, probe_hosts },
    { "UNI_PATH",    "Environment PATH Hygiene & Security",        OPT_CAP_ENV_VARS,         0, probe_path_env },
    { "UNI_STORAGE", "Disk Space, RAM Pressure & Temp Health",     OPT_CAP_FILESYSTEM,       0, probe_storage_and_memory },
    { "UNI_DNS",     "Universal DNS Resolution & Latency",         OPT_CAP_NETWORK_SOCKETS,  0, probe_dns_health },
#if defined(OPT_OS_WINDOWS)
    { "WIN_POLICY",  "Windows Registry Policy Lockouts",           OPT_CAP_WIN_REGISTRY,     0, probe_win_policies },
    { "WIN_FW",      "Windows Firewall Profile Health",            OPT_CAP_WIN_FIREWALL,     0, probe_win_firewall },
    { "WIN_SHELL",   "Winlogon Shell & System Proxy Integrity",    OPT_CAP_WIN_REGISTRY,     0, probe_win_shell_and_proxy },
#endif
#if defined(OPT_OS_POSIX)
    { "POSIX_RESOLV","POSIX DNS Resolver (/etc/resolv.conf)",      OPT_CAP_POSIX_PERMS,      0, probe_posix_resolver },
    { "POSIX_SVC",   "POSIX Init / Systemd Failed Services",       OPT_CAP_SERVICES,         0, probe_posix_services },
#endif
};

typedef struct {
    const ProbeDef *def;
    ProbeLocalFindings local;
    uint64_t duration_ms;
    int executed;
} ProbeTaskCtx;

#if defined(OPT_OS_WINDOWS)
static DWORD WINAPI win_probe_worker(LPVOID arg) {
    ProbeTaskCtx *ctx = (ProbeTaskCtx *)arg;
    uint64_t t0 = opt_time_ms();
    ctx->def->fn(&ctx->local);
    uint64_t t1 = opt_time_ms();
    ctx->duration_ms = (t1 >= t0) ? (t1 - t0) : 0;
    ctx->executed = 1;
    return 0;
}
#elif defined(OPT_OS_POSIX)
static void *posix_probe_worker(void *arg) {
    ProbeTaskCtx *ctx = (ProbeTaskCtx *)arg;
    uint64_t t0 = opt_time_ms();
    ctx->def->fn(&ctx->local);
    uint64_t t1 = opt_time_ms();
    ctx->duration_ms = (t1 >= t0) ? (t1 - t0) : 0;
    ctx->executed = 1;
    return NULL;
}
#endif

void opt_diag_default_options(OptScanOptions *opts) {
    if (!opts) return;
    const OptPlatformInfo *p = opt_platform_get();
    opts->max_workers = p->cpu_cores > 8 ? 8 : (p->cpu_cores < 2 ? 2 : p->cpu_cores);
    opts->include_heavy = 1;
    opts->dry_run = 0;
}

static void recompute_scores(OptDiagReport *r) {
    int score = 100;
    r->critical_count = r->warning_count = r->info_count = r->fixed_count = 0;
    for (int i = 0; i < r->finding_count; i++) {
        if (r->findings[i].status == OPT_STAT_FIXED) { r->fixed_count++; continue; }
        if (r->findings[i].severity == OPT_SEV_CRITICAL) { r->critical_count++; score -= 18; }
        else if (r->findings[i].severity == OPT_SEV_WARNING) { r->warning_count++; score -= 8; }
        else { r->info_count++; score -= 2; }
    }
    if (score < 0) score = 0;
    r->health_score = score;
}

void opt_diag_scan(const OptScanOptions *opts, OptDiagReport *report) {
    if (!report) return;
    memset(report, 0, sizeof(*report));
    OptScanOptions local_opts;
    if (opts) local_opts = *opts; else opt_diag_default_options(&local_opts);

    const OptPlatformInfo *p = opt_platform_get();
    time_t now = time(NULL);
    struct tm *tmv = localtime(&now);
    if (tmv) strftime(report->generated_at, sizeof(report->generated_at), "%Y-%m-%d %H:%M:%S", tmv);
    else s_copy(report->generated_at, sizeof(report->generated_at), "unknown");

    int probe_count = (int)(sizeof(g_probes) / sizeof(g_probes[0]));
    ProbeTaskCtx ctxs[OPT_MAX_PROBES];
    memset(ctxs, 0, sizeof(ctxs));

    uint64_t t_start = opt_time_ms();
    int runnable_idx[OPT_MAX_PROBES];
    int runnable_count = 0;

    for (int i = 0; i < probe_count && i < OPT_MAX_PROBES; i++) {
        ctxs[i].def = &g_probes[i];
        if ((p->capabilities & g_probes[i].req_caps) != g_probes[i].req_caps) {
            OptProbeTelemetry *tm = &report->telemetry[report->telemetry_count++];
            s_copy(tm->probe_id, sizeof(tm->probe_id), g_probes[i].id);
            s_copy(tm->name, sizeof(tm->name), g_probes[i].name);
            tm->executed = 0;
            s_copy(tm->skip_reason, sizeof(tm->skip_reason), "Capability unsupported on this OS");
            report->skipped_probes++;
            continue;
        }
        if (g_probes[i].is_heavy && !local_opts.include_heavy) {
            OptProbeTelemetry *tm = &report->telemetry[report->telemetry_count++];
            s_copy(tm->probe_id, sizeof(tm->probe_id), g_probes[i].id);
            s_copy(tm->name, sizeof(tm->name), g_probes[i].name);
            tm->executed = 0;
            s_copy(tm->skip_reason, sizeof(tm->skip_reason), "Heavy probes skipped (--fast)");
            report->skipped_probes++;
            continue;
        }
        runnable_idx[runnable_count++] = i;
    }

#if defined(OPT_OS_WINDOWS)
    if (local_opts.max_workers > 1 && runnable_count > 1) {
        int batch_limit = local_opts.max_workers < runnable_count ? local_opts.max_workers : runnable_count;
        report->parallel_workers = batch_limit;
        for (int offset = 0; offset < runnable_count; offset += batch_limit) {
            HANDLE handles[OPT_MAX_PROBES];
            int hcount = 0;
            int end = offset + batch_limit;
            if (end > runnable_count) end = runnable_count;
            for (int k = offset; k < end; k++) {
                HANDLE h = CreateThread(NULL, 0, win_probe_worker, &ctxs[runnable_idx[k]], 0, NULL);
                if (h) handles[hcount++] = h;
                else win_probe_worker(&ctxs[runnable_idx[k]]);
            }
            if (hcount > 0) {
                WaitForMultipleObjects((DWORD)hcount, handles, TRUE, INFINITE);
                for (int h = 0; h < hcount; h++) CloseHandle(handles[h]);
            }
        }
    } else
#elif defined(OPT_OS_POSIX)
    if (local_opts.max_workers > 1 && runnable_count > 1) {
        int batch_limit = local_opts.max_workers < runnable_count ? local_opts.max_workers : runnable_count;
        report->parallel_workers = batch_limit;
        for (int offset = 0; offset < runnable_count; offset += batch_limit) {
            pthread_t threads[OPT_MAX_PROBES];
            int started[OPT_MAX_PROBES];
            int end = offset + batch_limit;
            if (end > runnable_count) end = runnable_count;
            for (int k = offset; k < end; k++) {
                if (pthread_create(&threads[k], NULL, posix_probe_worker, &ctxs[runnable_idx[k]]) == 0) started[k] = 1;
                else { started[k] = 0; posix_probe_worker(&ctxs[runnable_idx[k]]); }
            }
            for (int k = offset; k < end; k++) {
                if (started[k]) pthread_join(threads[k], NULL);
            }
        }
    } else
#endif
    {
        report->parallel_workers = 1;
        for (int k = 0; k < runnable_count; k++) {
            ProbeTaskCtx *c = &ctxs[runnable_idx[k]];
            uint64_t t0 = opt_time_ms();
            c->def->fn(&c->local);
            uint64_t t1 = opt_time_ms();
            c->duration_ms = (t1 >= t0) ? (t1 - t0) : 0;
            c->executed = 1;
        }
    }

    for (int k = 0; k < runnable_count; k++) {
        ProbeTaskCtx *c = &ctxs[runnable_idx[k]];
        OptProbeTelemetry *tm = &report->telemetry[report->telemetry_count++];
        s_copy(tm->probe_id, sizeof(tm->probe_id), c->def->id);
        s_copy(tm->name, sizeof(tm->name), c->def->name);
        tm->duration_ms = c->duration_ms;
        tm->executed = 1;
        tm->findings_count = c->local.count;
        report->executed_probes++;

        for (int f = 0; f < c->local.count && report->finding_count < OPT_MAX_FINDINGS; f++) {
            report->findings[report->finding_count++] = c->local.items[f];
        }
    }

    uint64_t t_end = opt_time_ms();
    report->scan_duration_ms = (t_end >= t_start) ? (t_end - t_start) : 0;
    recompute_scores(report);
}

int opt_diag_autofix(OptDiagReport *report, int dry_run, int include_moderate) {
    if (!report) return 0;
    int fixed = 0;
    for (int i = 0; i < report->finding_count; i++) {
        OptFinding *f = &report->findings[i];
        if (!f->fix_fn || f->status == OPT_STAT_FIXED) continue;
        if (f->safety == OPT_SAFE_MANUAL) continue;
        if (f->safety == OPT_SAFE_MODERATE && !include_moderate) continue;

        if (dry_run) {
            f->status = OPT_STAT_DRYRUN;
            snprintf(f->fix_message, sizeof(f->fix_message), "[DRY-RUN] Would apply: %s", f->recommendation);
            fixed++;
            continue;
        }

        char msg[256] = "", rb[64] = "";
        if (f->fix_fn(f->rule_id, f->target, msg, sizeof(msg), rb, sizeof(rb))) {
            f->status = OPT_STAT_FIXED;
            s_copy(f->fix_message, sizeof(f->fix_message), msg);
            s_copy(f->rollback_id, sizeof(f->rollback_id), rb);
            fixed++;
        } else {
            f->status = OPT_STAT_FAILED;
            s_copy(f->fix_message, sizeof(f->fix_message), msg[0] ? msg : "Repair failed.");
        }
    }
    recompute_scores(report);
    return fixed;
}

static const char *sev_str(OptSeverity s) {
    return s == OPT_SEV_CRITICAL ? "Critical" : (s == OPT_SEV_WARNING ? "Warning" : "Info");
}
static const char *stat_str(OptFindingStatus s) {
    if (s == OPT_STAT_FIXED) return "Fixed";
    if (s == OPT_STAT_FAILED) return "Failed";
    if (s == OPT_STAT_DRYRUN) return "DryRun";
    return "Detected";
}

int opt_diag_build_json(const OptDiagReport *r, char *buf, size_t buf_size) {
    if (!r || !buf || buf_size == 0) return 0;
    buf[0] = '\0';
    const OptPlatformInfo *p = opt_platform_get();
    char e_os[256];
    opt_json_escape(p->os_name, e_os, sizeof(e_os));

    size_t pos = 0;
    buf_appendf(buf, buf_size, &pos,
        "{\n  \"version\": \"%s\",\n  \"generatedAt\": \"%s\",\n"
        "  \"platform\": { \"family\": \"%s\", \"os\": \"%s\", \"arch\": \"%s\", \"elevated\": %s },\n"
        "  \"healthScore\": %d,\n  \"scanDurationMs\": %llu,\n  \"parallelWorkers\": %d,\n"
        "  \"executedProbes\": %d,\n  \"skippedProbes\": %d,\n"
        "  \"summary\": { \"critical\": %d, \"warning\": %d, \"info\": %d, \"fixed\": %d },\n"
        "  \"findings\": [\n",
        OPT_VERSION, r->generated_at, p->family_name, e_os, p->arch, p->is_elevated ? "true" : "false",
        r->health_score, (unsigned long long)r->scan_duration_ms, r->parallel_workers,
        r->executed_probes, r->skipped_probes,
        r->critical_count, r->warning_count, r->info_count, r->fixed_count);

    for (int i = 0; i < r->finding_count && pos + 512 < buf_size; i++) {
        const OptFinding *f = &r->findings[i];
        char et[320], ee[512], er[320], ef[320];
        opt_json_escape(f->title, et, sizeof(et));
        opt_json_escape(f->evidence, ee, sizeof(ee));
        opt_json_escape(f->recommendation, er, sizeof(er));
        opt_json_escape(f->fix_message, ef, sizeof(ef));
        buf_appendf(buf, buf_size, &pos,
            "    { \"ruleId\": \"%s\", \"category\": \"%s\", \"scope\": \"%s\", \"severity\": \"%s\", \"status\": \"%s\", "
            "\"title\": \"%s\", \"evidence\": \"%s\", \"recommendation\": \"%s\", \"fixMessage\": \"%s\", \"rollbackId\": \"%s\" }%s\n",
            f->rule_id, f->category, f->scope, sev_str(f->severity), stat_str(f->status),
            et, ee, er, ef, f->rollback_id, (i + 1 < r->finding_count) ? "," : "");
    }

    buf_appendf(buf, buf_size, &pos, "  ],\n  \"probeTelemetry\": [\n");
    for (int i = 0; i < r->telemetry_count && pos + 256 < buf_size; i++) {
        const OptProbeTelemetry *tm = &r->telemetry[i];
        char en[192], es[192];
        opt_json_escape(tm->name, en, sizeof(en));
        opt_json_escape(tm->skip_reason, es, sizeof(es));
        buf_appendf(buf, buf_size, &pos,
            "    { \"id\": \"%s\", \"name\": \"%s\", \"executed\": %s, \"durationMs\": %llu, \"findings\": %d, \"skipReason\": \"%s\" }%s\n",
            tm->probe_id, en, tm->executed ? "true" : "false", (unsigned long long)tm->duration_ms,
            tm->findings_count, es, (i + 1 < r->telemetry_count) ? "," : "");
    }
    buf_appendf(buf, buf_size, &pos, "  ]\n}\n");
    return (int)pos;
}

int opt_diag_export_json(const OptDiagReport *report, const char *path) {
    char *buf = (char *)malloc(65536);
    if (!buf) return 0;
    int len = opt_diag_build_json(report, buf, 65536);
    int ok = opt_atomic_write(path, buf, (size_t)len);
    free(buf);
    return ok;
}

int opt_diag_export_md(const OptDiagReport *r, const char *path) {
    if (!r || !path) return 0;
    FILE *f = fopen(path, "w");
    if (!f) return 0;
    const OptPlatformInfo *p = opt_platform_get();
    fprintf(f, "# Optimizer Universal Diagnostic Report\n\n");
    fprintf(f, "- **Generated:** %s\n", r->generated_at);
    fprintf(f, "- **Platform:** %s (%s / %s)\n", p->os_name, p->family_name, p->arch);
    fprintf(f, "- **Health Score:** %d/100\n", r->health_score);
    fprintf(f, "- **Scan Duration:** %llu ms (%d parallel worker(s), %d executed, %d skipped)\n\n",
            (unsigned long long)r->scan_duration_ms, r->parallel_workers, r->executed_probes, r->skipped_probes);
    fprintf(f, "## Findings (%d)\n\n", r->finding_count);
    for (int i = 0; i < r->finding_count; i++) {
        const OptFinding *it = &r->findings[i];
        fprintf(f, "### [%s] %s (`%s` | %s)\n- **Evidence:** %s\n- **Recommendation:** %s\n",
                sev_str(it->severity), it->title, it->rule_id, stat_str(it->status), it->evidence, it->recommendation);
        if (it->fix_message[0]) fprintf(f, "- **Outcome:** %s\n", it->fix_message);
        fprintf(f, "\n");
    }
    fprintf(f, "## Probe Telemetry\n\n| Probe | Executed | Duration (ms) | Findings |\n|---|---|---:|---:|\n");
    for (int i = 0; i < r->telemetry_count; i++) {
        fprintf(f, "| %s | %s | %llu | %d |\n", r->telemetry[i].name, r->telemetry[i].executed ? "Yes" : "No",
                (unsigned long long)r->telemetry[i].duration_ms, r->telemetry[i].findings_count);
    }
    fclose(f);
    return 1;
}

void opt_diag_print_summary(const OptDiagReport *r) {
    const OptPlatformInfo *p = opt_platform_get();
    printf("=== Optimizer Universal Diagnostic Report ===\n");
    printf("Platform : %s (%s / %s)\n", p->os_name, p->family_name, p->arch);
    printf("Score    : %d/100 | Duration: %llu ms | Workers: %d | Probes: %d run, %d skipped\n",
           r->health_score, (unsigned long long)r->scan_duration_ms, r->parallel_workers, r->executed_probes, r->skipped_probes);
    printf("Summary  : %d critical, %d warning, %d info, %d fixed\n\n",
           r->critical_count, r->warning_count, r->info_count, r->fixed_count);
    if (r->finding_count == 0) {
        printf("No faults detected.\n");
    } else {
        for (int i = 0; i < r->finding_count; i++) {
            const OptFinding *f = &r->findings[i];
            printf("[%s] (%s) %s\n", sev_str(f->severity), f->rule_id, f->title);
            if (f->evidence[0]) printf("  Evidence : %s\n", f->evidence);
            printf("  Action   : %s\n", f->recommendation);
            if (f->fix_message[0]) printf("  Outcome  : %s%s%s%s\n", f->fix_message,
                                          f->rollback_id[0] ? " [rollback=" : "", f->rollback_id[0] ? f->rollback_id : "", f->rollback_id[0] ? "]" : "");
        }
    }
    printf("\nProbe Telemetry:\n");
    for (int i = 0; i < r->telemetry_count; i++) {
        const OptProbeTelemetry *tm = &r->telemetry[i];
        printf("  %-12s %-42s %4llu ms  %s\n", tm->probe_id, tm->name,
               (unsigned long long)tm->duration_ms, tm->executed ? "OK" : tm->skip_reason);
    }
}
