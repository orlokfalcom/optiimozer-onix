#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "opt_modules.h"
#include "opt_diag.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(OPT_OS_WINDOWS)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#elif defined(OPT_OS_POSIX)
  #include <dirent.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

static void s_copy(char *dst, size_t sz, const char *src) {
    if (!dst || sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= sz) n = sz - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/* ============================================================================
 * HOSTS FILE MODULE
 * ========================================================================== */
int opt_hosts_list(char *out_buf, size_t buf_size, int as_json) {
    const OptPlatformInfo *p = opt_platform_get();
    FILE *f = fopen(p->hosts_path, "r");
    size_t pos = 0;
    if (as_json) pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "{\"path\":\"");
    if (as_json) {
        char ep[512]; opt_json_escape(p->hosts_path, ep, sizeof(ep));
        pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "%s\",\"entries\":[", ep);
    }
    int count = 0;
    if (f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            char *s = line;
            while (*s == ' ' || *s == '\t') s++;
            if (*s == '#' || *s == '\r' || *s == '\n' || *s == '\0') continue;
            size_t len = strlen(s);
            while (len > 0 && (s[len - 1] == '\r' || s[len - 1] == '\n')) s[--len] = '\0';
            if (as_json) {
                char el[600]; opt_json_escape(s, el, sizeof(el));
                pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "%s\"%s\"", count > 0 ? "," : "", el);
            } else {
                pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "%s\n", s);
            }
            count++;
            if (pos + 256 >= buf_size) break;
        }
        fclose(f);
    }
    if (as_json) snprintf(out_buf + pos, buf_size - pos, "]}");
    else if (count == 0) snprintf(out_buf, buf_size, "No active hosts entries in %s.\n", p->hosts_path);
    return count;
}

int opt_hosts_add(const char *ip, const char *domain, char *msg, size_t msg_size) {
    if (!ip || !domain || !ip[0] || !domain[0]) { s_copy(msg, msg_size, "IP and domain required."); return 0; }
    const OptPlatformInfo *p = opt_platform_get();
    char rb[64] = "";
    opt_rollback_backup_file("HOSTS_ADD", p->hosts_path, rb, sizeof(rb));

    FILE *in = fopen(p->hosts_path, "rb");
    size_t sz = 0;
    char *buf = NULL;
    if (in) {
        fseek(in, 0, SEEK_END);
        long fsz = ftell(in);
        fseek(in, 0, SEEK_SET);
        if (fsz > 0 && fsz < 4 * 1024 * 1024) {
            buf = (char *)malloc((size_t)fsz + 256);
            if (buf) sz = fread(buf, 1, (size_t)fsz, in);
        }
        fclose(in);
    }
    if (!buf) { buf = (char *)malloc(512); if (!buf) return 0; sz = 0; }
    int extra = snprintf(buf + sz, 250, "%s%s %s\n", (sz > 0 && buf[sz - 1] != '\n') ? "\n" : "", ip, domain);
    int ok = (extra > 0) ? opt_atomic_write(p->hosts_path, buf, sz + (size_t)extra) : 0;
    free(buf);
    if (ok) snprintf(msg, msg_size, "Added '%s %s' to %s (rollback=%s).", ip, domain, p->hosts_path, rb);
    else snprintf(msg, msg_size, "Failed to update %s (elevation required).", p->hosts_path);
    return ok;
}

int opt_hosts_remove(const char *domain, char *msg, size_t msg_size) {
    if (!domain || !domain[0]) { s_copy(msg, msg_size, "Domain required."); return 0; }
    const OptPlatformInfo *p = opt_platform_get();
    FILE *in = fopen(p->hosts_path, "r");
    if (!in) { s_copy(msg, msg_size, "Cannot read hosts file."); return 0; }
    char rb[64] = "";
    opt_rollback_backup_file("HOSTS_REMOVE", p->hosts_path, rb, sizeof(rb));

    size_t cap = 65536, len = 0;
    char *out = (char *)malloc(cap);
    if (!out) { fclose(in); return 0; }
    char line[512];
    int removed = 0;
    while (fgets(line, sizeof(line), in)) {
        if (line[0] != '#' && strstr(line, domain) != NULL) { removed++; continue; }
        size_t l = strlen(line);
        if (len + l + 1 > cap) {
            cap *= 2;
            char *n = (char *)realloc(out, cap);
            if (!n) { free(out); fclose(in); return 0; }
            out = n;
        }
        memcpy(out + len, line, l);
        len += l;
    }
    fclose(in);
    int ok = opt_atomic_write(p->hosts_path, out, len);
    free(out);
    if (ok) snprintf(msg, msg_size, "Removed %d line(s) matching '%s' (rollback=%s).", removed, domain, rb);
    else s_copy(msg, msg_size, "Failed to write hosts file (elevation required).");
    return ok;
}

/* ============================================================================
 * CLEANER MODULE (Temp folder preview & safe unlocked cleanup)
 * ========================================================================== */
int opt_cleaner_run(int execute_delete, OptCleanStats *stats) {
    if (!stats) return 0;
    memset(stats, 0, sizeof(*stats));
    const OptPlatformInfo *p = opt_platform_get();
#if defined(OPT_OS_WINDOWS)
    char pattern[320];
    snprintf(pattern, sizeof(pattern), "%s\\*", p->temp_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        uint64_t fsz = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
        stats->total_files++;
        stats->total_bytes += fsz;
        if (execute_delete) {
            char full[512];
            snprintf(full, sizeof(full), "%s\\%s", p->temp_dir, fd.cFileName);
            if (DeleteFileA(full)) { stats->deleted_files++; stats->freed_bytes += fsz; }
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return 1;
#elif defined(OPT_OS_POSIX)
    DIR *d = opendir(p->temp_dir);
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char full[512];
        snprintf(full, sizeof(full), "%s/%s", p->temp_dir, de->d_name);
        struct stat st;
        if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
            stats->total_files++;
            stats->total_bytes += (uint64_t)st.st_size;
            if (execute_delete && unlink(full) == 0) {
                stats->deleted_files++;
                stats->freed_bytes += (uint64_t)st.st_size;
            }
        }
    }
    closedir(d);
    return 1;
#else
    (void)execute_delete;
    return 1;
#endif
}

/* ============================================================================
 * FILE LOCKS / STARTUP / SERVICES LISTERS
 * ========================================================================== */
int opt_locks_inspect(const char *target_path, char *out_buf, size_t buf_size, int as_json) {
    if (!target_path || !target_path[0]) { s_copy(out_buf, buf_size, "Path required."); return 0; }
    OptCommandResult r;
#if defined(OPT_OS_WINDOWS)
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "powershell -NoProfile -Command \"Get-Process | Where-Object { $_.Path -eq '%s' } | Select-Object -Property Id,ProcessName\"", target_path);
    opt_run_cmd(cmd, &r);
#elif defined(OPT_OS_POSIX)
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "lsof \"%s\" 2>/dev/null || fuser -v \"%s\" 2>&1", target_path, target_path);
    opt_run_cmd(cmd, &r);
#else
    memset(&r, 0, sizeof(r));
    s_copy(r.output, sizeof(r.output), "File lock inspection unsupported on bare target.");
#endif
    if (as_json) {
        char eo[4096]; opt_json_escape(r.output, eo, sizeof(eo));
        snprintf(out_buf, buf_size, "{\"target\":\"%s\",\"output\":\"%s\"}", target_path, eo);
    } else {
        s_copy(out_buf, buf_size, r.output[0] ? r.output : "No locking processes reported.");
    }
    return 1;
}

int opt_startup_list(char *out_buf, size_t buf_size, int as_json) {
    OptCommandResult r;
#if defined(OPT_OS_WINDOWS)
    opt_run_cmd("reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 2>nul", &r);
#elif defined(OPT_OS_MACOS)
    opt_run_cmd("ls -1 ~/Library/LaunchAgents /Library/LaunchAgents 2>/dev/null", &r);
#elif defined(OPT_OS_POSIX)
    opt_run_cmd("ls -1 ~/.config/autostart /etc/xdg/autostart 2>/dev/null", &r);
#else
    memset(&r, 0, sizeof(r));
    s_copy(r.output, sizeof(r.output), "Startup enumeration unavailable on bare target.");
#endif
    if (as_json) {
        char eo[4096]; opt_json_escape(r.output, eo, sizeof(eo));
        snprintf(out_buf, buf_size, "{\"startup\":\"%s\"}", eo);
    } else {
        s_copy(out_buf, buf_size, r.output[0] ? r.output : "No startup entries found.");
    }
    return 1;
}

int opt_services_list(char *out_buf, size_t buf_size, int as_json) {
    OptCommandResult r;
#if defined(OPT_OS_WINDOWS)
    opt_run_cmd("sc query state= all | findstr /C:\"SERVICE_NAME\" /C:\"STATE\"", &r);
#elif defined(OPT_OS_MACOS)
    opt_run_cmd("launchctl list | head -n 40", &r);
#elif defined(OPT_OS_POSIX)
    opt_run_cmd("systemctl list-units --type=service --no-pager --no-legend 2>/dev/null | head -n 40 || service --status-all 2>&1 | head -n 40", &r);
#else
    memset(&r, 0, sizeof(r));
    s_copy(r.output, sizeof(r.output), "Services unsupported on bare target.");
#endif
    if (as_json) {
        char eo[4096]; opt_json_escape(r.output, eo, sizeof(eo));
        snprintf(out_buf, buf_size, "{\"services\":\"%s\"}", eo);
    } else {
        s_copy(out_buf, buf_size, r.output[0] ? r.output : "No services listed.");
    }
    return 1;
}

/* ============================================================================
 * INFO / HARDWARE JSON BUILDERS & UNIVERSAL TEMPLATE RUNNER
 * ========================================================================== */
int opt_build_info_json(char *buf, size_t buf_size) {
    const OptPlatformInfo *p = opt_platform_get();
    char caps[512], e_os[256], e_k[256], e_hosts[320], e_data[320], e_tmp[320];
    opt_capabilities_to_str(p->capabilities, caps, sizeof(caps));
    opt_json_escape(p->os_name, e_os, sizeof(e_os));
    opt_json_escape(p->kernel, e_k, sizeof(e_k));
    opt_json_escape(p->hosts_path, e_hosts, sizeof(e_hosts));
    opt_json_escape(p->data_dir, e_data, sizeof(e_data));
    opt_json_escape(p->temp_dir, e_tmp, sizeof(e_tmp));

    return snprintf(buf, buf_size,
        "{\n"
        "  \"version\": \"%s\",\n"
        "  \"family\": \"%s\",\n"
        "  \"osName\": \"%s\",\n"
        "  \"kernel\": \"%s\",\n"
        "  \"arch\": \"%s\",\n"
        "  \"hostname\": \"%s\",\n"
        "  \"cpuCores\": %d,\n"
        "  \"is64Bit\": %s,\n"
        "  \"isElevated\": %s,\n"
        "  \"isContainer\": %s,\n"
        "  \"caseSensitiveFs\": %s,\n"
        "  \"initSystem\": \"%s\",\n"
        "  \"packageManager\": \"%s\",\n"
        "  \"hostsPath\": \"%s\",\n"
        "  \"dataDir\": \"%s\",\n"
        "  \"tempDir\": \"%s\",\n"
        "  \"capabilities\": \"%s\"\n"
        "}\n",
        OPT_VERSION, p->family_name, e_os, e_k, p->arch, p->hostname, p->cpu_cores,
        p->is_64bit ? "true" : "false", p->is_elevated ? "true" : "false",
        p->is_container ? "true" : "false", p->case_sensitive_fs ? "true" : "false",
        p->init_system, p->pkg_manager, e_hosts, e_data, e_tmp, caps);
}

int opt_build_hardware_json(char *buf, size_t buf_size) {
    OptHardwareInfo hw;
    opt_platform_get_hardware(&hw);
    char e_cpu[256];
    opt_json_escape(hw.cpu_brand, e_cpu, sizeof(e_cpu));
    return snprintf(buf, buf_size,
        "{\n"
        "  \"cpu\": \"%s\",\n"
        "  \"logicalCores\": %d,\n"
        "  \"ramTotalMB\": %llu,\n"
        "  \"ramAvailableMB\": %llu,\n"
        "  \"diskTotalGB\": %llu,\n"
        "  \"diskFreeGB\": %llu,\n"
        "  \"diskFreePercent\": %.2f,\n"
        "  \"uptimeSeconds\": %llu\n"
        "}\n",
        e_cpu, hw.logical_cores,
        (unsigned long long)hw.ram_total_mb, (unsigned long long)hw.ram_avail_mb,
        (unsigned long long)hw.disk_total_gb, (unsigned long long)hw.disk_free_gb,
        hw.disk_free_pct, (unsigned long long)hw.uptime_sec);
}

int opt_apply_template(const char *template_path, int dry_run, char *out_buf, size_t buf_size) {
    if (!template_path || !opt_file_exists(template_path)) {
        s_copy(out_buf, buf_size, "Template file not found.");
        return 0;
    }
    FILE *f = fopen(template_path, "rb");
    if (!f) { s_copy(out_buf, buf_size, "Unable to read template."); return 0; }
    char raw[16384];
    size_t n = fread(raw, 1, sizeof(raw) - 1, f);
    raw[n] = '\0';
    fclose(f);

    int template_dry = (strstr(raw, "\"DryRun\": true") != NULL || strstr(raw, "\"DryRun\":true") != NULL);
    int effective_dry = dry_run || template_dry;
    int run_diag = (strstr(raw, "\"RunScan\": true") != NULL || strstr(raw, "\"RunScan\":true") != NULL);
    int auto_fix = (strstr(raw, "\"AutoFixSafe\": true") != NULL || strstr(raw, "\"AutoFixSafe\":true") != NULL);
    int flush_dns = (strstr(raw, "\"FlushCache\": true") != NULL || strstr(raw, "\"FlushCache\":true") != NULL);

    size_t pos = 0;
    pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "Template: %s (dryRun=%s)\n",
                            template_path, effective_dry ? "true" : "false");
    if (flush_dns) {
        if (effective_dry) pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "  [DRY-RUN] Would flush OS DNS cache.\n");
        else {
            char m[128];
            opt_flush_dns(m, sizeof(m));
            pos += (size_t)snprintf(out_buf + pos, buf_size - pos, "  [DNS] %s\n", m);
        }
    }
    if (run_diag) {
        OptScanOptions opts;
        opt_diag_default_options(&opts);
        OptDiagReport *rep = (OptDiagReport *)calloc(1, sizeof(OptDiagReport));
        if (rep) {
            opt_diag_scan(&opts, rep);
            int fx = auto_fix ? opt_diag_autofix(rep, effective_dry, 0) : 0;
            pos += (size_t)snprintf(out_buf + pos, buf_size - pos,
                "  [DIAG] Score=%d/100, Duration=%llu ms, Findings=%d, AutoFix=%d\n",
                rep->health_score, (unsigned long long)rep->scan_duration_ms, rep->finding_count, fx);
            free(rep);
        }
    }
    return 1;
}
