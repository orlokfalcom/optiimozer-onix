#include "opt_types.h"

int opt_cmd_info(const OptPlatformInfo *info, int as_json)
{
    if (as_json) {
        char storage[2048];
        OptBuf b;
        opt_buf_init(&b, storage, sizeof(storage));
        opt_buf_append_str(&b, "{\"version\":"); opt_buf_append_json_str(&b, OPT_VERSION);
        opt_buf_append_str(&b, ",\"family\":"); opt_buf_append_json_str(&b, info->family);
        opt_buf_append_str(&b, ",\"osName\":"); opt_buf_append_json_str(&b, info->os_name);
        opt_buf_append_str(&b, ",\"osVersion\":"); opt_buf_append_json_str(&b, info->os_version);
        opt_buf_append_str(&b, ",\"arch\":"); opt_buf_append_json_str(&b, info->arch);
        opt_buf_append_str(&b, ",\"hostname\":"); opt_buf_append_json_str(&b, info->hostname);
        opt_buf_append_str(&b, ",\"initSystem\":"); opt_buf_append_json_str(&b, info->init_system);
        opt_buf_append_str(&b, ",\"packageManager\":"); opt_buf_append_json_str(&b, info->pkg_manager);
        opt_buf_append_str(&b, ",\"configDir\":"); opt_buf_append_json_str(&b, info->config_dir);
        opt_buf_append_str(&b, ",\"tempDir\":"); opt_buf_append_json_str(&b, info->temp_dir);
        opt_buf_append_str(&b, ",\"hostsPath\":"); opt_buf_append_json_str(&b, info->hosts_path);
        opt_buf_appendf(&b, ",\"caseSensitiveFs\":%s,\"elevated\":%s}\n",
            info->case_sensitive ? "true" : "false", info->is_elevated ? "true" : "false");
        fputs(b.data, stdout);
        return 0;
    }

    printf("Optimizer Universal %s\n", OPT_VERSION);
    printf("  Family       : %s\n", info->family);
    printf("  OS           : %s\n", info->os_version);
    printf("  Architecture : %s\n", info->arch);
    printf("  Hostname     : %s\n", info->hostname);
    printf("  Init System  : %s\n", info->init_system);
    printf("  Pkg Manager  : %s\n", info->pkg_manager);
    printf("  Elevated     : %s\n", info->is_elevated ? "yes" : "no");
    printf("  Hosts Path   : %s\n", info->hosts_path);
    printf("  Config Dir   : %s\n", info->config_dir);
    return 0;
}

int opt_cmd_capabilities(const OptPlatformInfo *info, int as_json)
{
    struct { uint64_t flag; const char *name; } caps[] = {
        { OPT_CAP_FILESYSTEM, "filesystem" }, { OPT_CAP_ENV_PATH, "env_path" },
        { OPT_CAP_HOSTS, "hosts" }, { OPT_CAP_EXEC, "exec" },
        { OPT_CAP_SOCKETS, "sockets" }, { OPT_CAP_DNS, "dns" },
        { OPT_CAP_SERVICES, "services" }, { OPT_CAP_PACKAGES, "packages" },
        { OPT_CAP_REGISTRY, "registry" }, { OPT_CAP_WIN_FIREWALL, "win_firewall" },
        { OPT_CAP_WIN_WMI, "win_wmi" }, { OPT_CAP_WIN_DISM, "win_dism" },
        { OPT_CAP_POSIX_PERMS, "posix_perms" }, { OPT_CAP_POSIX_INODES, "posix_inodes" },
        { OPT_CAP_POSIX_PROCFS, "posix_procfs" }, { OPT_CAP_POSIX_RESOLV, "posix_resolv" },
        { OPT_CAP_SYSCTL, "sysctl" }, { OPT_CAP_THREADS, "threads" }
    };
    int i, first = 1;

    if (as_json) {
        printf("{\"family\":\"%s\",\"capabilities\":[", info->family);
        for (i = 0; i < (int)(sizeof(caps) / sizeof(caps[0])); i++) {
            if (info->capabilities & caps[i].flag) {
                printf("%s\"%s\"", first ? "" : ",", caps[i].name);
                first = 0;
            }
        }
        printf("]}\n");
        return 0;
    }

    printf("Capabilities (%s):\n", info->family);
    for (i = 0; i < (int)(sizeof(caps) / sizeof(caps[0])); i++) {
        printf("  [%-3s] %s\n", (info->capabilities & caps[i].flag) ? "YES" : "NO", caps[i].name);
    }
    return 0;
}

int opt_cmd_hardware(const OptPlatformInfo *info, int as_json)
{
    OptHardwareInfo hw;
    opt_detect_hardware(info, &hw);
    if (as_json) {
        printf("{\"cpuCores\":%d,\"ramTotalMb\":%llu,\"ramAvailMb\":%llu,\"diskTotalGb\":%llu,\"diskFreeGb\":%llu,\"processRamMb\":%llu,\"processHandles\":%d}\n",
            hw.cpu_cores, (unsigned long long)hw.ram_total_mb, (unsigned long long)hw.ram_avail_mb,
            (unsigned long long)hw.disk_total_gb, (unsigned long long)hw.disk_free_gb,
            (unsigned long long)hw.proc_ram_mb, hw.proc_handles);
        return 0;
    }
    printf("Hardware Summary (%s):\n", info->hostname);
    printf("  CPU Cores       : %d\n", hw.cpu_cores);
    printf("  RAM             : %llu MB free / %llu MB total\n", (unsigned long long)hw.ram_avail_mb, (unsigned long long)hw.ram_total_mb);
    printf("  System Volume   : %llu GB free / %llu GB total\n", (unsigned long long)hw.disk_free_gb, (unsigned long long)hw.disk_total_gb);
    printf("  Process Metrics : %llu MB RAM, %d handles/FDs\n", (unsigned long long)hw.proc_ram_mb, hw.proc_handles);
    return 0;
}

int opt_cmd_hosts(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run)
{
    const char *sub = (argc > 0) ? argv[0] : "list";

    if (strcmp(sub, "list") == 0 || strcmp(sub, "check") == 0) {
        FILE *fp = fopen(info->hosts_path, "rb");
        char line[512];
        int valid = 0, malformed = 0;
        if (!fp) {
            printf("Cannot read hosts file: %s\n", info->hosts_path);
            return 1;
        }
        while (fgets(line, sizeof(line), fp)) {
            char *p = line;
            while (*p && isspace((unsigned char)*p)) p++;
            if (*p == '\0' || *p == '#') continue;
            if (opt_hosts_line_valid(line)) {
                valid++;
                if (!as_json && strcmp(sub, "list") == 0) fputs(line, stdout);
            } else {
                malformed++;
            }
        }
        fclose(fp);
        if (as_json) {
            char storage[512];
            OptBuf b;
            opt_buf_init(&b, storage, sizeof(storage));
            opt_buf_append_str(&b, "{\"hostsPath\":");
            opt_buf_append_json_str(&b, info->hosts_path);
            opt_buf_appendf(&b, ",\"validEntries\":%d,\"malformedEntries\":%d}\n", valid, malformed);
            fputs(b.data, stdout);
        } else {
            printf("Hosts (%s): %d valid, %d malformed\n", info->hosts_path, valid, malformed);
        }
        return malformed > 0 ? 2 : 0;
    }

    if (strcmp(sub, "add") == 0 && argc >= 3) {
        const char *ip = argv[1];
        const char *domain = argv[2];
        if (!opt_is_valid_ip(ip) || !opt_is_safe_ident(domain)) {
            fprintf(stderr, "Invalid IP address or hostname.\n");
            return 1;
        }
        if (dry_run) {
            printf("[DRY-RUN] Would append '%s %s' to %s\n", ip, domain, info->hosts_path);
            return 0;
        }
        {
            FILE *fp;
            opt_rollback_backup_file(info, "HOSTS_ADD", info->hosts_path, NULL, 0);
            fp = fopen(info->hosts_path, "ab");
            if (!fp) { fprintf(stderr, "Permission denied writing %s\n", info->hosts_path); return 1; }
            fprintf(fp, "\n%s %s\n", ip, domain);
            fclose(fp);
            printf("Added %s %s to %s\n", ip, domain, info->hosts_path);
            return 0;
        }
    }

    if (strcmp(sub, "block") == 0 && argc >= 2) {
        const char *domain = argv[1];
        if (!opt_is_safe_ident(domain)) {
            fprintf(stderr, "Invalid domain.\n");
            return 1;
        }
        if (dry_run) {
            printf("[DRY-RUN] Would block '%s' (0.0.0.0) in %s\n", domain, info->hosts_path);
            return 0;
        }
        {
            FILE *fp;
            opt_rollback_backup_file(info, "HOSTS_BLOCK", info->hosts_path, NULL, 0);
            fp = fopen(info->hosts_path, "ab");
            if (!fp) { fprintf(stderr, "Permission denied writing %s\n", info->hosts_path); return 1; }
            fprintf(fp, "\n0.0.0.0 %s\n", domain);
            fclose(fp);
            printf("Blocked %s in %s\n", domain, info->hosts_path);
            return 0;
        }
    }

    printf("Usage: hosts [list|check|add <ip> <domain>|block <domain>]\n");
    return 0;
}

int opt_cmd_dns(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run)
{
    const char *sub = (argc > 0) ? argv[0] : "status";
    if (strcmp(sub, "flush") == 0) {
        int ok;
        if (dry_run) {
            printf("[DRY-RUN] Would flush OS DNS cache.\n");
            return 0;
        }
        ok = opt_flush_dns_cache(info);
        if (as_json) printf("{\"action\":\"flush\",\"ok\":%s}\n", ok ? "true" : "false");
        else printf("DNS cache flush: %s\n", ok ? "OK" : "FAILED");
        return ok ? 0 : 1;
    }

    if (strcmp(sub, "set") == 0 && argc >= 3) {
        const char *iface = argv[1];
        const char *ip = argv[2];
        if (!opt_is_safe_ident(iface) || !opt_is_valid_ip(ip)) {
            fprintf(stderr, "Rejected unsafe interface name or invalid IP address.\n");
            return 1;
        }
        if (dry_run) {
            printf("[DRY-RUN] Would set DNS for '%s' to %s\n", iface, ip);
            return 0;
        }
#if OPT_TIER_WIN32
        {
            char cmd[300], out[256];
            int rc = -1;
            snprintf(cmd, sizeof(cmd), "netsh interface %s set dnsservers name=\"%s\" static %s primary 2>&1",
                opt_is_valid_ipv6(ip) ? "ipv6" : "ipv4", iface, ip);
            opt_run_command(cmd, out, sizeof(out), &rc);
            printf("DNS set (%s -> %s): %s\n", iface, ip, rc == 0 ? "OK" : out);
            return rc == 0 ? 0 : 1;
        }
#else
        printf("Direct interface DNS setting is guided on %s; update resolv.conf/NetworkManager.\n", info->family);
        return 0;
#endif
    }

    {
        uint64_t ms = 0;
        int ok = opt_dns_lookup_ms("one.one.one.one", &ms);
        if (as_json) printf("{\"dnsOk\":%s,\"latencyMs\":%llu}\n", ok ? "true" : "false", (unsigned long long)ms);
        else printf("DNS probe (one.one.one.one): %s (%llu ms)\n", ok ? "OK" : "FAILED", (unsigned long long)ms);
        return ok ? 0 : 1;
    }
}

int opt_cmd_services(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run)
{
    const char *sub = (argc > 0) ? argv[0] : "list";
    char out[2048];
    int rc = -1;

    if (!(info->capabilities & OPT_CAP_SERVICES)) {
        printf("Service management is not available on %s.\n", info->family);
        return 0;
    }

    if ((strcmp(sub, "status") == 0 || strcmp(sub, "restart") == 0) && argc >= 2) {
        const char *svc = argv[1];
        char cmd[300];
        if (!opt_is_safe_ident(svc)) {
            fprintf(stderr, "Invalid service identifier.\n");
            return 1;
        }
        if (strcmp(sub, "restart") == 0 && dry_run) {
            printf("[DRY-RUN] Would restart service '%s'\n", svc);
            return 0;
        }
#if OPT_TIER_WIN32
        if (strcmp(sub, "status") == 0) snprintf(cmd, sizeof(cmd), "sc.exe query %s 2>&1", svc);
        else snprintf(cmd, sizeof(cmd), "net stop %s >NUL 2>&1 & net start %s 2>&1", svc, svc);
#elif OPT_TIER_POSIX
        {
            char q[200];
            opt_shell_quote_posix(svc, q, sizeof(q));
            if (strcmp(info->init_system, "systemd") == 0)
                snprintf(cmd, sizeof(cmd), "systemctl %s -- %s 2>&1", strcmp(sub, "status") == 0 ? "is-active" : "restart", q);
            else
                snprintf(cmd, sizeof(cmd), "service %s %s 2>&1", q, sub);
        }
#else
        return 1;
#endif
        opt_run_command(cmd, out, sizeof(out), &rc);
        if (as_json) {
            char jbuf[2560];
            OptBuf b;
            opt_buf_init(&b, jbuf, sizeof(jbuf));
            opt_buf_append_str(&b, "{\"service\":"); opt_buf_append_json_str(&b, svc);
            opt_buf_appendf(&b, ",\"exitCode\":%d,\"output\":", rc);
            opt_buf_append_json_str(&b, out);
            opt_buf_append_str(&b, "}\n");
            fputs(b.data, stdout);
        } else {
            printf("%s\n", out);
        }
        return rc == 0 ? 0 : 1;
    }

    printf("Services manager (%s): use 'services status <name>' or 'services restart <name>'\n", info->init_system);
    return 0;
}

int opt_cmd_startup(const OptPlatformInfo *info, int as_json)
{
    char out[2048] = {0};
    int rc = -1;
#if OPT_TIER_WIN32
    opt_run_command("reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 2>&1", out, sizeof(out), &rc);
#elif OPT_TIER_POSIX
    opt_run_command("ls -la /etc/xdg/autostart ~/.config/autostart 2>/dev/null", out, sizeof(out), &rc);
#endif
    if (as_json) {
        char jbuf[2560];
        OptBuf b;
        opt_buf_init(&b, jbuf, sizeof(jbuf));
        opt_buf_append_str(&b, "{\"platform\":"); opt_buf_append_json_str(&b, info->family);
        opt_buf_append_str(&b, ",\"entries\":"); opt_buf_append_json_str(&b, out);
        opt_buf_append_str(&b, "}\n");
        fputs(b.data, stdout);
    } else {
        printf("Startup entries (%s):\n%s\n", info->family, out[0] ? out : "(none or unsupported)");
    }
    return 0;
}

int opt_cmd_cleaner(const OptPlatformInfo *info, int argc, char **argv, int as_json, int dry_run)
{
    const char *sub = (argc > 0) ? argv[0] : "scan";
    if (as_json) {
        char jbuf[512];
        OptBuf b;
        opt_buf_init(&b, jbuf, sizeof(jbuf));
        opt_buf_append_str(&b, "{\"tempDir\":"); opt_buf_append_json_str(&b, info->temp_dir);
        opt_buf_append_str(&b, ",\"action\":"); opt_buf_append_json_str(&b, sub);
        opt_buf_appendf(&b, ",\"dryRun\":%s}\n", dry_run ? "true" : "false");
        fputs(b.data, stdout);
        return 0;
    }
    printf("Cleaner [%s] tempDir=%s dryRun=%s\n", sub, info->temp_dir, dry_run ? "yes" : "no");
    return 0;
}

int opt_cmd_locks(const OptPlatformInfo *info, int argc, char **argv, int as_json)
{
    char out[2048] = {0};
    int rc = -1;
    if (argc < 1 || !opt_is_safe_path(argv[0])) {
        fprintf(stderr, "Usage: locks <safe-file-path>\n");
        return 1;
    }
#if OPT_TIER_POSIX
    {
        char q[600], cmd[640];
        opt_shell_quote_posix(argv[0], q, sizeof(q));
        snprintf(cmd, sizeof(cmd), "lsof -- %s 2>&1 || fuser -v %s 2>&1", q, q);
        opt_run_command(cmd, out, sizeof(out), &rc);
    }
#elif OPT_TIER_WIN32
    snprintf(out, sizeof(out), "File lock inspection target: %s (use Optimizer desktop GUI for Restart Manager handles)", argv[0]);
    rc = 0;
#else
    snprintf(out, sizeof(out), "File lock inspection is unavailable in Bare C99 mode.");
#endif
    if (as_json) {
        char jbuf[2560];
        OptBuf b;
        opt_buf_init(&b, jbuf, sizeof(jbuf));
        opt_buf_append_str(&b, "{\"path\":"); opt_buf_append_json_str(&b, argv[0]);
        opt_buf_append_str(&b, ",\"output\":"); opt_buf_append_json_str(&b, out);
        opt_buf_append_str(&b, "}\n");
        fputs(b.data, stdout);
    } else {
        printf("%s\n", out);
    }
    (void)info;
    return rc == 0 ? 0 : 0;
}

int opt_cmd_ping(const OptPlatformInfo *info, int argc, char **argv, int as_json)
{
    const char *target = (argc > 0) ? argv[0] : "1.1.1.1";
    char cmd[256], out[2048] = {0};
    int rc = -1;

    if (!opt_is_safe_ident(target) && !opt_is_valid_ip(target)) {
        fprintf(stderr, "Invalid ping target.\n");
        return 1;
    }
    if (!(info->capabilities & OPT_CAP_EXEC)) {
        printf("Ping requires OS command execution (unavailable on %s).\n", info->family);
        return 1;
    }
#if OPT_TIER_WIN32
    snprintf(cmd, sizeof(cmd), "ping -n 2 %s 2>&1", target);
#else
    {
        char q[200];
        opt_shell_quote_posix(target, q, sizeof(q));
        snprintf(cmd, sizeof(cmd), "ping -c 2 %s 2>&1", q);
    }
#endif
    opt_run_command(cmd, out, sizeof(out), &rc);
    if (as_json) {
        char jbuf[2560];
        OptBuf b;
        opt_buf_init(&b, jbuf, sizeof(jbuf));
        opt_buf_append_str(&b, "{\"target\":"); opt_buf_append_json_str(&b, target);
        opt_buf_appendf(&b, ",\"ok\":%s,\"output\":", rc == 0 ? "true" : "false");
        opt_buf_append_json_str(&b, out);
        opt_buf_append_str(&b, "}\n");
        fputs(b.data, stdout);
    } else {
        printf("%s\n", out);
    }
    return rc == 0 ? 0 : 1;
}

int opt_cmd_apply(const OptPlatformInfo *info, const char *template_path, int as_json, int dry_run)
{
    FILE *fp;
    char buf[8192];
    size_t n;
    int run_autofix = 0, flush_dns = 0, tpl_dry = 0;

    if (!template_path || !opt_file_exists(template_path)) {
        fprintf(stderr, "Template file not found: %s\n", template_path ? template_path : "(null)");
        return 1;
    }
    fp = fopen(template_path, "rb");
    if (!fp) return 1;
    n = fread(buf, 1, sizeof(buf) - 1, fp);
    buf[n] = '\0';
    fclose(fp);

    if (opt_str_istr(buf, "\"DryRun\": true") || opt_str_istr(buf, "\"DryRun\":true")) tpl_dry = 1;
    if (opt_str_istr(buf, "\"AutoFixSafe\": true") || opt_str_istr(buf, "\"AutoFixSafe\":true")) run_autofix = 1;
    if (opt_str_istr(buf, "\"FlushCache\": true") || opt_str_istr(buf, "\"FlushCache\":true")) flush_dns = 1;

    dry_run = dry_run || tpl_dry;
    if (flush_dns && !dry_run) opt_flush_dns_cache(info);

    {
        OptScanOptions opts = { 0, dry_run, 4 };
        OptDiagReport report;
        opt_diag_scan(info, &opts, &report);
        if (run_autofix) opt_diag_autofix(info, &report, dry_run);

        if (as_json) {
            char *out_mem = (char *)malloc(65536);
            if (out_mem) {
                OptBuf b;
                opt_buf_init(&b, out_mem, 65536);
                opt_diag_format_json(info, &report, &b);
                puts(b.data);
                free(out_mem);
            }
        } else {
            printf("Applied universal template '%s' (dryRun=%s) -> Health Score %d/100 (%d finding(s))\n",
                template_path, dry_run ? "yes" : "no", report.health_score, report.finding_count);
        }
    }
    return 0;
}
