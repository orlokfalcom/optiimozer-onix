#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "opt_platform.h"
#include "opt_diag.h"
#include "opt_modules.h"
#include "opt_ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    printf("Optimizer Universal %s (Zero-Dependency ISO C99 Cross-OS Core)\n\n", OPT_VERSION);
    printf("Usage: optimizer-uni <command> [options]\n\n");
    printf("Commands:\n");
    printf("  info [--json]                          Show detected OS, arch, init, pkg manager & paths\n");
    printf("  capabilities [--json]                  Show active capability flags for this OS\n");
    printf("  hardware [--json]                      Show CPU, RAM, Disk & uptime telemetry\n");
    printf("  diagnose [--json] [--fast] [--parallel=N] [--export=file.json|file.md]\n");
    printf("                                         Run high-efficiency parallel diagnostic engine\n");
    printf("  autofix [--dry-run] [--json] [--moderate] [--export=file.json|file.md]\n");
    printf("                                         Diagnose and apply safe repairs with rollback\n");
    printf("  hosts list|add <ip> <domain>|remove <domain>\n");
    printf("  dns flush|set <iface> <ip1> [ip2]|reset <iface>\n");
    printf("  services list|status <name>|start <name>|stop <name>\n");
    printf("  startup list [--json]\n");
    printf("  cleaner preview|clean\n");
    printf("  locks <path> [--json]\n");
    printf("  ping <host> [port]\n");
    printf("  rollback list|restore <snapshot_id>\n");
    printf("  apply <template.json> [--dry-run]\n");
    printf("  tui                                    Launch zero-dependency ANSI/VT100 Terminal UI\n");
    printf("  serve [--host=127.0.0.1] [--port=8765] [--max-requests=N]\n");
    printf("                                         Launch embedded Web Dashboard & REST API\n");
    printf("  version                                Print version\n");
}

static int has_flag(int argc, char **argv, const char *flag) {
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], flag) == 0) return 1;
    }
    return 0;
}

static const char *get_flag_val(int argc, char **argv, const char *prefix) {
    size_t plen = strlen(prefix);
    for (int i = 2; i < argc; i++) {
        if (strncmp(argv[i], prefix, plen) == 0) return argv[i] + plen;
    }
    return NULL;
}

int main(int argc, char **argv) {
    OptPlatformInfo pinfo;
    opt_platform_init(&pinfo);

    if (argc < 2) {
        print_usage();
        return 0;
    }

    const char *cmd = argv[1];
    int as_json = has_flag(argc, argv, "--json");

    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0) {
        printf("optimizer-uni %s (%s/%s)\n", OPT_VERSION, pinfo.family_name, pinfo.arch);
        return 0;
    }
    if (strcmp(cmd, "info") == 0 || strcmp(cmd, "capabilities") == 0) {
        if (as_json || strcmp(cmd, "info") == 0) {
            char buf[4096];
            opt_build_info_json(buf, sizeof(buf));
            printf("%s", buf);
        } else {
            char caps[512];
            opt_capabilities_to_str(pinfo.capabilities, caps, sizeof(caps));
            printf("Platform    : %s (%s / %s)\nCapabilities: %s\n", pinfo.os_name, pinfo.family_name, pinfo.arch, caps);
        }
        return 0;
    }
    if (strcmp(cmd, "hardware") == 0) {
        char buf[2048];
        opt_build_hardware_json(buf, sizeof(buf));
        printf("%s", buf);
        return 0;
    }
    if (strcmp(cmd, "diagnose") == 0 || strcmp(cmd, "autofix") == 0) {
        OptScanOptions opts;
        opt_diag_default_options(&opts);
        if (has_flag(argc, argv, "--fast")) opts.include_heavy = 0;
        const char *par = get_flag_val(argc, argv, "--parallel=");
        if (par && atoi(par) > 0) opts.max_workers = atoi(par);

        OptDiagReport *rep = (OptDiagReport *)calloc(1, sizeof(OptDiagReport));
        if (!rep) return 1;
        opt_diag_scan(&opts, rep);

        if (strcmp(cmd, "autofix") == 0) {
            int dry = has_flag(argc, argv, "--dry-run");
            int mod = has_flag(argc, argv, "--moderate");
            opt_diag_autofix(rep, dry, mod);
        }

        const char *exp = get_flag_val(argc, argv, "--export=");
        if (exp && exp[0]) {
            size_t elen = strlen(exp);
            int ok = (elen > 3 && strcmp(exp + elen - 3, ".md") == 0)
                     ? opt_diag_export_md(rep, exp)
                     : opt_diag_export_json(rep, exp);
            if (!as_json) printf("Exported report to %s: %s\n\n", exp, ok ? "OK" : "FAILED");
        }

        if (as_json) {
            char *jbuf = (char *)malloc(65536);
            if (jbuf) {
                opt_diag_build_json(rep, jbuf, 65536);
                printf("%s", jbuf);
                free(jbuf);
            }
        } else {
            opt_diag_print_summary(rep);
        }
        int exit_code = (rep->critical_count > 0) ? 2 : 0;
        free(rep);
        return exit_code;
    }
    if (strcmp(cmd, "hosts") == 0) {
        if (argc < 3 || strcmp(argv[2], "list") == 0) {
            char *buf = (char *)malloc(32768);
            if (buf) { opt_hosts_list(buf, 32768, as_json); printf("%s\n", buf); free(buf); }
            return 0;
        }
        if (strcmp(argv[2], "add") == 0 && argc >= 5) {
            char msg[256];
            int ok = opt_hosts_add(argv[3], argv[4], msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        if (strcmp(argv[2], "remove") == 0 && argc >= 4) {
            char msg[256];
            int ok = opt_hosts_remove(argv[3], msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        fprintf(stderr, "Usage: hosts list | add <ip> <domain> | remove <domain>\n");
        return 1;
    }
    if (strcmp(cmd, "dns") == 0) {
        char msg[256];
        if (argc >= 3 && strcmp(argv[2], "flush") == 0) {
            int ok = opt_flush_dns(msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        if (argc >= 5 && strcmp(argv[2], "set") == 0) {
            int ok = opt_set_dns(argv[3], argv[4], argc >= 6 ? argv[5] : NULL, msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        if (argc >= 4 && strcmp(argv[2], "reset") == 0) {
            int ok = opt_reset_dns(argv[3], msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        fprintf(stderr, "Usage: dns flush | set <iface> <ip1> [ip2] | reset <iface>\n");
        return 1;
    }
    if (strcmp(cmd, "services") == 0) {
        if (argc < 3 || strcmp(argv[2], "list") == 0) {
            char *buf = (char *)malloc(16384);
            if (buf) { opt_services_list(buf, 16384, as_json); printf("%s\n", buf); free(buf); }
            return 0;
        }
        if (argc >= 4) {
            char msg[2048];
            int ok = opt_service_action(argv[3], argv[2], msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        return 1;
    }
    if (strcmp(cmd, "startup") == 0) {
        char *buf = (char *)malloc(16384);
        if (buf) { opt_startup_list(buf, 16384, as_json); printf("%s\n", buf); free(buf); }
        return 0;
    }
    if (strcmp(cmd, "cleaner") == 0) {
        int exec_del = (argc >= 3 && strcmp(argv[2], "clean") == 0);
        OptCleanStats st;
        opt_cleaner_run(exec_del, &st);
        if (as_json) {
            char e_tmp[320];
            opt_json_escape(pinfo.temp_dir, e_tmp, sizeof(e_tmp));
            printf("{\"tempDir\":\"%s\",\"totalFiles\":%llu,\"totalBytes\":%llu,\"deletedFiles\":%llu,\"freedBytes\":%llu}\n",
                   e_tmp, (unsigned long long)st.total_files, (unsigned long long)st.total_bytes,
                   (unsigned long long)st.deleted_files, (unsigned long long)st.freed_bytes);
        } else {
            printf("Temp folder : %s\nScanned     : %llu files (%.2f MB)\n",
                   pinfo.temp_dir, (unsigned long long)st.total_files, (double)st.total_bytes / (1024.0 * 1024.0));
            if (exec_del) printf("Cleaned     : %llu files (%.2f MB freed)\n",
                                 (unsigned long long)st.deleted_files, (double)st.freed_bytes / (1024.0 * 1024.0));
        }
        return 0;
    }
    if (strcmp(cmd, "locks") == 0 && argc >= 3) {
        char *buf = (char *)malloc(16384);
        if (buf) { opt_locks_inspect(argv[2], buf, 16384, as_json); printf("%s\n", buf); free(buf); }
        return 0;
    }
    if (strcmp(cmd, "ping") == 0 && argc >= 3) {
        int port = (argc >= 4 && argv[3][0] != '-') ? atoi(argv[3]) : 443;
        uint64_t dns_ms = 0, tcp_ms = 0;
        char ip[64] = "";
        int dns_ok = opt_dns_lookup_ms(argv[2], &dns_ms, ip, sizeof(ip));
        int tcp_ok = opt_tcp_ping_ms(argv[2], port, &tcp_ms);
        if (as_json) {
            char e_host[320];
            opt_json_escape(argv[2], e_host, sizeof(e_host));
            printf("{\"host\":\"%s\",\"ip\":\"%s\",\"port\":%d,\"dnsOk\":%s,\"dnsMs\":%llu,\"tcpOk\":%s,\"tcpMs\":%llu}\n",
                   e_host, ip, port, dns_ok ? "true" : "false", (unsigned long long)dns_ms,
                   tcp_ok ? "true" : "false", (unsigned long long)tcp_ms);
        } else {
            printf("Host: %s (%s) | DNS: %s (%llu ms) | TCP:%d: %s (%llu ms)\n",
                   argv[2], ip[0] ? ip : "unresolved", dns_ok ? "OK" : "FAIL", (unsigned long long)dns_ms,
                   port, tcp_ok ? "OK" : "FAIL", (unsigned long long)tcp_ms);
        }
        return (dns_ok && tcp_ok) ? 0 : 1;
    }
    if (strcmp(cmd, "rollback") == 0) {
        if (argc < 3 || strcmp(argv[2], "list") == 0) {
            char *buf = (char *)malloc(16384);
            if (buf) { opt_rollback_list(buf, 16384, as_json); printf("%s", buf); free(buf); }
            return 0;
        }
        if (strcmp(argv[2], "restore") == 0 && argc >= 4) {
            char msg[512];
            int ok = opt_rollback_restore(argv[3], msg, sizeof(msg));
            printf("%s\n", msg);
            return ok ? 0 : 1;
        }
        return 1;
    }
    if (strcmp(cmd, "apply") == 0 && argc >= 3) {
        char buf[4096];
        int ok = opt_apply_template(argv[2], has_flag(argc, argv, "--dry-run"), buf, sizeof(buf));
        printf("%s\n", buf);
        return ok ? 0 : 1;
    }
    if (strcmp(cmd, "tui") == 0) {
        return opt_tui_run();
    }
    if (strcmp(cmd, "serve") == 0) {
        const char *host = get_flag_val(argc, argv, "--host=");
        const char *port_s = get_flag_val(argc, argv, "--port=");
        const char *max_s = get_flag_val(argc, argv, "--max-requests=");
        int port = port_s ? atoi(port_s) : 8765;
        int max_req = max_s ? atoi(max_s) : 0;
        return opt_server_run(host ? host : "127.0.0.1", port, max_req);
    }

    fprintf(stderr, "Unknown command: %s\n", cmd);
    print_usage();
    return 1;
}
