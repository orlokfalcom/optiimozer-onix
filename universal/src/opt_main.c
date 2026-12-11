#include "opt_types.h"

static void print_usage(void)
{
    printf("Optimizer Universal %s (ISO C99 Zero-Dependency Native Core)\n\n", OPT_VERSION);
    printf("Usage:\n");
    printf("  optimizer-uni <command> [args] [flags]\n\n");
    printf("Commands:\n");
    printf("  info                     Show detected OS family, architecture, init system & paths\n");
    printf("  capabilities             List runtime platform capabilities\n");
    printf("  hardware                 Show CPU, RAM, storage & process handle metrics\n");
    printf("  diagnose                 Run parallel failure-detection probes\n");
    printf("  autofix                  Run diagnostics and automatically fix safe issues\n");
    printf("  repair                   Run closed-loop definitive full repair + verification re-scan\n");
    printf("  hosts [list|check|add|block]   Inspect or edit system hosts file\n");
    printf("  dns [status|flush|set]   Check latency, flush cache, or set DNS\n");
    printf("  services [status|restart] <name>  Query or restart system service\n");
    printf("  startup                  Inspect OS startup items\n");
    printf("  cleaner [scan|clean]     Inspect temporary directories\n");
    printf("  locks <path>             Inspect processes holding file handles\n");
    printf("  ping [host]              Ping an IP or hostname\n");
    printf("  rollback [list|restore]  List or restore last atomic rollback checkpoint\n");
    printf("  apply <template.json>    Apply Schema v2 universal automation template\n");
    printf("  essentials               Inspect OS & list all essential apps needed for efficiency\n");
    printf("  watch                    Continuous self-healing watchdog monitor with delta diff\n");
    printf("  fleet <scan|autofix>     Orchestrate remote HTTP/SSH Optimizer agents across OSes\n");
    printf("  metrics                  Export Prometheus/OpenMetrics system & diagnostic telemetry\n");
    printf("  tui                      Launch interactive ANSI/VT100 terminal interface\n");
    printf("  serve                    Start hardened HTTP/1.1 Web Dashboard & API server\n\n");
    printf("Flags:\n");
    printf("  --json                   Output structured JSON\n");
    printf("  --export=<file.json|.md|.prom>  Export diagnostic report\n");
    printf("  --fast                   Skip heavy probes for sub-second scan\n");
    printf("  --parallel=N             Limit concurrent diagnostic workers (1..8)\n");
    printf("  --dry-run                Simulate repairs without modifying the system\n");
    printf("  --interval=60            Watchdog polling interval in seconds\n");
    printf("  --cycles=N               Stop watchdog after N cycles (0 = infinite)\n");
    printf("  --threshold=85           Health score threshold for watchdog alerts/autofix\n");
    printf("  --autofix                Enable safe automatic remediation in 'watch' mode\n");
    printf("  --nodes=<url1,url2>      Comma-separated HTTP agent URLs for 'fleet'\n");
    printf("  --ssh=<u@h1,u@h2>        Comma-separated SSH agent targets for 'fleet'\n");
    printf("  --os=<family>            Target OS profile for 'essentials' (auto, linux, macos, bsd, windows, dos)\n");
    printf("  --missing-only           Show only missing needed apps in 'essentials'\n");
    printf("  --host=127.0.0.1         Bind address for 'serve' (0.0.0.0 auto-enables --auth)\n");
    printf("  --port=8787              TCP port for 'serve'\n");
    printf("  --auth                   Enable 192-bit CSPRNG ephemeral bearer token on 'serve'\n");
    printf("  --token=<secret>         Use explicit bearer token on 'serve' or 'fleet'\n");
    printf("  --version, --help        Show version or help\n");
}

int main(int argc, char **argv)
{
    OptPlatformInfo info;
    int as_json = 0, dry_run = 0, fast_mode = 0, parallel = 0, port = 8787, require_auth = 0, missing_only = 0;
    int watch_interval = 30, watch_cycles = 0, watch_threshold = 85, watch_autofix = 0;
    const char *export_path = NULL;
    const char *bind_host = "127.0.0.1";
    const char *auth_token = NULL;
    const char *fleet_nodes = NULL;
    const char *fleet_ssh = NULL;
    const char *target_os = NULL;
    char *pos_args[32];
    int pos_count = 0, i;

    opt_detect_platform(&info);

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--json") == 0) as_json = 1;
        else if (strcmp(a, "--dry-run") == 0) dry_run = 1;
        else if (strcmp(a, "--fast") == 0) fast_mode = 1;
        else if (strcmp(a, "--auth") == 0) require_auth = 1;
        else if (strcmp(a, "--autofix") == 0) watch_autofix = 1;
        else if (strcmp(a, "--missing-only") == 0) missing_only = 1;
        else if (strncmp(a, "--token=", 8) == 0) { auth_token = a + 8; require_auth = 1; }
        else if (strncmp(a, "--parallel=", 11) == 0) parallel = atoi(a + 11);
        else if (strncmp(a, "--interval=", 11) == 0) watch_interval = atoi(a + 11);
        else if (strncmp(a, "--cycles=", 9) == 0) watch_cycles = atoi(a + 9);
        else if (strncmp(a, "--threshold=", 12) == 0) watch_threshold = atoi(a + 12);
        else if (strncmp(a, "--nodes=", 8) == 0) fleet_nodes = a + 8;
        else if (strncmp(a, "--ssh=", 6) == 0) fleet_ssh = a + 6;
        else if (strncmp(a, "--os=", 5) == 0) target_os = a + 5;
        else if (strncmp(a, "--export=", 9) == 0) export_path = a + 9;
        else if (strncmp(a, "--host=", 7) == 0) bind_host = a + 7;
        else if (strncmp(a, "--port=", 7) == 0) port = atoi(a + 7);
        else if (strcmp(a, "--version") == 0 || strcmp(a, "-v") == 0) {
            printf("optimizer-uni %s (%s/%s)\n", OPT_VERSION, info.family, info.arch);
            return 0;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            print_usage();
            return 0;
        } else if (pos_count < 32) {
            pos_args[pos_count++] = argv[i];
        }
    }

    if (pos_count == 0) {
        print_usage();
        return 0;
    }

    {
        const char *cmd = pos_args[0];
        if (strcmp(cmd, "info") == 0) return opt_cmd_info(&info, as_json);
        if (strcmp(cmd, "capabilities") == 0) return opt_cmd_capabilities(&info, as_json);
        if (strcmp(cmd, "hardware") == 0) return opt_cmd_hardware(&info, as_json);

        if (strcmp(cmd, "repair") == 0) {
            OptDiagReport after;
            OptDiagDiff diff;
            int before_score = 100;
            int repaired = opt_diag_definitive_repair(&info, &after, 1, dry_run, fast_mode, &diff, &before_score);
            if (export_path && *export_path) {
                opt_diag_export(&info, &after, export_path);
            }
            if (as_json) {
                char *jbuf = (char *)malloc(131072);
                if (!jbuf) return 1;
                {
                    OptBuf b;
                    opt_buf_init(&b, jbuf, 131072);
                    opt_buf_appendf(&b, "{\"dryRun\":%s,\"beforeScore\":%d,\"afterScore\":%d,\"scoreDelta\":%d,\"repairedCount\":%d,\"verifiedResolved\":%d,\"report\":",
                        dry_run ? "true" : "false", before_score, after.health_score, after.health_score - before_score, repaired, diff.resolved_count);
                    opt_diag_format_json(&info, &after, &b);
                    opt_buf_append_str(&b, "}");
                    puts(b.data);
                }
                free(jbuf);
            } else {
                printf("Definitive Repair (%s): Score %d -> %d (%+d) | Repaired: %d | Verified Resolved: %d | Remaining: %d\n",
                    dry_run ? "dry-run" : "live", before_score, after.health_score, after.health_score - before_score,
                    repaired, diff.resolved_count, after.finding_count);
            }
            return 0;
        }

        if (strcmp(cmd, "diagnose") == 0 || strcmp(cmd, "autofix") == 0) {
            OptScanOptions opts;
            OptDiagReport report;
            int do_fix = (strcmp(cmd, "autofix") == 0);
            opts.fast_mode = fast_mode;
            opts.dry_run = dry_run;
            opts.max_workers = parallel;

            opt_diag_scan(&info, &opts, &report);
            if (do_fix) opt_diag_autofix(&info, &report, dry_run);

            if (export_path && *export_path) {
                if (!opt_diag_export(&info, &report, export_path)) {
                    fprintf(stderr, "Failed to export report to %s\n", export_path);
                    return 1;
                }
            }

            if (as_json) {
                char *jbuf = (char *)malloc(131072);
                if (!jbuf) return 1;
                {
                    OptBuf b;
                    opt_buf_init(&b, jbuf, 131072);
                    opt_diag_format_json(&info, &report, &b);
                    puts(b.data);
                }
                free(jbuf);
            } else {
                char *mbuf = (char *)malloc(65536);
                if (!mbuf) return 1;
                {
                    OptBuf b;
                    opt_buf_init(&b, mbuf, 65536);
                    opt_diag_format_markdown(&info, &report, &b);
                    fputs(b.data, stdout);
                }
                free(mbuf);
            }
            return (report.critical_count > 0 && !do_fix) ? 2 : 0;
        }

        if (strcmp(cmd, "hosts") == 0) return opt_cmd_hosts(&info, pos_count - 1, pos_args + 1, as_json, dry_run);
        if (strcmp(cmd, "dns") == 0) return opt_cmd_dns(&info, pos_count - 1, pos_args + 1, as_json, dry_run);
        if (strcmp(cmd, "services") == 0) return opt_cmd_services(&info, pos_count - 1, pos_args + 1, as_json, dry_run);
        if (strcmp(cmd, "startup") == 0) return opt_cmd_startup(&info, as_json);
        if (strcmp(cmd, "cleaner") == 0) return opt_cmd_cleaner(&info, pos_count - 1, pos_args + 1, as_json, dry_run);
        if (strcmp(cmd, "locks") == 0) return opt_cmd_locks(&info, pos_count - 1, pos_args + 1, as_json);
        if (strcmp(cmd, "ping") == 0) return opt_cmd_ping(&info, pos_count - 1, pos_args + 1, as_json);
        if (strcmp(cmd, "apply") == 0) return opt_cmd_apply(&info, pos_count > 1 ? pos_args[1] : NULL, as_json, dry_run);
        if (strcmp(cmd, "essentials") == 0) return opt_cmd_essentials(&info, target_os, missing_only, as_json);

        if (strcmp(cmd, "rollback") == 0) {
            const char *sub = (pos_count > 1) ? pos_args[1] : "list";
            if (strcmp(sub, "restore") == 0) {
                char msg[256];
                int ok = opt_rollback_restore_last(&info, msg, sizeof(msg));
                if (as_json) {
                    char jbuf[512];
                    OptBuf b;
                    opt_buf_init(&b, jbuf, sizeof(jbuf));
                    opt_buf_appendf(&b, "{\"ok\":%s,\"message\":", ok ? "true" : "false");
                    opt_buf_append_json_str(&b, msg);
                    opt_buf_append_str(&b, "}\n");
                    fputs(b.data, stdout);
                } else {
                    printf("%s\n", msg);
                }
                return ok ? 0 : 1;
            } else {
                char storage[8192];
                OptBuf b;
                opt_buf_init(&b, storage, sizeof(storage));
                opt_rollback_list(&info, &b, as_json);
                puts(b.data);
                return 0;
            }
        }

        if (strcmp(cmd, "watch") == 0) {
            OptScanOptions opts;
            opts.fast_mode = fast_mode;
            opts.dry_run = dry_run;
            opts.max_workers = parallel;
            return opt_run_watch(&info, &opts, watch_interval, watch_cycles, watch_threshold, watch_autofix, as_json);
        }
        if (strcmp(cmd, "fleet") == 0) {
            return opt_cmd_fleet(&info, pos_count - 1, pos_args + 1, fleet_nodes, fleet_ssh, auth_token, fast_mode, dry_run, as_json);
        }
        if (strcmp(cmd, "metrics") == 0) {
            OptScanOptions opts;
            OptDiagReport report;
            OptHardwareInfo hw;
            char *pbuf = (char *)malloc(32768);
            if (!pbuf) return 1;
            opts.fast_mode = fast_mode;
            opts.dry_run = 0;
            opts.max_workers = parallel;
            opt_detect_hardware(&info, &hw);
            opt_diag_scan(&info, &opts, &report);
            {
                OptBuf b;
                opt_buf_init(&b, pbuf, 32768);
                opt_diag_format_prometheus(&info, &hw, &report, &b);
                fputs(b.data, stdout);
            }
            free(pbuf);
            return 0;
        }

        if (strcmp(cmd, "tui") == 0) return opt_run_tui(&info);
        if (strcmp(cmd, "serve") == 0) return opt_run_server_ex(&info, bind_host, port, auth_token, require_auth);

        fprintf(stderr, "Unknown command: %s\nRun 'optimizer-uni --help' for usage.\n", cmd);
        return 1;
    }
}
