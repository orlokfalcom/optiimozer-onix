#include "opt_types.h"

static void tui_clear(void)
{
    printf("\033[2J\033[H");
    fflush(stdout);
}

static void tui_pause(void)
{
    int ch;
    printf("\nPress ENTER to continue...");
    fflush(stdout);
    while ((ch = getchar()) != '\n' && ch != EOF) {}
}

int opt_run_tui(const OptPlatformInfo *info)
{
    OptDiagReport last_report;
    int has_report = 0;
    char line[64];

    memset(&last_report, 0, sizeof(last_report));

    for (;;) {
        int choice = -1;
        tui_clear();
        printf("\033[1;36m==============================================================\033[0m\n");
        printf("\033[1;37m  OPTIMIZER UNIVERSAL %s — ANSI/VT100 TUI\033[0m\n", OPT_VERSION);
        printf("\033[0;37m  OS: %s (%s) | Host: %s | Pkg: %s\033[0m\n",
            info->family, info->arch, info->hostname, info->pkg_manager);
        printf("\033[1;36m==============================================================\033[0m\n");
        if (has_report) {
            printf("  Last Health Score: \033[1;32m%d/100\033[0m | Findings: %d | Duration: %llu ms\n",
                last_report.health_score, last_report.finding_count, (unsigned long long)last_report.scan_duration_ms);
            printf("--------------------------------------------------------------\n");
        }
        printf("  [1] System Info & Capabilities\n");
        printf("  [2] Hardware & Resource Summary\n");
        printf("  [3] Run Parallel Diagnostic Scan (Full)\n");
        printf("  [4] Run Fast Diagnostic Scan (--fast)\n");
        printf("  [5] Auto-Fix Safe Issues (Dry-Run Simulation)\n");
        printf("  [6] Auto-Fix Safe Issues (Apply with Rollback)\n");
        printf("  [7] Flush OS DNS Cache\n");
        printf("  [8] List Rollback Checkpoints\n");
        printf("  [9] Restore Last Rollback Checkpoint\n");
        printf("  [0] Exit\n");
        printf("--------------------------------------------------------------\n");
        printf("Select option: ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin)) break;
        choice = atoi(line);
        tui_clear();

        switch (choice) {
            case 0:
                return 0;
            case 1:
                opt_cmd_info(info, 0);
                printf("\n");
                opt_cmd_capabilities(info, 0);
                tui_pause();
                break;
            case 2:
                opt_cmd_hardware(info, 0);
                tui_pause();
                break;
            case 3:
            case 4: {
                OptScanOptions opts;
                int i;
                opts.fast_mode = (choice == 4);
                opts.dry_run = 0;
                opts.max_workers = 4;
                printf("Running %s diagnostic scan...\n", opts.fast_mode ? "fast" : "full");
                opt_diag_scan(info, &opts, &last_report);
                has_report = 1;
                printf("\nHealth Score: %d/100 (%llu ms, %d workers)\n",
                    last_report.health_score, (unsigned long long)last_report.scan_duration_ms, last_report.workers_used);
                if (last_report.finding_count == 0) {
                    printf("No faults detected.\n");
                } else {
                    for (i = 0; i < last_report.finding_count; i++) {
                        printf("  - [%s] %s (%s)\n", last_report.findings[i].rule_id, last_report.findings[i].title, last_report.findings[i].root_cause);
                    }
                }
                tui_pause();
                break;
            }
            case 5:
            case 6: {
                int dry = (choice == 5);
                int fixed;
                if (!has_report) {
                    OptScanOptions opts = { 0, dry, 4 };
                    opt_diag_scan(info, &opts, &last_report);
                    has_report = 1;
                }
                fixed = opt_diag_autofix(info, &last_report, dry);
                printf("%s complete: %d safe finding(s) processed. Score: %d/100\n",
                    dry ? "Dry-run simulation" : "Auto-fix", fixed, last_report.health_score);
                tui_pause();
                break;
            }
            case 7:
                printf("DNS cache flush: %s\n", opt_flush_dns_cache(info) ? "OK" : "FAILED/UNSUPPORTED");
                tui_pause();
                break;
            case 8: {
                char storage[4096];
                OptBuf b;
                opt_buf_init(&b, storage, sizeof(storage));
                opt_rollback_list(info, &b, 0);
                printf("Rollback Checkpoints:\n%s", b.data);
                tui_pause();
                break;
            }
            case 9: {
                char msg[256];
                int ok = opt_rollback_restore_last(info, msg, sizeof(msg));
                printf("Rollback [%s]: %s\n", ok ? "OK" : "FAILED", msg);
                tui_pause();
                break;
            }
            default:
                printf("Invalid option.\n");
                tui_pause();
                break;
        }
    }
    return 0;
}
