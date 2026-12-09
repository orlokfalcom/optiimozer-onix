#if defined(_MSC_VER)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include "opt_ui.h"
#include "opt_platform.h"
#include "opt_diag.h"
#include "opt_modules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void clear_screen(void) {
    printf("\033[2J\033[H");
}

int opt_tui_run(void) {
    const OptPlatformInfo *p = opt_platform_get();
    char line[64];

    for (;;) {
        clear_screen();
        printf("\033[1;36m============================================================\033[0m\n");
        printf("\033[1;37m   OPTIMIZER UNIVERSAL %s  |  ANSI/VT100 TUI\033[0m\n", OPT_VERSION);
        printf("\033[1;36m============================================================\033[0m\n");
        printf(" OS       : %s (%s / %s)\n", p->os_name, p->family_name, p->arch);
        printf(" Elevated : %s | Init: %s | Pkg: %s\n", p->is_elevated ? "Yes" : "No", p->init_system, p->pkg_manager);
        printf("------------------------------------------------------------\n");
        printf("  [1] Run Parallel System Diagnostics\n");
        printf("  [2] Run Safe Auto-Fix (Dry-Run Simulation)\n");
        printf("  [3] Run Safe Auto-Fix (Apply with Rollback)\n");
        printf("  [4] Hardware & Storage Telemetry\n");
        printf("  [5] Preview Temp Cleaner\n");
        printf("  [6] Inspect Hosts File\n");
        printf("  [7] Flush OS DNS Cache\n");
        printf("  [8] List Rollback Checkpoints\n");
        printf("  [9] Start Embedded Web Dashboard (http://127.0.0.1:8765)\n");
        printf("  [0] Exit\n");
        printf("------------------------------------------------------------\n");
        printf("Select option: ");
        fflush(stdout);

        if (!fgets(line, sizeof(line), stdin)) break;
        int choice = atoi(line);
        if (choice == 0) break;

        printf("\n");
        if (choice == 1 || choice == 2 || choice == 3) {
            OptScanOptions opts;
            opt_diag_default_options(&opts);
            OptDiagReport *rep = (OptDiagReport *)calloc(1, sizeof(OptDiagReport));
            if (rep) {
                opt_diag_scan(&opts, rep);
                if (choice == 2) opt_diag_autofix(rep, 1, 0);
                if (choice == 3) opt_diag_autofix(rep, 0, 0);
                opt_diag_print_summary(rep);
                free(rep);
            }
        } else if (choice == 4) {
            char buf[2048];
            opt_build_hardware_json(buf, sizeof(buf));
            printf("%s\n", buf);
        } else if (choice == 5) {
            OptCleanStats st;
            opt_cleaner_run(0, &st);
            printf("Temp folder: %s\nFiles: %llu | Reclaimable: %.2f MB\n",
                   p->temp_dir, (unsigned long long)st.total_files, (double)st.total_bytes / (1024.0 * 1024.0));
        } else if (choice == 6) {
            char buf[8192];
            opt_hosts_list(buf, sizeof(buf), 0);
            printf("%s\n", buf);
        } else if (choice == 7) {
            char msg[256];
            opt_flush_dns(msg, sizeof(msg));
            printf("%s\n", msg);
        } else if (choice == 8) {
            char buf[8192];
            opt_rollback_list(buf, sizeof(buf), 0);
            printf("%s\n", buf);
        } else if (choice == 9) {
            printf("Starting Web Dashboard on http://127.0.0.1:8765 (Ctrl+C to stop)...\n");
            opt_server_run("127.0.0.1", 8765, 0);
        }

        printf("\nPress ENTER to continue...");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
    }
    return 0;
}
