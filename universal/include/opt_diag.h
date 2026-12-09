#ifndef OPT_DIAG_H
#define OPT_DIAG_H

#include "opt_platform.h"

#define OPT_MAX_FINDINGS   64
#define OPT_MAX_PROBES     32
#define OPT_MAX_ROLLBACKS  64

typedef enum {
    OPT_SEV_INFO = 0,
    OPT_SEV_WARNING = 1,
    OPT_SEV_CRITICAL = 2
} OptSeverity;

typedef enum {
    OPT_SAFE_AUTO = 0,
    OPT_SAFE_MODERATE = 1,
    OPT_SAFE_MANUAL = 2
} OptSafety;

typedef enum {
    OPT_STAT_DETECTED = 0,
    OPT_STAT_FIXED = 1,
    OPT_STAT_FAILED = 2,
    OPT_STAT_DRYRUN = 3
} OptFindingStatus;

typedef int (*OptFixFn)(const char *rule_id, const char *target, char *out_msg, size_t out_size, char *out_rollback_id, size_t rb_size);

typedef struct {
    char rule_id[64];
    char category[32];
    char scope[24];
    OptSeverity severity;
    OptSafety safety;
    OptFindingStatus status;
    char title[160];
    char description[256];
    char root_cause[256];
    char evidence[384];
    char recommendation[256];
    char target[256];
    char fix_message[256];
    char rollback_id[64];
    OptFixFn fix_fn;
} OptFinding;

typedef struct {
    char probe_id[32];
    char name[96];
    uint64_t duration_ms;
    int executed;
    char skip_reason[96];
    int findings_count;
} OptProbeTelemetry;

typedef struct {
    int max_workers;
    int include_heavy;
    int dry_run;
} OptScanOptions;

typedef struct {
    char generated_at[40];
    int health_score;
    uint64_t scan_duration_ms;
    int parallel_workers;
    int executed_probes;
    int skipped_probes;
    int critical_count;
    int warning_count;
    int info_count;
    int fixed_count;
    int finding_count;
    OptFinding findings[OPT_MAX_FINDINGS];
    int telemetry_count;
    OptProbeTelemetry telemetry[OPT_MAX_PROBES];
} OptDiagReport;

/* Diagnostic engine API */
void opt_diag_default_options(OptScanOptions *opts);
void opt_diag_scan(const OptScanOptions *opts, OptDiagReport *report);
int opt_diag_autofix(OptDiagReport *report, int dry_run, int include_moderate);
int opt_diag_build_json(const OptDiagReport *report, char *buf, size_t buf_size);
int opt_diag_export_json(const OptDiagReport *report, const char *path);
int opt_diag_export_md(const OptDiagReport *report, const char *path);
void opt_diag_print_summary(const OptDiagReport *report);

/* Rollback API */
int opt_rollback_backup_file(const char *rule_id, const char *file_path, char *out_id, size_t id_size);
int opt_rollback_record_reg_dword(const char *rule_id, int hklm, const char *subkey, const char *val_name, int existed, uint32_t old_val, char *out_id, size_t id_size);
int opt_rollback_list(char *out_buf, size_t buf_size, int as_json);
int opt_rollback_restore(const char *snapshot_id, char *out_msg, size_t msg_size);

#endif /* OPT_DIAG_H */
