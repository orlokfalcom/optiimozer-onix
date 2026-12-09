#ifndef OPT_MODULES_H
#define OPT_MODULES_H

#include "opt_platform.h"

/* Hosts management */
int opt_hosts_list(char *out_buf, size_t buf_size, int as_json);
int opt_hosts_add(const char *ip, const char *domain, char *msg, size_t msg_size);
int opt_hosts_remove(const char *domain, char *msg, size_t msg_size);

/* Cleaner */
typedef struct {
    uint64_t total_files;
    uint64_t total_bytes;
    uint64_t deleted_files;
    uint64_t freed_bytes;
} OptCleanStats;

int opt_cleaner_run(int execute_delete, OptCleanStats *stats);

/* File locks */
int opt_locks_inspect(const char *target_path, char *out_buf, size_t buf_size, int as_json);

/* Startup & Services */
int opt_startup_list(char *out_buf, size_t buf_size, int as_json);
int opt_services_list(char *out_buf, size_t buf_size, int as_json);

/* Universal info/hardware JSON builders */
int opt_build_info_json(char *buf, size_t buf_size);
int opt_build_hardware_json(char *buf, size_t buf_size);

/* Universal template runner */
int opt_apply_template(const char *template_path, int dry_run, char *out_buf, size_t buf_size);

#endif /* OPT_MODULES_H */
