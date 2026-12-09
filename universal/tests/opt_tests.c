#include "../src/opt_types.h"

static int g_passed = 0;
static int g_failed = 0;

#define OPT_ASSERT(cond, msg) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); } \
} while (0)

static void test_buf_saturation(void)
{
    char small[8];
    OptBuf b;
    opt_buf_init(&b, small, sizeof(small));
    opt_buf_append_str(&b, "hello");
    OPT_ASSERT(strcmp(b.data, "hello") == 0, "buf_append_str basic");
    OPT_ASSERT(b.len == 5 && !b.truncated, "buf_append_str length");

    opt_buf_appendf(&b, "-world-%d", 123456);
    OPT_ASSERT(b.truncated == 1, "buf_appendf marks truncation on overflow");
    OPT_ASSERT(b.len == sizeof(small) - 1, "buf_appendf saturates without underflow");
    OPT_ASSERT(small[sizeof(small) - 1] == '\0', "buf_appendf null-terminates");

    /* Repeated appends after full must remain saturated and safe */
    opt_buf_appendf(&b, "more-text-%s", "overflow");
    OPT_ASSERT(b.len == sizeof(small) - 1, "buf_appendf stays saturated");
}

static void test_json_escape(void)
{
    char out[256];
    opt_json_escape("C:\\Windows\\System32\\\"hosts\"\n\t\x01", out, sizeof(out));
    OPT_ASSERT(strstr(out, "C:\\\\Windows\\\\System32\\\\\\\"hosts\\\"\\n\\t\\u0001") != NULL,
        "opt_json_escape handles Windows backslashes, quotes, newline, tab, control char");
}

static void test_hosts_parser(void)
{
    OPT_ASSERT(opt_hosts_line_valid("") == 1, "hosts empty line");
    OPT_ASSERT(opt_hosts_line_valid("   # comment line") == 1, "hosts indented comment");
    OPT_ASSERT(opt_hosts_line_valid("127.0.0.1 localhost") == 1, "hosts ipv4 valid");
    OPT_ASSERT(opt_hosts_line_valid("::1 localhost ip6-localhost # inline comment") == 1, "hosts ipv6 with inline comment");
    OPT_ASSERT(opt_hosts_line_valid("0.0.0.0 ads.example.com tracker.example.com") == 1, "hosts multi-domain");
    OPT_ASSERT(opt_hosts_line_valid("not-an-ip localhost") == 0, "hosts rejects invalid IP");
    OPT_ASSERT(opt_hosts_line_valid("127.0.0.1") == 0, "hosts rejects missing hostname");
    OPT_ASSERT(opt_hosts_line_valid("127.0.0.1 bad;host") == 0, "hosts rejects shell metachar in hostname");
}

static void test_validators_and_shell_quote(void)
{
    char q[128];
    OPT_ASSERT(opt_is_valid_ipv4("1.1.1.1") == 1, "valid ipv4");
    OPT_ASSERT(opt_is_valid_ipv4("256.0.0.1") == 0, "invalid ipv4 > 255");
    OPT_ASSERT(opt_is_valid_ipv4("01.1.1.1") == 0, "invalid ipv4 leading zero");
    OPT_ASSERT(opt_is_valid_ipv6("2606:4700:4700::1111") == 1, "valid ipv6");
    OPT_ASSERT(opt_is_valid_ip("1.1.1.1;whoami") == 0, "rejects injected ip");

    OPT_ASSERT(opt_is_safe_ident("Dnscache") == 1, "safe service ident");
    OPT_ASSERT(opt_is_safe_ident("nginx@prod.service") == 1, "safe systemd ident");
    OPT_ASSERT(opt_is_safe_ident("eth0;rm -rf /") == 0, "rejects semicolon injection");
    OPT_ASSERT(opt_is_safe_ident("svc|id") == 0, "rejects pipe injection");
    OPT_ASSERT(opt_is_safe_path("C:\\Temp\\test.txt") == 1, "safe Windows path");
    OPT_ASSERT(opt_is_safe_path("/etc/hosts") == 1, "safe POSIX path");
    OPT_ASSERT(opt_is_safe_path("/etc/hosts;id") == 0, "rejects path with semicolon");
    OPT_ASSERT(opt_is_safe_path("/tmp/`whoami`") == 0, "rejects path with backtick");

    opt_shell_quote_posix("a'b", q, sizeof(q));
    OPT_ASSERT(strcmp(q, "'a'\"'\"'b'") == 0, "opt_shell_quote_posix safely escapes single quotes");
}

static void test_auth_token_and_const_time(void)
{
    char t1[64], t2[64];
    opt_generate_ephemeral_token(t1, sizeof(t1));
    opt_generate_ephemeral_token(t2, sizeof(t2));
    OPT_ASSERT(strlen(t1) == 32, "ephemeral token is 32 hex chars");
    OPT_ASSERT(opt_const_time_eq(t1, t1) == 1, "const_time_eq matches identical token");
    OPT_ASSERT(opt_const_time_eq(t1, "00000000000000000000000000000000") == 0, "const_time_eq rejects different token");
    OPT_ASSERT(opt_const_time_eq(t1, "short") == 0, "const_time_eq rejects different length");
}

static void test_atomic_write_and_rollback(void)
{
    OptPlatformInfo info;
    char test_file[320], rb_id[64], msg[256], read_buf[64];
    FILE *fp;
    size_t n;

    opt_detect_platform(&info);
    snprintf(test_file, sizeof(test_file), "%s%copt_unit_test_%lu.tmp",
        info.temp_dir, info.path_sep == ';' ? '\\' : '/', (unsigned long)time(NULL));

    OPT_ASSERT(opt_write_file_atomic(test_file, "ORIG_V1", 7) == 1, "atomic write initial");
    OPT_ASSERT(opt_rollback_backup_file(&info, "UNIT_TEST", test_file, rb_id, sizeof(rb_id)) == 1, "rollback backup file");
    OPT_ASSERT(opt_write_file_atomic(test_file, "MODIFIED", 8) == 1, "atomic write modified");
    OPT_ASSERT(opt_rollback_restore_last(&info, msg, sizeof(msg)) == 1, "rollback restore last");

    memset(read_buf, 0, sizeof(read_buf));
    fp = fopen(test_file, "rb");
    OPT_ASSERT(fp != NULL, "reopen restored file");
    if (fp) {
        n = fread(read_buf, 1, sizeof(read_buf) - 1, fp);
        read_buf[n] = '\0';
        fclose(fp);
    }
    remove(test_file);
    OPT_ASSERT(strcmp(read_buf, "ORIG_V1") == 0, "restored content matches original");
}

static void test_parallel_diag_and_json(void)
{
    OptPlatformInfo info;
    OptScanOptions opts = { 1, 1, 4 };
    OptDiagReport report;
    char *jbuf = (char *)malloc(65536);
    OptBuf b;

    opt_detect_platform(&info);
    opt_diag_scan(&info, &opts, &report);
    OPT_ASSERT(report.health_score >= 0 && report.health_score <= 100, "health score in [0,100]");
    OPT_ASSERT(report.probe_count > 0, "probe telemetry populated");

    OPT_ASSERT(jbuf != NULL, "alloc json buffer");
    if (jbuf) {
        opt_buf_init(&b, jbuf, 65536);
        opt_diag_format_json(&info, &report, &b);
        OPT_ASSERT(!b.truncated, "diagnostic JSON did not truncate");
        OPT_ASSERT(b.data[0] == '{' && b.data[b.len - 1] == '}', "diagnostic JSON starts/ends with braces");
        OPT_ASSERT(strstr(b.data, "\"healthScore\":") != NULL, "diagnostic JSON includes healthScore");
        OPT_ASSERT(strstr(b.data, "\"probes\":[") != NULL, "diagnostic JSON includes probes telemetry");
        free(jbuf);
    }
}

int main(void)
{
    test_buf_saturation();
    test_json_escape();
    test_hosts_parser();
    test_validators_and_shell_quote();
    test_auth_token_and_const_time();
    test_atomic_write_and_rollback();
    test_parallel_diag_and_json();

    printf("[UNIT TESTS] Passed: %d, Failed: %d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
