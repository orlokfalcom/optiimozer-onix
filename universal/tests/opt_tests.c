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

    OPT_ASSERT(opt_is_safe_header_token("abc123+/=._-") == 1, "accepts base64/JWT header tokens");
    OPT_ASSERT(opt_is_safe_header_token("tok\r\nX-Injected: 1") == 0, "rejects CRLF in header token");
    OPT_ASSERT(opt_is_safe_header_token("has space") == 0, "rejects whitespace in header token");

    {
        char s1[] = "a,b,c";
        char s2[] = "1:2:3";
        char *sv1 = NULL, *sv2 = NULL;
        char *a1 = opt_strtok_r(s1, ",", &sv1);
        char *b1 = opt_strtok_r(s2, ":", &sv2);
        char *a2 = opt_strtok_r(NULL, ",", &sv1);
        char *b2 = opt_strtok_r(NULL, ":", &sv2);
        OPT_ASSERT(a1 && b1 && a2 && b2 && strcmp(a1, "a") == 0 && strcmp(b1, "1") == 0 && strcmp(a2, "b") == 0 && strcmp(b2, "2") == 0,
            "opt_strtok_r is fully reentrant across interleaved tokenizers");
    }
}

static void test_auth_token_and_const_time(void)
{
    char t1[64], t2[64], t32[33];
    opt_generate_ephemeral_token(t1, sizeof(t1));
    opt_generate_ephemeral_token(t2, sizeof(t2));
    opt_generate_ephemeral_token(t32, sizeof(t32));
    OPT_ASSERT(strlen(t1) == 48, "192-bit ephemeral token is 48 hex chars when cap >= 49");
    OPT_ASSERT(strlen(t32) == 32, "128-bit ephemeral token is 32 hex chars when cap == 33");
    OPT_ASSERT(strcmp(t1, t2) != 0, "consecutive ephemeral tokens are unique");
    OPT_ASSERT(opt_const_time_eq(t1, t1) == 1, "const_time_eq matches identical token");
    OPT_ASSERT(opt_const_time_eq(t1, "000000000000000000000000000000000000000000000000") == 0, "const_time_eq rejects different token");
    OPT_ASSERT(opt_const_time_eq(t1, "short") == 0, "const_time_eq rejects different length");
}

static void test_url_and_ssh_security(void)
{
    OptParsedUrl u;
    OPT_ASSERT(opt_parse_http_url("http://127.0.0.1:8787/api/diagnose", &u) == 1, "parse valid http URL with port and path");
    OPT_ASSERT(strcmp(u.host, "127.0.0.1") == 0 && u.port == 8787 && strcmp(u.path, "/api/diagnose") == 0 && u.is_https == 0, "parsed http URL fields match");
    OPT_ASSERT(opt_parse_http_url("https://node1.example.com", &u) == 1 && u.port == 443 && u.is_https == 1 && strcmp(u.path, "/") == 0, "parse https URL defaults");
    OPT_ASSERT(opt_parse_http_url("file:///etc/passwd", &u) == 0, "rejects file:// scheme");
    OPT_ASSERT(opt_parse_http_url("http://127.0.0.1:8787/a\r\nX-Evil: 1", &u) == 0, "rejects CRLF injection in URL");
    OPT_ASSERT(opt_parse_http_url("http://127.0.0.1:99999/", &u) == 0, "rejects out-of-range port");
    OPT_ASSERT(opt_parse_http_url("http://127.0.0.1:0/", &u) == 0, "rejects port 0");
    OPT_ASSERT(opt_parse_http_url("http://bad host:80/", &u) == 0, "rejects whitespace in URL");
    OPT_ASSERT(opt_parse_http_url("http://bad;host:80/", &u) == 0, "rejects semicolon in URL host");

    OPT_ASSERT(opt_is_safe_ssh_target("root@10.0.0.5") == 1, "accepts valid user@ip SSH target");
    OPT_ASSERT(opt_is_safe_ssh_target("ops@prod-web-01.internal") == 1, "accepts valid user@fqdn SSH target");
    OPT_ASSERT(opt_is_safe_ssh_target("-oProxyCommand=id") == 0, "rejects SSH leading-dash option injection");
    OPT_ASSERT(opt_is_safe_ssh_target("user@-oProxyCommand=id") == 0, "rejects SSH host leading-dash injection");
    OPT_ASSERT(opt_is_safe_ssh_target("root@host;whoami") == 0, "rejects semicolon in SSH target");
    OPT_ASSERT(opt_is_safe_ssh_target("a@b@c") == 0, "rejects double @ in SSH target");
}

static void test_diag_diff_and_prometheus(void)
{
    OptPlatformInfo info;
    OptHardwareInfo hw;
    OptDiagReport base, curr;
    OptDiagDiff diff;
    char pbuf[4096];
    OptBuf b;

    opt_detect_platform(&info);
    opt_detect_hardware(&info, &hw);
    memset(&base, 0, sizeof(base));
    memset(&curr, 0, sizeof(curr));

    base.health_score = 74;
    base.finding_count = 2;
    opt_str_copy(base.findings[0].rule_id, 48, "OLD_RESOLVED");
    opt_str_copy(base.findings[1].rule_id, 48, "PERSISTENT_RULE");

    curr.health_score = 92;
    curr.finding_count = 2;
    curr.warning_count = 1;
    opt_str_copy(curr.findings[0].rule_id, 48, "PERSISTENT_RULE");
    opt_str_copy(curr.findings[1].rule_id, 48, "BRAND_NEW_RULE");
    curr.probe_count = 1;
    opt_str_copy(curr.probes[0].probe_id, 32, "UNI_CLOCK");
    curr.probes[0].duration_ms = 3;

    opt_diag_diff(&base, &curr, &diff);
    OPT_ASSERT(diff.score_delta == 18, "diag_diff calculates positive score delta");
    OPT_ASSERT(diff.new_count == 1 && strcmp(diff.new_rules[0], "BRAND_NEW_RULE") == 0, "diag_diff detects new rule");
    OPT_ASSERT(diff.resolved_count == 1 && strcmp(diff.resolved_rules[0], "OLD_RESOLVED") == 0, "diag_diff detects resolved rule");

    opt_buf_init(&b, pbuf, sizeof(pbuf));
    opt_diag_format_prometheus(&info, &hw, &curr, &b);
    OPT_ASSERT(!b.truncated, "prometheus metrics fit cleanly");
    OPT_ASSERT(strstr(b.data, "# TYPE optimizer_health_score gauge") != NULL, "prometheus has health_score metric");
    OPT_ASSERT(strstr(b.data, "optimizer_probe_duration_ms{probe=\"UNI_CLOCK\"") != NULL, "prometheus has per-probe duration");
}

static void test_fleet_report_formatting(void)
{
    OptFleetReport rep;
    char jbuf[4096], mbuf[4096];
    OptBuf jb, mb;

    memset(&rep, 0, sizeof(rep));
    rep.node_count = 2;
    rep.reachable_count = 1;
    rep.avg_health_score = 96;
    rep.min_health_score = 96;
    rep.total_warning = 1;
    opt_str_copy(rep.nodes[0].target, 160, "http://127.0.0.1:8787");
    opt_str_copy(rep.nodes[0].transport, 16, "http");
    rep.nodes[0].reachable = 1;
    rep.nodes[0].http_status = 200;
    rep.nodes[0].health_score = 96;
    opt_str_copy(rep.nodes[0].platform, 48, "Windows");
    opt_str_copy(rep.nodes[1].target, 160, "ops@linux-box");
    opt_str_copy(rep.nodes[1].transport, 16, "ssh");
    rep.nodes[1].reachable = 0;
    opt_str_copy(rep.nodes[1].error, 160, "Timeout");

    opt_buf_init(&jb, jbuf, sizeof(jbuf));
    opt_fleet_format_json(&rep, &jb);
    OPT_ASSERT(!jb.truncated && jb.data[0] == '{' && jb.data[jb.len - 1] == '}', "fleet JSON well-formed");
    OPT_ASSERT(strstr(jb.data, "\"avgHealthScore\":96") != NULL, "fleet JSON includes avgHealthScore");

    opt_buf_init(&mb, mbuf, sizeof(mbuf));
    opt_fleet_format_markdown(&rep, &mb);
    OPT_ASSERT(strstr(mb.data, "# Optimizer Universal Fleet Report") != NULL, "fleet Markdown header present");
}

static void test_os_essentials_advisor(void)
{
    OptPlatformInfo info;
    char jbuf[16384];
    OptBuf b;
    static const char *families[] = { "auto", "linux", "macos", "freebsd", "dos" };
    int i;

    opt_detect_platform(&info);
    for (i = 0; i < 5; i++) {
        opt_buf_init(&b, jbuf, sizeof(jbuf));
        opt_essentials_format(&info, families[i], 1, &b);
        OPT_ASSERT(!b.truncated && b.data[0] == '{' && b.data[b.len - 1] == '}', "essentials JSON well-formed for OS family");
        OPT_ASSERT(strstr(b.data, "\"apps\":[") != NULL && strstr(b.data, "\"readinessScore\":") != NULL, "essentials JSON has apps and readinessScore");
    }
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

    {
        OptDiagReport after;
        OptDiagDiff diff;
        int before_score = -1;
        int repaired = opt_diag_definitive_repair(&info, &after, 1, 1, 1, &diff, &before_score);
        OPT_ASSERT(before_score >= 0 && before_score <= 100, "definitive repair dry-run captures before_score");
        OPT_ASSERT(after.health_score >= 0 && after.health_score <= 100 && repaired >= 0, "definitive repair dry-run returns valid after report");
    }
}

int main(void)
{
    test_buf_saturation();
    test_json_escape();
    test_hosts_parser();
    test_validators_and_shell_quote();
    test_auth_token_and_const_time();
    test_url_and_ssh_security();
    test_diag_diff_and_prometheus();
    test_fleet_report_formatting();
    test_os_essentials_advisor();
    test_atomic_write_and_rollback();
    test_parallel_diag_and_json();

    printf("[UNIT TESTS] Passed: %d, Failed: %d\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
