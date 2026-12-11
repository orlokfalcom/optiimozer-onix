#include "opt_types.h"

#if OPT_TIER_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET OptFleetSock;
#define OPT_FLEET_INVALID INVALID_SOCKET
#define opt_fleet_close(s) closesocket(s)
#elif OPT_TIER_POSIX
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int OptFleetSock;
#define OPT_FLEET_INVALID (-1)
#define opt_fleet_close(s) close(s)
#endif

static int json_extract_int(const char *json, const char *key, int fallback)
{
    char pat[80];
    const char *p;
    if (!json || !key) return fallback;
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    p = strstr(json, pat);
    if (!p) return fallback;
    p += strlen(pat);
    while (*p && isspace((unsigned char)*p)) p++;
    if (*p == '-' || isdigit((unsigned char)*p)) return atoi(p);
    return fallback;
}

static void json_extract_str(const char *json, const char *key, char *out, size_t cap)
{
    char pat[80];
    const char *p;
    size_t i = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!json || !key) return;
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    p = strstr(json, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p && *p != '"' && i + 1 < cap) {
        if (*p == '\\' && p[1]) {
            p++;
        }
        out[i++] = *p++;
    }
    out[i] = '\0';
}

#if !OPT_TIER_BARE
static int fleet_send_all(OptFleetSock s, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        int chunk = (int)((len - sent) > 16384 ? 16384 : (len - sent));
        int n = send(s, buf + sent, chunk, 0);
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return 1;
}

static void query_http_node(const char *url, const char *action, const char *auth_token, int fast_mode, int dry_run, OptFleetNodeResult *res)
{
    OptParsedUrl u;
    struct addrinfo hints, *ai = NULL, *cur;
    OptFleetSock sock = OPT_FLEET_INVALID;
    char port_str[16], req[1024], route[128];
    char *resp = NULL;
    size_t resp_cap = 65536, resp_len = 0;
    uint64_t t0 = opt_now_ms();
    int is_post = 0;

    memset(res, 0, sizeof(*res));
    opt_str_copy(res->target, sizeof(res->target), url);
    opt_str_copy(res->transport, sizeof(res->transport), "http");

    if (!opt_parse_http_url(url, &u)) {
        opt_str_copy(res->error, sizeof(res->error), "Invalid or unsafe HTTP URL");
        return;
    }
    if (u.is_https) {
        opt_str_copy(res->error, sizeof(res->error), "Native C99 zero-dep client supports http:// directly (use SSH transport or TLS proxy for https://)");
        return;
    }

    if (action && strcmp(action, "autofix") == 0) {
        is_post = 1;
        opt_str_copy(route, sizeof(route), dry_run ? "/api/autofix?dry=1" : "/api/autofix");
    } else if (action && strcmp(action, "info") == 0) {
        opt_str_copy(route, sizeof(route), "/api/info");
    } else {
        opt_str_copy(route, sizeof(route), fast_mode ? "/api/diagnose?fast=1" : "/api/diagnose");
    }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(port_str, sizeof(port_str), "%d", u.port);

    if (getaddrinfo(u.host, port_str, &hints, &ai) != 0 || !ai) {
        opt_str_copy(res->error, sizeof(res->error), "DNS/host resolution failed");
        res->latency_ms = opt_now_ms() - t0;
        return;
    }

    for (cur = ai; cur != NULL; cur = cur->ai_next) {
        sock = socket(cur->ai_family, cur->ai_socktype, cur->ai_protocol);
        if (sock == OPT_FLEET_INVALID) continue;
#if OPT_TIER_WIN32
        {
            DWORD tv = 5000;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
        }
#else
        {
            struct timeval tv;
            tv.tv_sec = 5;
            tv.tv_usec = 0;
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        }
#endif
        if (connect(sock, cur->ai_addr, (int)cur->ai_addrlen) == 0) break;
        opt_fleet_close(sock);
        sock = OPT_FLEET_INVALID;
    }
    freeaddrinfo(ai);

    if (sock == OPT_FLEET_INVALID) {
        opt_str_copy(res->error, sizeof(res->error), "TCP connect failed or timed out");
        res->latency_ms = opt_now_ms() - t0;
        return;
    }

    {
        OptBuf rb;
        opt_buf_init(&rb, req, sizeof(req));
        opt_buf_appendf(&rb, "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: optimizer-uni/%s\r\nConnection: close\r\n",
            is_post ? "POST" : "GET", route, u.host, u.port, OPT_VERSION);
        if (is_post) {
            opt_buf_append_str(&rb, "X-Optimizer-Request: 1\r\nContent-Length: 0\r\n");
        }
        if (auth_token && *auth_token && opt_is_safe_header_token(auth_token)) {
            opt_buf_appendf(&rb, "Authorization: Bearer %s\r\n", auth_token);
        }
        opt_buf_append_str(&rb, "\r\n");

        if (!fleet_send_all(sock, rb.data, rb.len)) {
            opt_fleet_close(sock);
            opt_str_copy(res->error, sizeof(res->error), "Failed to transmit HTTP request");
            res->latency_ms = opt_now_ms() - t0;
            return;
        }
    }

    resp = (char *)malloc(resp_cap);
    if (!resp) {
        opt_fleet_close(sock);
        opt_str_copy(res->error, sizeof(res->error), "Out of memory");
        return;
    }

    for (;;) {
        int n;
        if (resp_len + 1 >= resp_cap) break;
        n = recv(sock, resp + resp_len, (int)(resp_cap - resp_len - 1), 0);
        if (n <= 0) break;
        resp_len += (size_t)n;
    }
    resp[resp_len] = '\0';
    opt_fleet_close(sock);
    res->latency_ms = opt_now_ms() - t0;

    if (resp_len == 0) {
        free(resp);
        opt_str_copy(res->error, sizeof(res->error), "Empty HTTP response");
        return;
    }

    {
        int code = 0;
        const char *body = strstr(resp, "\r\n\r\n");
        if (sscanf(resp, "HTTP/%*d.%*d %d", &code) == 1) res->http_status = code;
        if (body) body += 4;
        else body = resp;

        if (res->http_status == 200) {
            res->reachable = 1;
            res->health_score = json_extract_int(body, "healthScore", 100);
            res->critical_count = json_extract_int(body, "criticalCount", 0);
            res->warning_count = json_extract_int(body, "warningCount", 0);
            res->fixed_count = json_extract_int(body, "fixedCount", 0);
            json_extract_str(body, "platform", res->platform, sizeof(res->platform));
            if (!res->platform[0]) json_extract_str(body, "family", res->platform, sizeof(res->platform));
            json_extract_str(body, "hostname", res->hostname, sizeof(res->hostname));
        } else {
            snprintf(res->error, sizeof(res->error), "Remote HTTP status %d", res->http_status);
        }
    }
    free(resp);
}

static void query_ssh_node(const char *target, const char *action, int fast_mode, int dry_run, OptFleetNodeResult *res)
{
    char cmd[512];
    char *out;
    int rc = -1;
    uint64_t t0 = opt_now_ms();

    memset(res, 0, sizeof(*res));
    opt_str_copy(res->target, sizeof(res->target), target);
    opt_str_copy(res->transport, sizeof(res->transport), "ssh");

    if (!opt_is_safe_ssh_target(target)) {
        opt_str_copy(res->error, sizeof(res->error), "Rejected unsafe SSH target");
        return;
    }

    if (action && strcmp(action, "autofix") == 0) {
        snprintf(cmd, sizeof(cmd), "ssh -o BatchMode=yes -o ConnectTimeout=5 -- %s \"optimizer-uni autofix --json%s\" 2>&1",
            target, dry_run ? " --dry-run" : "");
    } else if (action && strcmp(action, "info") == 0) {
        snprintf(cmd, sizeof(cmd), "ssh -o BatchMode=yes -o ConnectTimeout=5 -- %s \"optimizer-uni info --json\" 2>&1", target);
    } else {
        snprintf(cmd, sizeof(cmd), "ssh -o BatchMode=yes -o ConnectTimeout=5 -- %s \"optimizer-uni diagnose --json%s\" 2>&1",
            target, fast_mode ? " --fast" : "");
    }

    out = (char *)malloc(32768);
    if (!out) {
        opt_str_copy(res->error, sizeof(res->error), "Out of memory");
        return;
    }

    if (opt_run_command(cmd, out, 32768, &rc) && (rc == 0 || rc == 2) && strchr(out, '{')) {
        const char *json = strchr(out, '{');
        res->reachable = 1;
        res->http_status = 200;
        res->health_score = json_extract_int(json, "healthScore", 100);
        res->critical_count = json_extract_int(json, "criticalCount", 0);
        res->warning_count = json_extract_int(json, "warningCount", 0);
        res->fixed_count = json_extract_int(json, "fixedCount", 0);
        json_extract_str(json, "platform", res->platform, sizeof(res->platform));
        if (!res->platform[0]) json_extract_str(json, "family", res->platform, sizeof(res->platform));
        json_extract_str(json, "hostname", res->hostname, sizeof(res->hostname));
    } else {
        snprintf(res->error, sizeof(res->error), "SSH agent failed (exit %d)", rc);
    }
    res->latency_ms = opt_now_ms() - t0;
    free(out);
}
#endif

int opt_fleet_scan_targets(const char *http_nodes_csv, const char *ssh_nodes_csv, const char *action, const char *auth_token, int fast_mode, int dry_run, OptFleetReport *report)
{
    uint64_t t0 = opt_now_ms();
    int score_sum = 0;

    if (!report) return 0;
    memset(report, 0, sizeof(*report));
    report->min_health_score = 100;

#if OPT_TIER_BARE
    (void)http_nodes_csv;
    (void)ssh_nodes_csv;
    (void)action;
    (void)auth_token;
    (void)fast_mode;
    (void)dry_run;
    report->total_duration_ms = opt_now_ms() - t0;
    return 0;
#else
#if OPT_TIER_WIN32
    WSADATA wsa;
    int wsa_ok = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif

    if (http_nodes_csv && *http_nodes_csv) {
        char copy[2048];
        char *tok, *save = NULL;
        opt_str_copy(copy, sizeof(copy), http_nodes_csv);
        tok = opt_strtok_r(copy, ",", &save);
        while (tok && report->node_count < OPT_MAX_FLEET_NODES) {
            while (*tok && isspace((unsigned char)*tok)) tok++;
            if (*tok) {
                query_http_node(tok, action, auth_token, fast_mode, dry_run, &report->nodes[report->node_count++]);
            }
            tok = opt_strtok_r(NULL, ",", &save);
        }
    }

    if (ssh_nodes_csv && *ssh_nodes_csv) {
        char copy[2048];
        char *tok, *save = NULL;
        opt_str_copy(copy, sizeof(copy), ssh_nodes_csv);
        tok = opt_strtok_r(copy, ",", &save);
        while (tok && report->node_count < OPT_MAX_FLEET_NODES) {
            while (*tok && isspace((unsigned char)*tok)) tok++;
            if (*tok) {
                query_ssh_node(tok, action, fast_mode, dry_run, &report->nodes[report->node_count++]);
            }
            tok = opt_strtok_r(NULL, ",", &save);
        }
    }

#if OPT_TIER_WIN32
    if (wsa_ok) WSACleanup();
#endif

    {
        int i;
        for (i = 0; i < report->node_count; i++) {
            const OptFleetNodeResult *n = &report->nodes[i];
            if (n->reachable) {
                report->reachable_count++;
                score_sum += n->health_score;
                if (n->health_score < report->min_health_score) report->min_health_score = n->health_score;
                report->total_critical += n->critical_count;
                report->total_warning += n->warning_count;
                report->total_fixed += n->fixed_count;
            }
        }
        if (report->reachable_count > 0) {
            report->avg_health_score = score_sum / report->reachable_count;
        } else {
            report->avg_health_score = 0;
            report->min_health_score = 0;
        }
    }

    report->total_duration_ms = opt_now_ms() - t0;
    return report->node_count > 0;
#endif
}

void opt_fleet_format_json(const OptFleetReport *r, OptBuf *out)
{
    int i;
    opt_buf_appendf(out,
        "{\"nodeCount\":%d,\"reachableCount\":%d,\"avgHealthScore\":%d,\"minHealthScore\":%d,\"totalCritical\":%d,\"totalWarning\":%d,\"totalFixed\":%d,\"durationMs\":%llu,\"nodes\":[",
        r->node_count, r->reachable_count, r->avg_health_score, r->min_health_score,
        r->total_critical, r->total_warning, r->total_fixed, (unsigned long long)r->total_duration_ms);
    for (i = 0; i < r->node_count; i++) {
        const OptFleetNodeResult *n = &r->nodes[i];
        if (i > 0) opt_buf_append_str(out, ",");
        opt_buf_append_str(out, "{\"target\":"); opt_buf_append_json_str(out, n->target);
        opt_buf_append_str(out, ",\"transport\":"); opt_buf_append_json_str(out, n->transport);
        opt_buf_appendf(out, ",\"reachable\":%s,\"httpStatus\":%d,\"healthScore\":%d,\"criticalCount\":%d,\"warningCount\":%d,\"fixedCount\":%d,\"latencyMs\":%llu",
            n->reachable ? "true" : "false", n->http_status, n->health_score,
            n->critical_count, n->warning_count, n->fixed_count, (unsigned long long)n->latency_ms);
        opt_buf_append_str(out, ",\"platform\":"); opt_buf_append_json_str(out, n->platform);
        opt_buf_append_str(out, ",\"hostname\":"); opt_buf_append_json_str(out, n->hostname);
        opt_buf_append_str(out, ",\"error\":"); opt_buf_append_json_str(out, n->error);
        opt_buf_append_str(out, "}");
    }
    opt_buf_append_str(out, "]}");
}

void opt_fleet_format_markdown(const OptFleetReport *r, OptBuf *out)
{
    int i;
    opt_buf_append_str(out, "# Optimizer Universal Fleet Report\n\n");
    opt_buf_appendf(out, "- **Nodes:** %d/%d reachable\n", r->reachable_count, r->node_count);
    opt_buf_appendf(out, "- **Fleet Health:** avg %d/100 (min %d/100)\n", r->avg_health_score, r->min_health_score);
    opt_buf_appendf(out, "- **Totals:** %d critical, %d warning, %d fixed (%llu ms)\n\n",
        r->total_critical, r->total_warning, r->total_fixed, (unsigned long long)r->total_duration_ms);
    opt_buf_append_str(out, "| Target | Transport | Platform | Hostname | Score | Crit | Warn | Latency (ms) | Status |\n");
    opt_buf_append_str(out, "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |\n");
    for (i = 0; i < r->node_count; i++) {
        const OptFleetNodeResult *n = &r->nodes[i];
        opt_buf_appendf(out, "| %s | %s | %s | %s | %d | %d | %d | %llu | %s |\n",
            n->target, n->transport,
            n->platform[0] ? n->platform : "-",
            n->hostname[0] ? n->hostname : "-",
            n->health_score, n->critical_count, n->warning_count,
            (unsigned long long)n->latency_ms,
            n->reachable ? "OK" : (n->error[0] ? n->error : "UNREACHABLE"));
    }
}

int opt_cmd_fleet(const OptPlatformInfo *info, int argc, char **argv, const char *nodes_csv, const char *ssh_csv, const char *auth_token, int fast_mode, int dry_run, int as_json)
{
    const char *action = (argc > 0 && argv[0]) ? argv[0] : "scan";
    OptFleetReport report;
    char *storage;
    OptBuf b;
    (void)info;

    if ((!nodes_csv || !*nodes_csv) && (!ssh_csv || !*ssh_csv)) {
        fprintf(stderr, "Usage: optimizer-uni fleet <scan|autofix|info> --nodes=http://host1:8787,http://host2:8787 [--ssh=user@host] [--token=<secret>] [--fast] [--dry-run] [--json]\n");
        return 1;
    }

    if (!opt_fleet_scan_targets(nodes_csv, ssh_csv, action, auth_token, fast_mode, dry_run, &report)) {
        fprintf(stderr, "Fleet orchestration unavailable (or no valid targets provided).\n");
        return 1;
    }

    storage = (char *)malloc(65536);
    if (!storage) return 1;
    opt_buf_init(&b, storage, 65536);
    if (as_json) {
        opt_fleet_format_json(&report, &b);
        puts(b.data);
    } else {
        opt_fleet_format_markdown(&report, &b);
        fputs(b.data, stdout);
    }
    free(storage);
    return (report.reachable_count == 0 || report.total_critical > 0) ? 2 : 0;
}
