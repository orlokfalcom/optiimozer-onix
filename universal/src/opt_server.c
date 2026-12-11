#include "opt_types.h"

#if OPT_TIER_BARE

int opt_run_server(const OptPlatformInfo *info, const char *bind_host, int port)
{
    return opt_run_server_ex(info, bind_host, port, NULL, 0);
}

int opt_run_server_ex(const OptPlatformInfo *info, const char *bind_host, int port, const char *auth_token, int require_auth)
{
    (void)info;
    (void)bind_host;
    (void)port;
    (void)auth_token;
    (void)require_auth;
    fprintf(stderr, "HTTP Web Dashboard server requires native socket support (disabled in OPT_BARE_C99 mode).\n");
    return 1;
}

#else

#if OPT_TIER_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
typedef SOCKET OptSocket;
#define OPT_INVALID_SOCK INVALID_SOCKET
#define opt_close_sock(s) closesocket(s)
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int OptSocket;
#define OPT_INVALID_SOCK (-1)
#define opt_close_sock(s) close(s)
#endif

static int send_all(OptSocket s, const char *data, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        int chunk = (int)((len - sent) > 32768 ? 32768 : (len - sent));
        int n = send(s, data + sent, chunk, 0);
        if (n <= 0) return 0;
        sent += (size_t)n;
    }
    return 1;
}

static void send_http(OptSocket s, int status, const char *status_text, const char *content_type, const char *body, size_t body_len)
{
    char header[768];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lu\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'\r\n"
        "Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        status, status_text, content_type, (unsigned long)body_len);
    if (hlen > 0) send_all(s, header, (size_t)hlen);
    if (body && body_len > 0) send_all(s, body, body_len);
}

/* Lightweight per-IP sliding window rate limiter (60 API reqs / 10s per IP) */
typedef struct {
    uint32_t ip_addr;
    uint64_t window_start_ms;
    int count;
} RateBucket;

static RateBucket g_rate_buckets[32];
#if OPT_TIER_WIN32
static CRITICAL_SECTION g_rate_lock;
static LONG g_active_workers = 0;
#else
static pthread_mutex_t g_rate_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_active_workers = 0;
#endif

static int check_rate_limit(uint32_t client_ip)
{
    uint64_t now = opt_now_ms();
    int i, empty = -1, oldest = 0, allowed = 1;
#if OPT_TIER_WIN32
    EnterCriticalSection(&g_rate_lock);
#else
    pthread_mutex_lock(&g_rate_lock);
#endif
    for (i = 0; i < 32; i++) {
        if (g_rate_buckets[i].ip_addr == client_ip && g_rate_buckets[i].window_start_ms != 0) {
            if (now - g_rate_buckets[i].window_start_ms >= 10000ULL) {
                g_rate_buckets[i].window_start_ms = now;
                g_rate_buckets[i].count = 1;
                allowed = 1;
                goto done;
            }
            if (g_rate_buckets[i].count >= 60) {
                allowed = 0;
                goto done;
            }
            g_rate_buckets[i].count++;
            allowed = 1;
            goto done;
        }
        if (g_rate_buckets[i].window_start_ms == 0 && empty < 0) empty = i;
        if (g_rate_buckets[i].window_start_ms < g_rate_buckets[oldest].window_start_ms) oldest = i;
    }
    i = (empty >= 0) ? empty : oldest;
    g_rate_buckets[i].ip_addr = client_ip;
    g_rate_buckets[i].window_start_ms = now;
    g_rate_buckets[i].count = 1;
done:
#if OPT_TIER_WIN32
    LeaveCriticalSection(&g_rate_lock);
#else
    pthread_mutex_unlock(&g_rate_lock);
#endif
    return allowed;
}

/* XSS-safe Dashboard UI: uses createElement + textContent exclusively (zero innerHTML) */
static const char g_dashboard_html[] =
"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
"<title>Optimizer Universal Dashboard</title>"
"<style>"
"body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#141418;color:#f2f2f7;margin:0;padding:24px}"
".wrap{max-width:1040px;margin:0 auto}.card{background:#1f1f26;border:1px solid #32323e;border-radius:10px;padding:18px;margin-bottom:16px}"
".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}"
".stat{background:#252530;border-radius:8px;padding:14px}.stat small{color:#a0a0b4;display:block}.stat strong{font-size:22px;color:#b888ff}"
"button{background:#8b5cf6;color:#fff;border:0;border-radius:6px;padding:9px 14px;cursor:pointer;margin:0 8px 8px 0;font-weight:600}"
"button.sec{background:#2e2e3b}button:hover{filter:brightness(1.1)}"
"input{background:#121218;color:#f2f2f7;border:1px solid #3c3c4c;border-radius:6px;padding:8px 10px;width:280px;margin-right:8px}"
".row{padding:10px;border-bottom:1px solid #2e2e3b}.row:last-child{border-bottom:0}"
".pill{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:700;margin-right:8px}"
".Critical{background:#5a1d24;color:#ff99a4}.Warning{background:#554016;color:#fce100}.Info{background:#24345a;color:#99c2ff}.Fixed{background:#164a22;color:#6ccb5f}"
"</style></head><body><div class=\"wrap\">"
"<h1>Optimizer Universal Dashboard</h1>"
"<div class=\"grid\">"
"<div class=\"stat\"><small>Platform</small><strong id=\"s-plat\">...</strong></div>"
"<div class=\"stat\"><small>Health Score</small><strong id=\"s-score\">-</strong></div>"
"<div class=\"stat\"><small>Active Faults</small><strong id=\"s-faults\">0</strong></div>"
"<div class=\"stat\"><small>Scan Time</small><strong id=\"s-ms\">-</strong></div>"
"<div class=\"stat\"><small>Hardware</small><strong id=\"s-hw\">-</strong></div>"
"</div>"
"<div class=\"card\">"
"<div style=\"margin-bottom:10px\"><input id=\"tok\" type=\"password\" placeholder=\"Optional Auth Token (if --auth enabled)\"></div>"
"<button id=\"b-scan\">Scan System</button>"
"<button id=\"b-fast\" class=\"sec\">Fast Scan</button>"
"<button id=\"b-dry\" class=\"sec\">Simulate Auto-Fix</button>"
"<button id=\"b-fix\">Auto-Fix Safe</button>"
"<button id=\"b-dns\" class=\"sec\">Flush DNS</button>"
"<button id=\"b-rb\" class=\"sec\">Rollback Checkpoints</button>"
"<div id=\"status\" style=\"margin-top:8px;color:#a0a0b4\">Ready.</div>"
"</div>"
"<div class=\"card\"><h3>Findings</h3><div id=\"findings\"></div></div>"
"<div class=\"card\"><h3>Probe Telemetry</h3><div id=\"probes\"></div></div>"
"<div class=\"card\"><h3>Multi-Node Fleet Orchestrator</h3>"
"<div style=\"margin-bottom:10px\"><input id=\"fnodes\" style=\"width:440px\" placeholder=\"http://127.0.0.1:8787,http://10.0.0.2:8787\">"
"<button id=\"b-fscan\" class=\"sec\">Scan Fleet</button><button id=\"b-ffix\" class=\"sec\">Simulate Fleet Fix</button></div>"
"<div id=\"fleet\"></div></div>"
"<div class=\"card\"><h3>Rollback Checkpoints</h3><div id=\"rollbacks\"></div></div>"
"</div><script>"
"function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}"
"function hdrs(isPost,extra){const h=Object.assign({},extra||{});if(isPost)h['X-Optimizer-Request']='1';const t=document.getElementById('tok').value.trim();if(t)h['Authorization']='Bearer '+t;return h;}"
"function renderReport(r){"
"document.getElementById('s-plat').textContent=r.platform;"
"document.getElementById('s-score').textContent=r.healthScore+'/100';"
"document.getElementById('s-faults').textContent=String(r.criticalCount+r.warningCount+r.infoCount);"
"document.getElementById('s-ms').textContent=r.scanDurationMs+' ms';"
"const fl=document.getElementById('findings');fl.replaceChildren();"
"if(!r.findings||r.findings.length===0){fl.appendChild(el('div','row','No faults detected.'));}"
"else{r.findings.forEach(f=>{const row=el('div','row');row.appendChild(el('span','pill '+(f.status==='Fixed'?'Fixed':f.severity),f.status==='Fixed'?'FIXED':f.severity));"
"row.appendChild(el('strong','',f.title+' ['+f.ruleId+']'));"
"row.appendChild(el('div','',f.rootCause+(f.fixResult?' -> '+f.fixResult:'')));fl.appendChild(row);});}"
"const pl=document.getElementById('probes');pl.replaceChildren();"
"(r.probes||[]).forEach(p=>{pl.appendChild(el('div','row',p.name+' — '+(p.skipped?('Skipped: '+p.skipReason):(p.durationMs+' ms ('+p.findings+' finding(s))'))));});"
"}"
"function renderFleet(f){const box=document.getElementById('fleet');box.replaceChildren();"
"box.appendChild(el('div','row','Fleet Health: avg '+f.avgHealthScore+'/100 (min '+f.minHealthScore+') — '+f.reachableCount+'/'+f.nodeCount+' reachable ('+f.durationMs+' ms)'));"
"(f.nodes||[]).forEach(n=>{box.appendChild(el('div','row',n.target+' ['+(n.platform||'?')+'] — '+(n.reachable?('Score '+n.healthScore+'/100, '+n.criticalCount+' crit, '+n.latencyMs+' ms'):('OFFLINE: '+n.error))));});}"
"async function api(url,method,extra){document.getElementById('status').textContent='Running '+url+'...';"
"const res=await fetch(url,{method:method||'GET',headers:hdrs(method==='POST',extra)});const j=await res.json();"
"if(j.healthScore!==undefined)renderReport(j);"
"if(j.nodes!==undefined)renderFleet(j);"
"if(j.cpuCores!==undefined)document.getElementById('s-hw').textContent=j.cpuCores+'C / '+j.ramTotalMb+'MB';"
"if(j.checkpoints){const rl=document.getElementById('rollbacks');rl.replaceChildren();"
"if(j.checkpoints.length===0)rl.appendChild(el('div','row','No rollback checkpoints.'));"
"else j.checkpoints.forEach(c=>rl.appendChild(el('div','row',c.id+' -> '+c.target)));}"
"document.getElementById('status').textContent='Completed '+url+' ('+res.status+')';}"
"document.getElementById('b-scan').onclick=()=>api('/api/diagnose','GET');"
"document.getElementById('b-fast').onclick=()=>api('/api/diagnose?fast=1','GET');"
"document.getElementById('b-dry').onclick=()=>api('/api/autofix?dry=1','POST');"
"document.getElementById('b-fix').onclick=()=>api('/api/autofix','POST');"
"document.getElementById('b-dns').onclick=()=>api('/api/dns/flush','POST');"
"document.getElementById('b-rb').onclick=()=>api('/api/rollback','GET');"
"document.getElementById('b-fscan').onclick=()=>api('/api/fleet/scan','POST',{'X-Optimizer-Nodes':document.getElementById('fnodes').value.trim()});"
"document.getElementById('b-ffix').onclick=()=>api('/api/fleet/scan?action=autofix&dry=1','POST',{'X-Optimizer-Nodes':document.getElementById('fnodes').value.trim()});"
"api('/api/hardware','GET');api('/api/diagnose?fast=1','GET');api('/api/rollback','GET');"
"</script></body></html>";

static int has_csrf_header(const char *req)
{
    return opt_str_istr(req, "\r\nX-Optimizer-Request: 1") != NULL
        || opt_str_istr(req, "\nX-Optimizer-Request: 1") != NULL;
}

static int verify_auth_token(const char *req, const char *expected_token)
{
    const char *p;
    char supplied[128] = {0};
    size_t i = 0;

    if (!expected_token || !*expected_token) return 1;

    p = opt_str_istr(req, "\nAuthorization: Bearer ");
    if (p) {
        p += strlen("\nAuthorization: Bearer ");
    } else {
        p = opt_str_istr(req, "\nX-Optimizer-Token: ");
        if (!p) return 0;
        p += strlen("\nX-Optimizer-Token: ");
    }

    while (*p && *p != '\r' && *p != '\n' && i + 1 < sizeof(supplied)) {
        supplied[i++] = *p++;
    }
    supplied[i] = '\0';
    return opt_const_time_eq(supplied, expected_token);
}

static void extract_header_value(const char *req, const char *header_prefix, char *out, size_t cap)
{
    const char *p;
    size_t i = 0;
    if (!out || cap == 0) return;
    out[0] = '\0';
    p = opt_str_istr(req, header_prefix);
    if (!p) return;
    p += strlen(header_prefix);
    while (*p == ' ' || *p == '\t') p++;
    while (*p && *p != '\r' && *p != '\n' && i + 1 < cap) {
        out[i++] = *p++;
    }
    out[i] = '\0';
}

static void handle_client(OptSocket client, uint32_t client_ip, const OptPlatformInfo *info, const char *auth_token)
{
    char req[4096];
    int n;
    char method[16] = {0}, path[256] = {0};

#if OPT_TIER_WIN32
    DWORD tv = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif

    /* Loop recv until full HTTP header block (\r\n\r\n) arrives or buffer fills */
    {
        int total_read = 0;
        while (total_read < (int)(sizeof(req) - 1)) {
            n = recv(client, req + total_read, (int)(sizeof(req) - 1) - total_read, 0);
            if (n <= 0) break;
            total_read += n;
            req[total_read] = '\0';
            if (strstr(req, "\r\n\r\n") != NULL || strstr(req, "\n\n") != NULL) break;
        }
        if (total_read <= 0) return;
        req[total_read] = '\0';
    }

    if (sscanf(req, "%15s %255s", method, path) != 2) {
        send_http(client, 400, "Bad Request", "application/json", "{\"error\":\"Bad request\"}", 23);
        return;
    }

    if (strcmp(method, "GET") == 0 && (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        send_http(client, 200, "OK", "text/html; charset=utf-8", g_dashboard_html, sizeof(g_dashboard_html) - 1);
        return;
    }

    /* Unauthenticated minimal liveness probe for container/systemd healthchecks */
    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/health") == 0) {
        char hb[160];
        OptBuf b;
        opt_buf_init(&b, hb, sizeof(hb));
        opt_buf_append_str(&b, "{\"status\":\"ok\",\"version\":");
        opt_buf_append_json_str(&b, OPT_VERSION);
        opt_buf_append_str(&b, "}");
        send_http(client, 200, "OK", "application/json", b.data, b.len);
        return;
    }

    /* Per-IP sliding-window rate limiter for all /api/* routes */
    if (strncmp(path, "/api/", 5) == 0 && !check_rate_limit(client_ip)) {
        send_http(client, 429, "Too Many Requests", "application/json", "{\"error\":\"Rate limit exceeded (60 req/10s)\"}", 43);
        return;
    }

    /* Enforce optional/ephemeral bearer token on all protected /api/* routes */
    if (strncmp(path, "/api/", 5) == 0 && auth_token && *auth_token) {
        if (!verify_auth_token(req, auth_token)) {
            send_http(client, 401, "Unauthorized", "application/json", "{\"error\":\"Valid Bearer or X-Optimizer-Token required\"}", 54);
            return;
        }
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/metrics") == 0) {
        OptScanOptions opts = { 1, 0, 4 };
        OptDiagReport report;
        OptHardwareInfo hw;
        char *pbuf = (char *)malloc(32768);
        if (!pbuf) { send_http(client, 500, "Internal Server Error", "text/plain", "OOM", 3); return; }
        opt_detect_hardware(info, &hw);
        opt_diag_scan(info, &opts, &report);
        {
            OptBuf b;
            opt_buf_init(&b, pbuf, 32768);
            opt_diag_format_prometheus(info, &hw, &report, &b);
            send_http(client, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", b.data, b.len);
        }
        free(pbuf);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/info") == 0) {
        char storage[2048];
        OptBuf b;
        opt_buf_init(&b, storage, sizeof(storage));
        opt_buf_append_str(&b, "{\"version\":"); opt_buf_append_json_str(&b, OPT_VERSION);
        opt_buf_append_str(&b, ",\"family\":"); opt_buf_append_json_str(&b, info->family);
        opt_buf_append_str(&b, ",\"osVersion\":"); opt_buf_append_json_str(&b, info->os_version);
        opt_buf_append_str(&b, ",\"arch\":"); opt_buf_append_json_str(&b, info->arch);
        opt_buf_append_str(&b, ",\"hostname\":"); opt_buf_append_json_str(&b, info->hostname);
        opt_buf_append_str(&b, ",\"initSystem\":"); opt_buf_append_json_str(&b, info->init_system);
        opt_buf_append_str(&b, ",\"packageManager\":"); opt_buf_append_json_str(&b, info->pkg_manager);
        opt_buf_append_str(&b, "}");
        send_http(client, 200, "OK", "application/json", b.data, b.len);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/hardware") == 0) {
        OptHardwareInfo hw;
        char storage[512];
        OptBuf b;
        opt_detect_hardware(info, &hw);
        opt_buf_init(&b, storage, sizeof(storage));
        opt_buf_appendf(&b, "{\"cpuCores\":%d,\"ramTotalMb\":%llu,\"ramAvailMb\":%llu,\"diskTotalGb\":%llu,\"diskFreeGb\":%llu,\"processRamMb\":%llu,\"processHandles\":%d}",
            hw.cpu_cores, (unsigned long long)hw.ram_total_mb, (unsigned long long)hw.ram_avail_mb,
            (unsigned long long)hw.disk_total_gb, (unsigned long long)hw.disk_free_gb,
            (unsigned long long)hw.proc_ram_mb, hw.proc_handles);
        send_http(client, 200, "OK", "application/json", b.data, b.len);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/capabilities") == 0) {
        char storage[1024];
        OptBuf b;
        opt_buf_init(&b, storage, sizeof(storage));
        opt_buf_append_str(&b, "{\"family\":"); opt_buf_append_json_str(&b, info->family);
        opt_buf_appendf(&b, ",\"mask\":%llu}", (unsigned long long)info->capabilities);
        send_http(client, 200, "OK", "application/json", b.data, b.len);
        return;
    }

    if (strcmp(method, "GET") == 0 && strncmp(path, "/api/essentials", 15) == 0) {
        char *ebuf = (char *)malloc(32768);
        const char *os_param = strstr(path, "os=");
        char target_os[32] = {0};
        if (!ebuf) { send_http(client, 500, "Internal Server Error", "application/json", "{\"error\":\"OOM\"}", 15); return; }
        if (os_param) {
            size_t k = 0;
            os_param += 3;
            while (*os_param && *os_param != '&' && k + 1 < sizeof(target_os)) target_os[k++] = *os_param++;
            target_os[k] = '\0';
        }
        {
            OptBuf b;
            opt_buf_init(&b, ebuf, 32768);
            opt_essentials_format(info, target_os[0] ? target_os : NULL, 1, &b);
            send_http(client, 200, "OK", "application/json", b.data, b.len);
        }
        free(ebuf);
        return;
    }

    if (strcmp(method, "GET") == 0 && strncmp(path, "/api/diagnose", 13) == 0) {
        OptScanOptions opts = { strstr(path, "fast=1") != NULL ? 1 : 0, 0, 4 };
        OptDiagReport report;
        char *jbuf = (char *)malloc(65536);
        if (!jbuf) { send_http(client, 500, "Internal Server Error", "application/json", "{\"error\":\"OOM\"}", 15); return; }
        opt_diag_scan(info, &opts, &report);
        {
            OptBuf b;
            opt_buf_init(&b, jbuf, 65536);
            opt_diag_format_json(info, &report, &b);
            send_http(client, 200, "OK", "application/json", b.data, b.len);
        }
        free(jbuf);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/rollback") == 0) {
        char storage[8192];
        OptBuf b;
        opt_buf_init(&b, storage, sizeof(storage));
        opt_rollback_list(info, &b, 1);
        send_http(client, 200, "OK", "application/json", b.data, b.len);
        return;
    }

    /* Mutating endpoints require POST + X-Optimizer-Request: 1 (CSRF protection) */
    if (strncmp(path, "/api/autofix", 12) == 0) {
        int dry = strstr(path, "dry=1") != NULL ? 1 : 0;
        if (strcmp(method, "POST") != 0) {
            send_http(client, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}", 25);
            return;
        }
        if (!has_csrf_header(req)) {
            send_http(client, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}", 49);
            return;
        }
        {
            OptScanOptions opts = { 0, dry, 4 };
            OptDiagReport report;
            char *jbuf = (char *)malloc(65536);
            if (!jbuf) { send_http(client, 500, "Internal Server Error", "application/json", "{\"error\":\"OOM\"}", 15); return; }
            opt_diag_scan(info, &opts, &report);
            opt_diag_autofix(info, &report, dry);
            {
                OptBuf b;
                opt_buf_init(&b, jbuf, 65536);
                opt_diag_format_json(info, &report, &b);
                send_http(client, 200, "OK", "application/json", b.data, b.len);
            }
            free(jbuf);
            return;
        }
    }

    if (strncmp(path, "/api/repair/definitive", 22) == 0) {
        int dry = strstr(path, "dry=1") != NULL ? 1 : 0;
        int fast = strstr(path, "fast=1") != NULL ? 1 : 0;
        OptDiagReport after;
        OptDiagDiff diff;
        int before_score = 100, repaired;
        char *jbuf;
        if (strcmp(method, "POST") != 0) {
            send_http(client, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}", 25);
            return;
        }
        if (!has_csrf_header(req)) {
            send_http(client, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}", 49);
            return;
        }
        repaired = opt_diag_definitive_repair(info, &after, 1, dry, fast, &diff, &before_score);
        jbuf = (char *)malloc(65536);
        if (!jbuf) { send_http(client, 500, "Internal Server Error", "application/json", "{\"error\":\"OOM\"}", 15); return; }
        {
            OptBuf b;
            opt_buf_init(&b, jbuf, 65536);
            opt_buf_appendf(&b, "{\"dryRun\":%s,\"beforeScore\":%d,\"afterScore\":%d,\"scoreDelta\":%d,\"repairedCount\":%d,\"verifiedResolved\":%d,\"report\":",
                dry ? "true" : "false", before_score, after.health_score, after.health_score - before_score, repaired, diff.resolved_count);
            opt_diag_format_json(info, &after, &b);
            opt_buf_append_str(&b, "}");
            send_http(client, 200, "OK", "application/json", b.data, b.len);
        }
        free(jbuf);
        return;
    }

    if (strcmp(path, "/api/dns/flush") == 0) {
        if (strcmp(method, "POST") != 0) {
            send_http(client, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}", 25);
            return;
        }
        if (!has_csrf_header(req)) {
            send_http(client, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}", 49);
            return;
        }
        {
            int ok = opt_flush_dns_cache(info);
            const char *body = ok ? "{\"action\":\"flush\",\"ok\":true}" : "{\"action\":\"flush\",\"ok\":false}";
            send_http(client, 200, "OK", "application/json", body, strlen(body));
            return;
        }
    }

    if (strcmp(path, "/api/rollback") == 0) {
        if (strcmp(method, "POST") != 0) {
            send_http(client, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}", 25);
            return;
        }
        if (!has_csrf_header(req)) {
            send_http(client, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}", 49);
            return;
        }
        {
            char msg[256], jbuf[512];
            OptBuf b;
            int ok = opt_rollback_restore_last(info, msg, sizeof(msg));
            opt_buf_init(&b, jbuf, sizeof(jbuf));
            opt_buf_appendf(&b, "{\"ok\":%s,\"message\":", ok ? "true" : "false");
            opt_buf_append_json_str(&b, msg);
            opt_buf_append_str(&b, "}");
            send_http(client, 200, "OK", "application/json", b.data, b.len);
            return;
        }
    }

    if (strncmp(path, "/api/fleet/scan", 15) == 0) {
        char nodes_hdr[1024];
        OptFleetReport frep;
        char *jbuf;
        const char *action = strstr(path, "action=autofix") ? "autofix" : "scan";
        int dry = strstr(path, "dry=1") != NULL ? 1 : 0;
        if (strcmp(method, "POST") != 0) {
            send_http(client, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}", 25);
            return;
        }
        if (!has_csrf_header(req)) {
            send_http(client, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}", 49);
            return;
        }
        extract_header_value(req, "\nX-Optimizer-Nodes:", nodes_hdr, sizeof(nodes_hdr));
        if (!nodes_hdr[0]) {
            send_http(client, 400, "Bad Request", "application/json", "{\"error\":\"Missing X-Optimizer-Nodes header\"}", 44);
            return;
        }
        opt_fleet_scan_targets(nodes_hdr, NULL, action, auth_token, 1, dry, &frep);
        jbuf = (char *)malloc(32768);
        if (!jbuf) { send_http(client, 500, "Internal Server Error", "application/json", "{\"error\":\"OOM\"}", 15); return; }
        {
            OptBuf b;
            opt_buf_init(&b, jbuf, 32768);
            opt_fleet_format_json(&frep, &b);
            send_http(client, 200, "OK", "application/json", b.data, b.len);
        }
        free(jbuf);
        return;
    }

    send_http(client, 404, "Not Found", "application/json", "{\"error\":\"Not found\"}", 21);
}

typedef struct {
    OptSocket client;
    uint32_t client_ip;
    const OptPlatformInfo *info;
    char auth_token[64];
} ServerClientCtx;

#if OPT_TIER_WIN32
static DWORD WINAPI server_client_thread(LPVOID param)
{
    ServerClientCtx *ctx = (ServerClientCtx *)param;
    handle_client(ctx->client, ctx->client_ip, ctx->info, ctx->auth_token[0] ? ctx->auth_token : NULL);
    opt_close_sock(ctx->client);
    free(ctx);
    InterlockedDecrement(&g_active_workers);
    return 0;
}
#else
static void *server_client_thread(void *param)
{
    ServerClientCtx *ctx = (ServerClientCtx *)param;
    handle_client(ctx->client, ctx->client_ip, ctx->info, ctx->auth_token[0] ? ctx->auth_token : NULL);
    opt_close_sock(ctx->client);
    free(ctx);
    pthread_mutex_lock(&g_rate_lock);
    if (g_active_workers > 0) g_active_workers--;
    pthread_mutex_unlock(&g_rate_lock);
    return NULL;
}
#endif

int opt_run_server(const OptPlatformInfo *info, const char *bind_host, int port)
{
    return opt_run_server_ex(info, bind_host, port, NULL, 0);
}

int opt_run_server_ex(const OptPlatformInfo *info, const char *bind_host, int port, const char *auth_token, int require_auth)
{
    OptSocket srv;
    struct sockaddr_in addr;
    int reuse = 1;
    int is_all_ifaces = (bind_host && strcmp(bind_host, "0.0.0.0") == 0);
    char active_token[64] = {0};

#if OPT_TIER_WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }
    InitializeCriticalSection(&g_rate_lock);
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    if (auth_token && *auth_token) {
        opt_str_copy(active_token, sizeof(active_token), auth_token);
    } else if (require_auth || is_all_ifaces) {
        opt_generate_ephemeral_token(active_token, sizeof(active_token));
    }

    srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == OPT_INVALID_SOCK) {
        fprintf(stderr, "Failed to create TCP socket.\n");
#if OPT_TIER_WIN32
        WSACleanup();
#endif
        return 1;
    }

    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)(port > 0 ? port : 8787));
    if (is_all_ifaces) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (bind_host && *bind_host) {
        if (inet_pton(AF_INET, bind_host, &addr.sin_addr) != 1) addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        fprintf(stderr, "Failed to bind/listen on %s:%d\n", bind_host ? bind_host : "127.0.0.1", port);
        opt_close_sock(srv);
#if OPT_TIER_WIN32
        WSACleanup();
#endif
        return 1;
    }

    printf("Optimizer Universal Web Dashboard listening on http://%s:%d\n", bind_host ? bind_host : "127.0.0.1", port);
    if (active_token[0]) {
        printf("API Ephemeral Auth Token: %s\n", active_token);
        printf("Pass 'Authorization: Bearer %s' or 'X-Optimizer-Token: %s' on /api/* requests.\n", active_token, active_token);
    }
    fflush(stdout);

    for (;;) {
        struct sockaddr_in caddr;
#if OPT_TIER_WIN32
        int clen = (int)sizeof(caddr);
#else
        socklen_t clen = (socklen_t)sizeof(caddr);
#endif
        OptSocket client;
        memset(&caddr, 0, sizeof(caddr));
        client = accept(srv, (struct sockaddr *)&caddr, &clen);
        if (client == OPT_INVALID_SOCK) continue;

        /* Handle requests on bounded detached worker threads so self-fleet & concurrent API calls never deadlock */
        {
            ServerClientCtx *ctx = (ServerClientCtx *)malloc(sizeof(ServerClientCtx));
            int can_spawn = 0;
            if (ctx) {
                ctx->client = client;
                ctx->client_ip = (uint32_t)caddr.sin_addr.s_addr;
                ctx->info = info;
                opt_str_copy(ctx->auth_token, sizeof(ctx->auth_token), active_token);
#if OPT_TIER_WIN32
                if (InterlockedIncrement(&g_active_workers) <= 16) {
                    HANDLE h = CreateThread(NULL, 0, server_client_thread, ctx, 0, NULL);
                    if (h) { CloseHandle(h); can_spawn = 1; }
                    else { InterlockedDecrement(&g_active_workers); }
                } else {
                    InterlockedDecrement(&g_active_workers);
                }
#else
                pthread_mutex_lock(&g_rate_lock);
                if (g_active_workers < 16) { g_active_workers++; can_spawn = 1; }
                pthread_mutex_unlock(&g_rate_lock);
                if (can_spawn) {
                    pthread_t tid;
                    if (pthread_create(&tid, NULL, server_client_thread, ctx) == 0) {
                        pthread_detach(tid);
                    } else {
                        can_spawn = 0;
                        pthread_mutex_lock(&g_rate_lock);
                        if (g_active_workers > 0) g_active_workers--;
                        pthread_mutex_unlock(&g_rate_lock);
                    }
                }
#endif
                if (!can_spawn) free(ctx);
            }
            if (!can_spawn) {
                handle_client(client, (uint32_t)caddr.sin_addr.s_addr, info, active_token[0] ? active_token : NULL);
                opt_close_sock(client);
            }
        }
    }
}
#endif
