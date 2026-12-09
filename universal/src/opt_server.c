#include "opt_types.h"

#if OPT_TIER_BARE

int opt_run_server(const OptPlatformInfo *info, const char *bind_host, int port)
{
    (void)info;
    (void)bind_host;
    (void)port;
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
#include <signal.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
typedef int OptSocket;
#define OPT_INVALID_SOCK (-1)
#define opt_close_sock(s) close(s)
#endif

/* Safe partial-transmission send loop */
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
    char header[512];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %lu\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        status, status_text, content_type, (unsigned long)body_len);
    if (hlen > 0) send_all(s, header, (size_t)hlen);
    if (body && body_len > 0) send_all(s, body, body_len);
}

/* XSS-safe Dashboard UI: uses createElement + textContent exclusively (zero innerHTML) */
static const char g_dashboard_html[] =
"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
"<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
"<title>Optimizer Universal Dashboard</title>"
"<style>"
"body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#141418;color:#f2f2f7;margin:0;padding:24px}"
".wrap{max-width:980px;margin:0 auto}.card{background:#1f1f26;border:1px solid #32323e;border-radius:10px;padding:18px;margin-bottom:16px}"
".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}"
".stat{background:#252530;border-radius:8px;padding:14px}.stat small{color:#a0a0b4;display:block}.stat strong{font-size:24px;color:#b888ff}"
"button{background:#8b5cf6;color:#fff;border:0;border-radius:6px;padding:9px 14px;cursor:pointer;margin-right:8px;font-weight:600}"
"button.sec{background:#2e2e3b}button:hover{filter:brightness(1.1)}"
".row{padding:10px;border-bottom:1px solid #2e2e3b}.row:last-child{border-bottom:0}"
".pill{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:700;margin-right:8px}"
".Critical{background:#5a1d24;color:#ff99a4}.Warning{background:#554016;color:#fce100}.Info{background:#24345a;color:#99c2ff}.Fixed{background:#164a22;color:#6ccb5f}"
"pre{background:#111116;padding:12px;border-radius:6px;overflow:auto;color:#c9d1d9}"
"</style></head><body><div class=\"wrap\">"
"<h1>Optimizer Universal Dashboard</h1>"
"<div class=\"grid\">"
"<div class=\"stat\"><small>Platform</small><strong id=\"s-plat\">...</strong></div>"
"<div class=\"stat\"><small>Health Score</small><strong id=\"s-score\">-</strong></div>"
"<div class=\"stat\"><small>Active Faults</small><strong id=\"s-faults\">0</strong></div>"
"<div class=\"stat\"><small>Scan Time</small><strong id=\"s-ms\">-</strong></div>"
"</div>"
"<div class=\"card\">"
"<button id=\"b-scan\">Scan System</button>"
"<button id=\"b-fast\" class=\"sec\">Fast Scan</button>"
"<button id=\"b-dry\" class=\"sec\">Simulate Auto-Fix</button>"
"<button id=\"b-fix\">Auto-Fix Safe</button>"
"<button id=\"b-dns\" class=\"sec\">Flush DNS</button>"
"<div id=\"status\" style=\"margin-top:10px;color:#a0a0b4\">Ready.</div>"
"</div>"
"<div class=\"card\"><h3>Findings</h3><div id=\"findings\"></div></div>"
"<div class=\"card\"><h3>Probe Telemetry</h3><div id=\"probes\"></div></div>"
"</div><script>"
"const hdr={'X-Optimizer-Request':'1'};"
"function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}"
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
"async function api(url,method){document.getElementById('status').textContent='Running '+url+'...';"
"const res=await fetch(url,{method:method||'GET',headers:method==='POST'?hdr:{}});const j=await res.json();"
"if(j.healthScore!==undefined)renderReport(j);document.getElementById('status').textContent='Completed '+url+' ('+res.status+')';}"
"document.getElementById('b-scan').onclick=()=>api('/api/diagnose','GET');"
"document.getElementById('b-fast').onclick=()=>api('/api/diagnose?fast=1','GET');"
"document.getElementById('b-dry').onclick=()=>api('/api/autofix?dry=1','POST');"
"document.getElementById('b-fix').onclick=()=>api('/api/autofix','POST');"
"document.getElementById('b-dns').onclick=()=>api('/api/dns/flush','POST');"
"api('/api/diagnose?fast=1','GET');"
"</script></body></html>";

static int has_csrf_header(const char *req)
{
    return opt_str_istr(req, "\r\nX-Optimizer-Request: 1") != NULL
        || opt_str_istr(req, "\nX-Optimizer-Request: 1") != NULL;
}

static void handle_client(OptSocket client, const OptPlatformInfo *info)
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

    n = recv(client, req, sizeof(req) - 1, 0);
    if (n <= 0) return;
    req[n] = '\0';

    if (sscanf(req, "%15s %255s", method, path) != 2) {
        send_http(client, 400, "Bad Request", "application/json", "{\"error\":\"Bad request\"}", 23);
        return;
    }

    if (strcmp(method, "GET") == 0 && (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        send_http(client, 200, "OK", "text/html; charset=utf-8", g_dashboard_html, sizeof(g_dashboard_html) - 1);
        return;
    }

    if (strcmp(method, "GET") == 0 && strcmp(path, "/api/info") == 0) {
        char storage[2048];
        OptBuf b;
        opt_buf_init(&b, storage, sizeof(storage));
        opt_buf_append_str(&b, "{\"version\":"); opt_buf_append_json_str(&b, OPT_VERSION);
        opt_buf_append_str(&b, ",\"family\":"); opt_buf_append_json_str(&b, info->family);
        opt_buf_append_str(&b, ",\"osVersion\":"); opt_buf_append_json_str(&b, info->os_version);
        opt_buf_append_str(&b, ",\"hostname\":"); opt_buf_append_json_str(&b, info->hostname);
        opt_buf_append_str(&b, "}");
        send_http(client, 200, "OK", "application/json", b.data, b.len);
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

    send_http(client, 404, "Not Found", "application/json", "{\"error\":\"Not found\"}", 21);
}

int opt_run_server(const OptPlatformInfo *info, const char *bind_host, int port)
{
    OptSocket srv;
    struct sockaddr_in addr;
    int reuse = 1;
#if OPT_TIER_WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed.\n");
        return 1;
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif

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
    if (bind_host && *bind_host && strcmp(bind_host, "0.0.0.0") != 0) {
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
    fflush(stdout);

    for (;;) {
        OptSocket client = accept(srv, NULL, NULL);
        if (client == OPT_INVALID_SOCK) continue;
        handle_client(client, info);
        opt_close_sock(client);
    }

    /* unreachable */
}
#endif
