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

#if defined(OPT_OS_WINDOWS)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET opt_sock_t;
  #define OPT_INVALID_SOCK INVALID_SOCKET
  #define opt_close_sock closesocket
#elif defined(OPT_OS_POSIX)
  #include <unistd.h>
  #include <signal.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  typedef int opt_sock_t;
  #define OPT_INVALID_SOCK (-1)
  #define opt_close_sock close
#endif

static const char *EMBEDDED_DASHBOARD_HTML =
"<!doctype html><html lang='en'><head><meta charset='utf-8'/>"
"<meta name='viewport' content='width=device-width,initial-scale=1'/>"
"<title>Optimizer Universal Dashboard</title>"
"<style>"
":root{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--ok:#3fb950;--warn:#d29922;--crit:#f85149;}"
"body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--text);}"
"header{padding:16px 24px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;}"
"h1{margin:0;font-size:18px;letter-spacing:.3px;} .badge{font-size:12px;padding:4px 10px;border-radius:999px;background:#1f6feb33;color:var(--accent);border:1px solid #1f6feb66;}"
"main{max-width:1100px;margin:20px auto;padding:0 16px;display:grid;gap:16px;}"
".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;}"
".card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px;}"
".card h2{margin:0 0 10px;font-size:14px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;}"
".metric{font-size:28px;font-weight:700;} .sub{font-size:12px;color:var(--muted);margin-top:4px;}"
".actions{display:flex;gap:10px;flex-wrap:wrap;}"
"button{background:#21262d;color:var(--text);border:1px solid var(--border);padding:8px 14px;border-radius:8px;cursor:pointer;font-weight:600;}"
"button.primary{background:var(--accent);color:#0d1117;border-color:var(--accent);}"
"button:hover{filter:brightness(1.12);}"
"table{width:100%;border-collapse:collapse;font-size:13px;} th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--border);}"
".sev-Critical{color:var(--crit);font-weight:700;} .sev-Warning{color:var(--warn);font-weight:700;} .sev-Info{color:var(--accent);}"
"pre{background:#090c10;padding:12px;border-radius:8px;overflow:auto;max-height:260px;font-size:12px;}"
"</style></head><body>"
"<header><h1>Optimizer Universal Core</h1><span id='osBadge' class='badge'>Detecting platform...</span></header>"
"<main>"
"<div class='grid'>"
"<div class='card'><h2>Health Score</h2><div id='score' class='metric'>--</div><div id='scanMeta' class='sub'>Run diagnostics to inspect</div></div>"
"<div class='card'><h2>Hardware</h2><div id='hwCpu' class='metric' style='font-size:16px'>--</div><div id='hwMem' class='sub'>--</div></div>"
"<div class='card'><h2>Storage</h2><div id='hwDisk' class='metric'>--</div><div id='hwHost' class='sub'>--</div></div>"
"<div class='card'><h2>Runtime</h2><div id='initPkg' class='metric' style='font-size:18px'>--</div><div id='capsMeta' class='sub'>--</div></div>"
"</div>"
"<div class='card'><h2>Actions</h2><div class='actions'>"
"<button class='primary' onclick='runDiag(false)'>Run Parallel Diagnostics</button>"
"<button onclick='runDiag(true)'>Dry-Run Auto-Fix</button>"
"<button onclick='flushDns()'>Flush DNS Cache</button>"
"<button onclick='loadHosts()'>Inspect Hosts</button>"
"<button onclick='loadRollbacks()'>Rollbacks</button>"
"</div><div id='actionMsg' class='sub' style='margin-top:10px'></div></div>"
"<div class='card'><h2>Diagnostic Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Evidence</th><th>Status</th></tr></thead><tbody id='findingsBody'><tr><td colspan='5'>Click 'Run Parallel Diagnostics'</td></tr></tbody></table></div>"
"<div class='card'><h2>Raw / Inspector Output</h2><pre id='rawOut'>Ready.</pre></div>"
"</main>"
"<script>"
"async function api(p,post){const r=await fetch(p,post?{method:'POST',headers:{'X-Optimizer-Request':'1'}}:undefined);return r.json();}"
"function td(t,cls){const el=document.createElement('td');if(cls)el.className=cls;el.textContent=t||'';return el;}"
"async function init(){const info=await api('/api/info');const hw=await api('/api/hardware');"
"document.getElementById('osBadge').textContent=info.osName+' ('+info.family+'/'+info.arch+')';"
"document.getElementById('hwCpu').textContent=hw.cpu+' ('+hw.logicalCores+' cores)';"
"document.getElementById('hwMem').textContent='RAM: '+hw.ramAvailableMB+' / '+hw.ramTotalMB+' MB free';"
"document.getElementById('hwDisk').textContent=hw.diskFreeGB+' / '+hw.diskTotalGB+' GB';"
"document.getElementById('hwHost').textContent='Free: '+hw.diskFreePercent.toFixed(1)+'% | Host: '+info.hostname;"
"document.getElementById('initPkg').textContent=info.initSystem+' / '+info.packageManager;"
"document.getElementById('capsMeta').textContent=info.capabilities;}"
"async function runDiag(dry){document.getElementById('actionMsg').textContent='Running parallel probes...';"
"const d=await api(dry?'/api/autofix?dry=1':'/api/diagnose',false);"
"document.getElementById('score').textContent=d.healthScore+'/100';"
"document.getElementById('scanMeta').textContent=d.scanDurationMs+' ms | '+d.parallelWorkers+' workers | '+d.executedProbes+' probes';"
"const tb=document.getElementById('findingsBody');tb.replaceChildren();"
"if(!d.findings.length){const tr=document.createElement('tr');const c=td('No faults detected.');c.colSpan=5;tr.appendChild(c);tb.appendChild(tr);}"
"else{d.findings.forEach(f=>{const tr=document.createElement('tr');"
"tr.appendChild(td(f.severity,'sev-'+f.severity));tr.appendChild(td(f.ruleId));tr.appendChild(td(f.title));tr.appendChild(td(f.evidence));tr.appendChild(td(f.status));tb.appendChild(tr);});}"
"document.getElementById('rawOut').textContent=JSON.stringify(d,null,2);document.getElementById('actionMsg').textContent='Done.';}"
"async function flushDns(){const r=await api('/api/dns/flush',true);document.getElementById('actionMsg').textContent=r.message||r.error;}"
"async function loadHosts(){const r=await api('/api/hosts');document.getElementById('rawOut').textContent=JSON.stringify(r,null,2);}"
"async function loadRollbacks(){const r=await api('/api/rollbacks');document.getElementById('rawOut').textContent=JSON.stringify(r,null,2);}"
"init();runDiag(false);"
"</script></body></html>";

#if defined(OPT_OS_WINDOWS) || defined(OPT_OS_POSIX)
static void send_all(opt_sock_t sock, const char *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > 16384) chunk = 16384;
        int n = (int)send(sock, data + sent, (int)chunk, 0);
        if (n <= 0) break;
        sent += (size_t)n;
    }
}

static void send_http(opt_sock_t client, const char *status, const char *ctype, const char *body, size_t body_len) {
    char header[512];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %llu\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        status, ctype, (unsigned long long)body_len);
    if (hlen > 0 && (size_t)hlen < sizeof(header)) send_all(client, header, (size_t)hlen);
    if (body && body_len > 0) send_all(client, body, body_len);
}

static void set_client_timeouts(opt_sock_t client) {
#if defined(OPT_OS_WINDOWS)
    DWORD timeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof(timeout));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof(timeout));
#else
    struct timeval tv;
    tv.tv_sec = 5; tv.tv_usec = 0;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static int has_csrf_header(const char *req) {
    return (strstr(req, "X-Optimizer-Request: 1") != NULL || strstr(req, "x-optimizer-request: 1") != NULL);
}
#endif

int opt_server_run(const char *bind_host, int port, int max_requests) {
#if defined(OPT_OS_WINDOWS) || defined(OPT_OS_POSIX)
    opt_platform_get(); /* ensure WSAStartup on Windows */
#if defined(OPT_OS_POSIX) && defined(SIGPIPE)
    signal(SIGPIPE, SIG_IGN);
#endif
    if (!bind_host || !bind_host[0]) bind_host = "127.0.0.1";
    if (port <= 0 || port > 65535) port = 8765;

    opt_sock_t srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv == OPT_INVALID_SOCK) {
        fprintf(stderr, "Failed to create TCP socket.\n");
        return 1;
    }

    int optval = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, (const char *)&optval, sizeof(optval));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_host, &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(srv, 16) != 0) {
        fprintf(stderr, "Failed to bind/listen on %s:%d.\n", bind_host, port);
        opt_close_sock(srv);
        return 1;
    }

    printf("Optimizer Universal Web UI & API listening on http://%s:%d\n", bind_host, port);
    fflush(stdout);

    char *resp = (char *)malloc(65536);
    if (!resp) { opt_close_sock(srv); return 1; }

    int handled = 0;
    while (max_requests <= 0 || handled < max_requests) {
        opt_sock_t client = accept(srv, NULL, NULL);
        if (client == OPT_INVALID_SOCK) break;
        handled++;
        set_client_timeouts(client);

        char req[2048];
        int n = (int)recv(client, req, (int)sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            char method[16] = "", path[256] = "";
            sscanf(req, "%15s %255s", method, path);
            int is_post = (strcmp(method, "POST") == 0);

            if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
                send_http(client, "200 OK", "text/html; charset=utf-8", EMBEDDED_DASHBOARD_HTML, strlen(EMBEDDED_DASHBOARD_HTML));
            } else if (strcmp(path, "/api/info") == 0 || strcmp(path, "/api/capabilities") == 0) {
                int len = opt_build_info_json(resp, 65536);
                send_http(client, "200 OK", "application/json", resp, (size_t)len);
            } else if (strcmp(path, "/api/hardware") == 0) {
                int len = opt_build_hardware_json(resp, 65536);
                send_http(client, "200 OK", "application/json", resp, (size_t)len);
            } else if (strcmp(path, "/api/diagnose") == 0 || strncmp(path, "/api/autofix", 12) == 0) {
                int is_autofix = (strncmp(path, "/api/autofix", 12) == 0);
                int dry = (strstr(path, "dry=1") != NULL);
                if (is_autofix && !dry && (!is_post || !has_csrf_header(req))) {
                    const char *err = "{\"error\":\"post_and_csrf_header_required\"}";
                    send_http(client, "405 Method Not Allowed", "application/json", err, strlen(err));
                } else {
                    OptScanOptions opts;
                    opt_diag_default_options(&opts);
                    OptDiagReport *rep = (OptDiagReport *)calloc(1, sizeof(OptDiagReport));
                    if (rep) {
                        opt_diag_scan(&opts, rep);
                        if (is_autofix) opt_diag_autofix(rep, dry, 0);
                        int len = opt_diag_build_json(rep, resp, 65536);
                        send_http(client, "200 OK", "application/json", resp, (size_t)len);
                        free(rep);
                    }
                }
            } else if (strcmp(path, "/api/hosts") == 0) {
                opt_hosts_list(resp, 65536, 1);
                send_http(client, "200 OK", "application/json", resp, strlen(resp));
            } else if (strcmp(path, "/api/rollbacks") == 0) {
                opt_rollback_list(resp, 65536, 1);
                send_http(client, "200 OK", "application/json", resp, strlen(resp));
            } else if (strcmp(path, "/api/dns/flush") == 0) {
                if (!is_post || !has_csrf_header(req)) {
                    const char *err = "{\"error\":\"post_and_csrf_header_required\"}";
                    send_http(client, "405 Method Not Allowed", "application/json", err, strlen(err));
                } else {
                    char msg[256], emsg[384];
                    int ok = opt_flush_dns(msg, sizeof(msg));
                    opt_json_escape(msg, emsg, sizeof(emsg));
                    int len = snprintf(resp, 65536, "{\"ok\":%s,\"message\":\"%s\"}", ok ? "true" : "false", emsg);
                    if (len < 0) len = 0;
                    if (len >= 65536) len = 65535;
                    send_http(client, "200 OK", "application/json", resp, (size_t)len);
                }
            } else {
                const char *nf = "{\"error\":\"not_found\"}";
                send_http(client, "404 Not Found", "application/json", nf, strlen(nf));
            }
        }
        opt_close_sock(client);
    }

    free(resp);
    opt_close_sock(srv);
    return 0;
#else
    (void)bind_host; (void)port; (void)max_requests;
    fprintf(stderr, "Embedded HTTP server requires socket support (unavailable in bare ISO C99 mode).\n");
    return 1;
#endif
}
