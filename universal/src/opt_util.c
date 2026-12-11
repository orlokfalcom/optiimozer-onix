#include "opt_types.h"

#if OPT_TIER_WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>
#include <direct.h>
#include <process.h>
#pragma comment(lib, "advapi32.lib")
#elif OPT_TIER_POSIX
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <errno.h>
#endif

static unsigned long g_atomic_seq = 0;

void opt_buf_init(OptBuf *b, char *storage, size_t cap)
{
    if (!b) return;
    b->data = storage;
    b->cap = cap;
    b->len = 0;
    b->truncated = 0;
    if (storage && cap > 0) storage[0] = '\0';
}

void opt_buf_append_str(OptBuf *b, const char *s)
{
    size_t slen, avail;
    if (!b || !b->data || b->cap == 0 || !s) return;
    if (b->len + 1 >= b->cap) {
        b->truncated = 1;
        return;
    }
    slen = strlen(s);
    avail = b->cap - b->len - 1;
    if (slen > avail) {
        slen = avail;
        b->truncated = 1;
    }
    if (slen > 0) {
        memcpy(b->data + b->len, s, slen);
        b->len += slen;
        b->data[b->len] = '\0';
    }
}

void opt_buf_appendf(OptBuf *b, const char *fmt, ...)
{
    va_list ap;
    int written;
    size_t avail;
    if (!b || !b->data || b->cap == 0 || !fmt) return;
    if (b->len + 1 >= b->cap) {
        b->truncated = 1;
        return;
    }
    avail = b->cap - b->len;
    va_start(ap, fmt);
    written = vsnprintf(b->data + b->len, avail, fmt, ap);
    va_end(ap);
    if (written < 0) {
        b->truncated = 1;
        b->data[b->len] = '\0';
        return;
    }
    if ((size_t)written >= avail) {
        b->len = b->cap - 1;
        b->data[b->len] = '\0';
        b->truncated = 1;
    } else {
        b->len += (size_t)written;
    }
}

void opt_json_escape(const char *src, char *dst, size_t dst_cap)
{
    OptBuf b;
    const unsigned char *p;
    if (!dst || dst_cap == 0) return;
    opt_buf_init(&b, dst, dst_cap);
    if (!src) return;
    for (p = (const unsigned char *)src; *p; p++) {
        switch (*p) {
            case '"':  opt_buf_append_str(&b, "\\\""); break;
            case '\\': opt_buf_append_str(&b, "\\\\"); break;
            case '\b': opt_buf_append_str(&b, "\\b"); break;
            case '\f': opt_buf_append_str(&b, "\\f"); break;
            case '\n': opt_buf_append_str(&b, "\\n"); break;
            case '\r': opt_buf_append_str(&b, "\\r"); break;
            case '\t': opt_buf_append_str(&b, "\\t"); break;
            default:
                if (*p < 0x20) {
                    opt_buf_appendf(&b, "\\u%04x", (unsigned int)*p);
                } else {
                    char ch[2];
                    ch[0] = (char)*p;
                    ch[1] = '\0';
                    opt_buf_append_str(&b, ch);
                }
                break;
        }
    }
}

void opt_buf_append_json_str(OptBuf *b, const char *s)
{
    const unsigned char *p;
    opt_buf_append_str(b, "\"");
    if (s) {
        for (p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
                case '"':  opt_buf_append_str(b, "\\\""); break;
                case '\\': opt_buf_append_str(b, "\\\\"); break;
                case '\b': opt_buf_append_str(b, "\\b"); break;
                case '\f': opt_buf_append_str(b, "\\f"); break;
                case '\n': opt_buf_append_str(b, "\\n"); break;
                case '\r': opt_buf_append_str(b, "\\r"); break;
                case '\t': opt_buf_append_str(b, "\\t"); break;
                default:
                    if (*p < 0x20) {
                        opt_buf_appendf(b, "\\u%04x", (unsigned int)*p);
                    } else {
                        char ch[2];
                        ch[0] = (char)*p;
                        ch[1] = '\0';
                        opt_buf_append_str(b, ch);
                    }
                    break;
            }
        }
    }
    opt_buf_append_str(b, "\"");
}

void opt_str_copy(char *dst, size_t dst_cap, const char *src)
{
    size_t n;
    if (!dst || dst_cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) n = dst_cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int opt_str_icmp(const char *a, const char *b)
{
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

const char *opt_str_istr(const char *haystack, const char *needle)
{
    size_t nlen;
    if (!haystack || !needle) return NULL;
    nlen = strlen(needle);
    if (nlen == 0) return haystack;
    for (; *haystack; haystack++) {
        size_t i;
        for (i = 0; i < nlen && haystack[i]; i++) {
            if (tolower((unsigned char)haystack[i]) != tolower((unsigned char)needle[i])) break;
        }
        if (i == nlen) return haystack;
    }
    return NULL;
}

int opt_is_valid_ipv4(const char *s)
{
    int octets = 0;
    const char *p = s;
    if (!s || !*s) return 0;
    while (*p) {
        int val = 0, digits = 0;
        if (octets >= 4) return 0;
        if (*p == '0' && isdigit((unsigned char)p[1])) return 0;
        while (isdigit((unsigned char)*p)) {
            val = val * 10 + (*p - '0');
            if (val > 255) return 0;
            digits++;
            p++;
        }
        if (digits == 0 || digits > 3) return 0;
        octets++;
        if (*p == '.') {
            p++;
            if (!*p) return 0;
        } else if (*p != '\0') {
            return 0;
        }
    }
    return octets == 4;
}

int opt_is_valid_ipv6(const char *s)
{
    int colons = 0, hex_digits = 0, double_colon = 0;
    const char *p = s;
    if (!s || !*s) return 0;
    while (*p) {
        if (*p == ':') {
            colons++;
            if (p[1] == ':') {
                double_colon++;
                if (double_colon > 1) return 0;
            }
        } else if (isxdigit((unsigned char)*p)) {
            hex_digits++;
        } else if (*p == '%' || *p == '.') {
            /* allow zone id / IPv4-mapped suffix safely */
        } else {
            return 0;
        }
        p++;
    }
    return colons >= 2 && colons <= 7 && hex_digits > 0;
}

int opt_is_valid_ip(const char *s)
{
    return opt_is_valid_ipv4(s) || opt_is_valid_ipv6(s);
}

int opt_is_safe_ident(const char *s)
{
    size_t len = 0;
    const char *p = s;
    if (!s || !*s) return 0;
    for (; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.' || c == '@' || c == ':')) return 0;
        if (len >= 128) return 0;
    }
    return len > 0;
}

int opt_is_safe_header_token(const char *s)
{
    size_t len = 0;
    const char *p = s;
    if (!s || !*s) return 0;
    for (; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c >= 0x7F) return 0;
        if (len >= 256) return 0;
    }
    return len > 0;
}

char *opt_strtok_r(char *str, const char *delim, char **saveptr)
{
    char *start;
    char *end;
    if (!delim || !saveptr) return NULL;
    start = str ? str : *saveptr;
    if (!start) return NULL;

    /* Skip leading delimiters */
    while (*start && strchr(delim, *start) != NULL) start++;
    if (*start == '\0') {
        *saveptr = NULL;
        return NULL;
    }

    end = start;
    while (*end && strchr(delim, *end) == NULL) end++;
    if (*end == '\0') {
        *saveptr = NULL;
    } else {
        *end = '\0';
        *saveptr = end + 1;
    }
    return start;
}

int opt_is_safe_path(const char *s)
{
    const char *p = s;
    size_t len = 0;
    if (!s || !*s) return 0;
    for (; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == ';' || c == '&' || c == '|' || c == '`' || c == '$' || c == '>' || c == '<' || c == '"' || c == '\'') return 0;
        if (len >= 512) return 0;
    }
    return len > 0;
}

int opt_is_safe_ssh_target(const char *s)
{
    const char *p = s;
    size_t len = 0;
    int at_count = 0;
    if (!s || !*s || *s == '-') return 0; /* reject SSH option injection like -oProxyCommand=... */
    for (; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (c == '@') {
            at_count++;
            if (at_count > 1 || len == 0 || p[1] == '\0' || p[1] == '-') return 0;
        } else if (!(isalnum(c) || c == '.' || c == '-' || c == '_' || c == ':')) {
            return 0;
        }
        if (len >= 128) return 0;
    }
    return len > 0;
}

int opt_parse_http_url(const char *url, OptParsedUrl *out)
{
    const char *p, *host_start, *host_end, *path_start;
    size_t host_len;
    int port = 80;

    if (!url || !*url || !out) return 0;
    memset(out, 0, sizeof(*out));

    /* Reject control characters, whitespace, or CRLF header injection */
    for (p = url; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c == 0x7F) return 0;
    }

    if (strncmp(url, "http://", 7) == 0) {
        out->is_https = 0;
        port = 80;
        host_start = url + 7;
    } else if (strncmp(url, "https://", 8) == 0) {
        out->is_https = 1;
        port = 443;
        host_start = url + 8;
    } else {
        return 0;
    }

    if (!*host_start || *host_start == '/' || *host_start == ':') return 0;

    path_start = strchr(host_start, '/');
    host_end = path_start ? path_start : (host_start + strlen(host_start));

    /* Parse optional :port */
    {
        const char *colon = NULL;
        const char *q;
        for (q = host_start; q < host_end; q++) {
            if (*q == ':') { colon = q; break; }
            if (!(isalnum((unsigned char)*q) || *q == '.' || *q == '-')) return 0;
        }
        if (colon) {
            long parsed_port = 0;
            const char *d;
            if (colon + 1 >= host_end) return 0;
            for (d = colon + 1; d < host_end; d++) {
                if (!isdigit((unsigned char)*d)) return 0;
                parsed_port = parsed_port * 10 + (*d - '0');
                if (parsed_port > 65535) return 0;
            }
            if (parsed_port <= 0 || parsed_port > 65535) return 0;
            port = (int)parsed_port;
            host_len = (size_t)(colon - host_start);
        } else {
            host_len = (size_t)(host_end - host_start);
        }
    }

    if (host_len == 0 || host_len >= sizeof(out->host)) return 0;
    memcpy(out->host, host_start, host_len);
    out->host[host_len] = '\0';
    out->port = port;
    if (path_start && *path_start) {
        opt_str_copy(out->path, sizeof(out->path), path_start);
    } else {
        opt_str_copy(out->path, sizeof(out->path), "/");
    }
    return 1;
}

void opt_shell_quote_posix(const char *src, char *dst, size_t dst_cap)
{
    OptBuf b;
    const char *p;
    if (!dst || dst_cap == 0) return;
    opt_buf_init(&b, dst, dst_cap);
    opt_buf_append_str(&b, "'");
    if (src) {
        for (p = src; *p; p++) {
            if (*p == '\'') {
                opt_buf_append_str(&b, "'\"'\"'");
            } else {
                char ch[2];
                ch[0] = *p;
                ch[1] = '\0';
                opt_buf_append_str(&b, ch);
            }
        }
    }
    opt_buf_append_str(&b, "'");
}

uint64_t opt_now_ms(void)
{
#if OPT_TIER_WIN32
    LARGE_INTEGER freq, counter;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&counter)) {
        /* Overflow-safe conversion: split integer seconds and remainder before multiplying by 1000 */
        uint64_t f = (uint64_t)freq.QuadPart;
        uint64_t c = (uint64_t)counter.QuadPart;
        return (c / f) * 1000ULL + ((c % f) * 1000ULL) / f;
    }
    return (uint64_t)GetTickCount64();
#elif OPT_TIER_POSIX
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return (uint64_t)time(NULL) * 1000ULL;
#else
    clock_t c = clock();
    if (c == (clock_t)-1) return (uint64_t)time(NULL) * 1000ULL;
    return (uint64_t)(((double)c * 1000.0) / (double)CLOCKS_PER_SEC);
#endif
}

void opt_sleep_ms(uint64_t ms)
{
    if (ms == 0) return;
#if OPT_TIER_WIN32
    Sleep((DWORD)(ms > 0xFFFFFFFFULL ? 0xFFFFFFFFUL : ms));
#elif OPT_TIER_POSIX
    {
        struct timespec ts;
        ts.tv_sec = (time_t)(ms / 1000ULL);
        ts.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
        nanosleep(&ts, NULL);
    }
#else
    {
        uint64_t end = opt_now_ms() + ms;
        while (opt_now_ms() < end) { /* bare C99 busy-wait fallback */ }
    }
#endif
}

int opt_mkdir_simple(const char *path)
{
    if (!path || !*path) return 0;
#if OPT_TIER_WIN32
    if (_mkdir(path) == 0) return 1;
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
#elif OPT_TIER_POSIX
    if (mkdir(path, 0755) == 0) return 1;
    return errno == EEXIST;
#else
    (void)path;
    return 1;
#endif
}

int opt_write_file_atomic(const char *path, const char *data, size_t len)
{
    char tmp_path[512];
    FILE *fp;
    unsigned long seq;
    unsigned long pid = 0;

    if (!path || !*path || (!data && len > 0)) return 0;
    seq = ++g_atomic_seq;
#if OPT_TIER_WIN32
    pid = (unsigned long)GetCurrentProcessId();
#elif OPT_TIER_POSIX
    pid = (unsigned long)getpid();
#else
    pid = (unsigned long)time(NULL);
#endif

    snprintf(tmp_path, sizeof(tmp_path), "%s.%lu.%lu.tmp", path, pid, seq);
    fp = fopen(tmp_path, "wb");
    if (!fp) return 0;
    if (len > 0 && fwrite(data, 1, len, fp) != len) {
        fclose(fp);
        remove(tmp_path);
        return 0;
    }
    if (fflush(fp) != 0) {
        fclose(fp);
        remove(tmp_path);
        return 0;
    }
    fclose(fp);

#if OPT_TIER_WIN32
    {
        DWORD attrs = GetFileAttributesA(path);
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY)) {
            SetFileAttributesA(path, attrs & ~FILE_ATTRIBUTE_READONLY);
        }
        if (MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return 1;
        }
        remove(tmp_path);
        return 0;
    }
#else
    if (rename(tmp_path, path) == 0) return 1;
    remove(path);
    if (rename(tmp_path, path) == 0) return 1;
    remove(tmp_path);
    return 0;
#endif
}

int opt_const_time_eq(const char *a, const char *b)
{
    size_t la, lb, i;
    unsigned char diff = 0;
    if (!a || !b) return 0;
    la = strlen(a);
    lb = strlen(b);
    if (la != lb || la == 0) return 0;
    for (i = 0; i < la; i++) {
        diff |= (unsigned char)(a[i] ^ b[i]);
    }
    return diff == 0;
}

void opt_generate_ephemeral_token(char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    static unsigned long token_seq = 0;
    unsigned char raw[24]; /* 192 bits of entropy when cap >= 49, or 128 bits when cap >= 33 */
    size_t byte_len;
    int filled = 0;
    size_t i;

    if (!out || cap < 33) {
        if (out && cap > 0) out[0] = '\0';
        return;
    }
    byte_len = (cap >= 49) ? 24 : 16;

#if OPT_TIER_WIN32
    {
        HCRYPTPROV hprov = 0;
        if (CryptAcquireContextA(&hprov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
            if (CryptGenRandom(hprov, (DWORD)byte_len, raw)) filled = 1;
            CryptReleaseContext(hprov, 0);
        }
    }
#elif OPT_TIER_POSIX
    {
        FILE *fp = fopen("/dev/urandom", "rb");
        if (fp) {
            if (fread(raw, 1, byte_len, fp) == byte_len) filled = 1;
            fclose(fp);
        }
    }
#endif

    if (!filled) {
        uint64_t seed = opt_now_ms() ^ ((uint64_t)time(NULL) << 17) ^ (uint64_t)(uintptr_t)out ^ ((uint64_t)(++token_seq) * 0x9E3779B97F4A7C15ULL);
        for (i = 0; i < byte_len; i++) {
            seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] = (unsigned char)((seed >> 32) & 0xFF);
        }
    }

    for (i = 0; i < byte_len; i++) {
        out[i * 2] = hex[(raw[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[raw[i] & 0x0F];
    }
    out[byte_len * 2] = '\0';
}
