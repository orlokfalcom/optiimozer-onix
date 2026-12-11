#ifndef OPT_UI_H
#define OPT_UI_H

/* Interactive zero-dependency ANSI/VT100 Terminal UI */
int opt_tui_run(void);

/* Embedded zero-dependency HTTP/1.1 Web Dashboard + JSON REST API Server */
int opt_server_run(const char *bind_host, int port, int max_requests);

#endif /* OPT_UI_H */
