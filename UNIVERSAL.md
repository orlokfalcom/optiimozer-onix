# Optimizer Universal Architecture & Cross-OS Guide

Optimizer includes a unified dual-layer universal architecture designed for **maximum runtime efficiency**, **security hardening**, and **broadest possible operating system compatibility**:

## 1. Zero-Dependency ISO C99 Universal Core (`universal/`)

A native, single-binary core with **zero external runtime dependencies** (no .NET, JVM, Python, Node, or Electron required) featuring:

- **Capability-Driven Platform Abstraction (`universal/src/opt_platform.c`)**:
  - **Windows (`_WIN32`)**: Native Win32 Registry, Firewall, IFEO/Winlogon Shell, Proxy, SCM Services, WMI/DISM, Winsock2, Temp Cleaner, and bounded Win32 parallel worker threads.
  - **POSIX / UNIX (`Linux`, `macOS`, `FreeBSD`, `OpenBSD`, `NetBSD`, `Solaris/illumos`, `AIX`, `HP-UX`, `Haiku`, `QNX`, `Android/Termux`, `z/OS USS`, `Generic POSIX`)**: `uname`, `statvfs`, `/proc`, `sysctl`, `systemd`/`launchd`/`OpenRC`/`rc.d`, `lsof`/`fuser`, `/etc/hosts`, `/etc/resolv.conf`, BSD sockets, and bounded `pthread` parallel workers.
  - **Strict ISO C99 Fallback (`-DOPT_BARE_C99`)**: Compiles using only standard C99 headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<time.h>`) for **MS-DOS/FreeDOS, OS/2, AmigaOS, WASI/WebAssembly, RTOS, and legacy targets**.
- **High-Efficiency Parallel Diagnostic & Auto-Repair Engine (`universal/src/opt_diag.c`)**:
  - Runs capability-gated diagnostic probes concurrently in bounded worker batches (heavy probes scheduled first) including Loopback, Hosts Read-Only Lock, System Clock/TLS Sanity, Proxy Env Audit, and Windows SCHANNEL TLS 1.2 Hardening — with per-probe millisecond telemetry, finding deduplication, Health Score (`0–100`), `--fast`, `--parallel=N`, `--dry-run`, Delta Diff, JSON/Markdown/Prometheus (`.prom`) export, continuous self-healing watchdog (`watch`), and atomic rollback checkpoints.
- **Multi-Node Remote Fleet Orchestrator (`universal/src/opt_fleet.c`)**:
  - Orchestrates heterogeneous OS fleets (Linux, macOS, Windows, BSD, containers) via zero-dependency **HTTP/1.1** (`--nodes=http://...`) with Bearer token auth & CSRF headers, or via **SSH** (`--ssh=user@host,...`) with strict option-injection defense (`opt_is_safe_ssh_target`). Aggregates average/min health scores, latency, and critical counts in JSON, Markdown, or the Web Dashboard Fleet Panel.
- **3 Built-in Interfaces in One Binary**:
  1. **Headless CLI**: `optimizer-uni info | capabilities | hardware | diagnose | autofix | watch | fleet | metrics | hosts | dns | services | startup | cleaner | locks | ping | rollback | apply`
  2. **ANSI/VT100 Terminal UI**: `optimizer-uni tui` (zero `ncurses` dependency; works over SSH and serial consoles).
  3. **Hardened Embedded Web Dashboard & REST API**: `optimizer-uni serve --host=127.0.0.1 --port=8787 [--auth | --token=<secret>]` (XSS-free DOM rendering, `Content-Security-Policy`, `Permissions-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, per-IP sliding-window rate limiting `60 req/10s`, CSRF protection via `POST` + `X-Optimizer-Request: 1`, 192-bit CSPRNG ephemeral bearer token auth auto-enabled on `0.0.0.0`, `/api/health`, `/api/metrics` Prometheus endpoint, and `/api/fleet/scan` multi-node orchestration).
- **Automated C99 Unit Tests (`universal/tests/opt_tests.c`)**:
  - Covers buffer saturation, JSON escaping, `hosts` token parsing, IP/identifier/path validators, POSIX shell quoting, 192-bit CSPRNG ephemeral tokens & constant-time comparison, strict HTTP URL & SSH target security validation, diagnostic delta diff, Prometheus formatting, fleet report serialization, atomic file write + rollback restore, and parallel diagnostics.

### Building & Testing `optimizer-uni`

- **Windows (MSVC)**: `cd universal && build.bat` (builds `optimizer-uni.exe`, `optimizer-uni-bare.exe`, and runs `opt_tests.exe`)
- **Linux / macOS / BSD / Solaris / AIX / Haiku**: `cd universal && sh ./build.sh` (or `make test`)
- **Pure ISO C99 (DOS / OS/2 / AmigaOS / WASI / RTOS)**: `cd universal && make bare`
- **CMake + CTest**: `cmake -S universal -B universal/build && cmake --build universal/build && ctest --test-dir universal/build --output-on-failure`

## 2. Upgraded C# Optimizer (`Optimizer/`)

- **Platform Abstraction Layer (`Optimizer/Platform/`)**: `PlatformTypes`, `PlatformManager`, `IPlatformAdapter`, `WindowsPlatformAdapter`, `PosixPlatformAdapter`.
- **Parallel Cross-OS Diagnostic Engine (`Optimizer/Diagnostics/`)**:
  - Bounded concurrent execution (`SemaphoreSlim` worker pool, heavy probes scheduled first), per-probe `ProbeExecutionSummary` telemetry, finding deduplication, `--fast`, `--parallel=N`, and `--dry-run` simulation (available both in CLI and the Fluent **Auto-Repair** desktop tab!).
  - **48 capability-gated probes** covering missing OS binaries/DLLs, PnP hardware drivers, SSD/HDD SMART predictive failure, BSOD BugCheck stop-code parser, SMBv1/RDP-NLA/Defender/PowerShell security hardening, registry/shell/audio/NTFS symptoms, software & package-lock conflicts, plus automatic **Windows VSS System Restore Points** and **3-phase Closed-Loop Definitive Repair (`--definitive-repair`)**.
  - **Universal OS Essentials Advisor, Apps Auto-Detect & Batch Updater** (`OsEssentialsAdvisor`, Apps tab **Auto-Detect Needed** & **Check Updates**, `--essentials`, `--autodetect-apps`, `--check-updates`, `/api/essentials`, `/api/apps/autodetect`, `/api/apps/updates`).
  - **1-Click Profiles, Real-Time DNS Benchmark + DoH, Cleaner 2.0, Maintenance Scheduler & Built-in SelfTest Suite** (`SystemProfilesManager`, `DnsBenchmarkHelper`, `CleanHelper`, `MaintenanceScheduler`, `SelfTestSuite`, `--profile=`, `--dns-benchmark`, `--schedule-maintenance`, `--selftest`).
  - **Embedded Hardened Web Dashboard 2.0 & Multi-Node Fleet Orchestrator with LAN Auto-Discovery** (`EmbeddedDashboardServer`, `FleetOrchestrator`, `--serve [--tls-cert=...]`, `--fleet`, `--discover-fleet`) featuring SVG Health Trend Chart, 192-bit CSPRNG token auth, rate limiting, CSP/CSRF, and Prometheus `/api/metrics`.
  - Delta report comparison (`DiagnosticReportDiff`), Prometheus metrics exporter (`FormatPrometheusMetrics` / `.prom`), and continuous CLI watchdog (`--watch --interval=30 --cycles=N --threshold=85 --autofix`).
  - Multi-OS atomic `RollbackManager` supporting `File`, `RegistryValue`, `ServiceState`, `Sysctl`, and `Command` checkpoints.
  - Platform-safe `SelfHealingEngine` with background watchdog and automatic recovery of corrupted settings/assets.
- **Universal Automation & Catalog**:
  - Schema v2 cross-OS template (`UniversalConfigRunner`): `templates/template-universal.json`
  - Multi-OS package catalog: `feed-universal.json`
  - Unified Windows & POSIX CLI switches: `--info`, `--capabilities`, `--diagnose[=path]` / `/diagnose[=path]`, `--autofix[=path]` / `/autofix[=path]`, `--metrics`, `--watch`, `--dry-run`, `--fast`, `--parallel=N`, `--apply=<path>` / `--universal-config=<path>`.
