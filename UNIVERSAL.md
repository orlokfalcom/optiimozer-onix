# Optimizer Universal Architecture & Cross-OS Guide

Optimizer includes a unified dual-layer universal architecture designed for **maximum runtime efficiency**, **security hardening**, and **broadest possible operating system compatibility**:

## 1. Zero-Dependency ISO C99 Universal Core (`universal/`)

A native, single-binary core with **zero external runtime dependencies** (no .NET, JVM, Python, Node, or Electron required) featuring:

- **Capability-Driven Platform Abstraction (`universal/src/opt_platform.c`)**:
  - **Windows (`_WIN32`)**: Native Win32 Registry, Firewall, IFEO/Winlogon Shell, Proxy, SCM Services, WMI/DISM, Winsock2, Temp Cleaner, and bounded Win32 parallel worker threads.
  - **POSIX / UNIX (`Linux`, `macOS`, `FreeBSD`, `OpenBSD`, `NetBSD`, `Solaris/illumos`, `AIX`, `HP-UX`, `Haiku`, `QNX`, `Android/Termux`, `z/OS USS`, `Generic POSIX`)**: `uname`, `statvfs`, `/proc`, `sysctl`, `systemd`/`launchd`/`OpenRC`/`rc.d`, `lsof`/`fuser`, `/etc/hosts`, `/etc/resolv.conf`, BSD sockets, and bounded `pthread` parallel workers.
  - **Strict ISO C99 Fallback (`-DOPT_BARE_C99`)**: Compiles using only standard C99 headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<time.h>`) for **MS-DOS/FreeDOS, OS/2, AmigaOS, WASI/WebAssembly, RTOS, and legacy targets**.
- **High-Efficiency Parallel Diagnostic & Auto-Repair Engine (`universal/src/opt_diag.c`)**:
  - Runs capability-gated diagnostic probes concurrently in bounded worker batches (heavy probes scheduled first) with per-probe millisecond telemetry, finding deduplication, Health Score (`0–100`), `--fast`, `--parallel=N`, `--dry-run`, JSON/Markdown export, and atomic rollback checkpoints.
- **3 Built-in Interfaces in One Binary**:
  1. **Headless CLI**: `optimizer-uni info | capabilities | hardware | diagnose | autofix | hosts | dns | services | startup | cleaner | locks | ping | rollback | apply`
  2. **ANSI/VT100 Terminal UI**: `optimizer-uni tui` (zero `ncurses` dependency; works over SSH and serial consoles).
  3. **Embedded Web Dashboard & REST API**: `optimizer-uni serve --host=127.0.0.1 --port=8787 [--auth | --token=<secret>]` (XSS-free DOM rendering, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, CSRF protection via `POST` + `X-Optimizer-Request: 1`, and automatic ephemeral bearer token auth when binding `0.0.0.0`).
- **Automated C99 Unit Tests (`universal/tests/opt_tests.c`)**:
  - Covers buffer saturation, JSON escaping, `hosts` token parsing, IP/identifier/path validators, POSIX shell quoting, constant-time token auth, atomic file write + rollback restore, and parallel diagnostics.

### Building & Testing `optimizer-uni`

- **Windows (MSVC)**: `cd universal && build.bat` (builds `optimizer-uni.exe`, `optimizer-uni-bare.exe`, and runs `opt_tests.exe`)
- **Linux / macOS / BSD / Solaris / AIX / Haiku**: `cd universal && sh ./build.sh` (or `make test`)
- **Pure ISO C99 (DOS / OS/2 / AmigaOS / WASI / RTOS)**: `cd universal && make bare`
- **CMake + CTest**: `cmake -S universal -B universal/build && cmake --build universal/build && ctest --test-dir universal/build --output-on-failure`

## 2. Upgraded C# Optimizer (`Optimizer/`)

- **Platform Abstraction Layer (`Optimizer/Platform/`)**: `PlatformTypes`, `PlatformManager`, `IPlatformAdapter`, `WindowsPlatformAdapter`, `PosixPlatformAdapter`.
- **Parallel Cross-OS Diagnostic Engine (`Optimizer/Diagnostics/`)**:
  - Bounded concurrent execution (`SemaphoreSlim` worker pool, heavy probes scheduled first), per-probe `ProbeExecutionSummary` telemetry, finding deduplication, `--fast`, `--parallel=N`, and `--dry-run` simulation (available both in CLI and the Fluent **Auto-Repair** desktop tab!).
  - **26 capability-gated probes** covering Universal, POSIX/Linux/macOS/BSD, and Windows targets.
  - Multi-OS atomic `RollbackManager` supporting `File`, `RegistryValue`, `ServiceState`, `Sysctl`, and `Command` checkpoints.
  - Platform-safe `SelfHealingEngine` with background watchdog and automatic recovery of corrupted settings/assets.
- **Universal Automation & Catalog**:
  - Schema v2 cross-OS template (`UniversalConfigRunner`): `templates/template-universal.json`
  - Multi-OS package catalog: `feed-universal.json`
  - Unified Windows & POSIX CLI switches: `--info`, `--capabilities`, `--diagnose[=path]` / `/diagnose[=path]`, `--autofix[=path]` / `/autofix[=path]`, `--dry-run`, `--fast`, `--parallel=N`, `--apply=<path>` / `--universal-config=<path>`.
