# Optimizer Universal Architecture & Cross-OS Guide

Optimizer now includes a dual-layer universal architecture designed for **maximum runtime efficiency** and **broadest possible operating system compatibility**:

## 1. Zero-Dependency ISO C99 Universal Core (`universal/`)

A native, single-binary core (< 200 KB) with **zero external runtime dependencies** (no .NET, JVM, Python, Node, or Electron required) featuring:

- **Capability-Driven Platform Abstraction (`opt_platform.c`)**:
  - **Windows (`_WIN32`)**: Native Win32 Registry, Firewall, SCM Services, Winsock2, Temp Cleaner, Restart/Process helpers, and Win32 parallel worker threads.
  - **POSIX / UNIX (`Linux`, `macOS`, `FreeBSD`, `OpenBSD`, `NetBSD`, `Solaris/illumos`, `AIX`, `HP-UX`, `Haiku`, `QNX`, `Android/Termux`, `z/OS USS`, `Generic POSIX`)**: `uname`, `statvfs`, `/proc`, `/sys`, `sysctl`, `systemd`/`launchd`/`OpenRC`/`rc.d`, `lsof`/`fuser`, `/etc/hosts`, `/etc/resolv.conf`, BSD sockets, and `pthread` parallel workers.
  - **Strict ISO C99 Fallback (`-DOPT_BARE_C99`)**: Compiles with pure standard C99 headers (`<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<time.h>`) for **MS-DOS/FreeDOS, OS/2, AmigaOS, WASI/WebAssembly, RTOS, and legacy targets**.
- **High-Efficiency Parallel Diagnostic & Auto-Repair Engine (`opt_diag.c`)**:
  - Runs capability-gated diagnostic probes concurrently across CPU cores with millisecond per-probe telemetry.
  - Computes a 0–100 Health Score, exports JSON and Markdown reports, supports `--dry-run` simulation, and creates atomic rollback checkpoints before applying repairs.
- **3 Built-in Interfaces in One Binary**:
  1. **Headless CLI**: `optimizer-uni info | hardware | diagnose | autofix | hosts | dns | services | startup | cleaner | locks | ping | rollback | apply`
  2. **ANSI/VT100 Terminal UI**: `optimizer-uni tui` (zero `ncurses` dependency; works over SSH and serial consoles).
  3. **Embedded Web Dashboard & REST API**: `optimizer-uni serve --port=8765` (usable from any OS with a web browser, including iOS, Android, ChromeOS, and remote machines).

### Building `optimizer-uni`

- **Windows (MSVC)**: `cd universal && build.bat`
- **Linux / macOS / BSD / Solaris / AIX / Haiku**: `cd universal && ./build.sh` (or `make`)
- **Pure ISO C99 (DOS / OS/2 / AmigaOS / WASI / RTOS)**: `cd universal && make bare`
- **CMake**: `cmake -S universal -B build && cmake --build build`

## 2. Upgraded C# Optimizer (`Optimizer/`)

- **Platform Abstraction Layer (`Optimizer/Platform/`)**: `PlatformManager`, `IPlatformAdapter`, `WindowsPlatformAdapter`, `PosixPlatformAdapter`, `UniversalRunner`.
- **Parallel Cross-OS Diagnostic Engine (`Optimizer/Diagnostics/`)**:
  - Upgraded from sequential execution to bounded concurrent execution (`SemaphoreSlim` worker pool, heavy probes scheduled first for minimum wall-clock latency, per-probe `ProbeExecutionSummary` telemetry, finding deduplication, and `--dry-run` support).
  - Expanded from 18 Windows-only probes to **26 capability-gated probes** (Universal + Windows + POSIX/Linux/macOS/BSD).
  - Generalized `RollbackManager` supporting `RegistryValue`, `File`, `ServiceState`, `Sysctl`, and `Command` snapshots.
- **Universal Automation & Catalog**:
  - Schema v2 cross-OS template: `templates/template-universal.json`
  - Multi-OS package catalog: `feed-universal.json`
  - POSIX-style CLI switches: `--info`, `--capabilities`, `--diagnose[=path]`, `--autofix[=path]`, `--dry-run`, `--fast`, `--parallel=N`, `--universal-config=<path>`.
