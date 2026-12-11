<p align="center">
  <img src="https://raw.githubusercontent.com/hellzerg/optimizer/refs/heads/master/banner.png">
</p>

<p align="center">
  <a href="https://github.com/hellzerg/optimizer/releases/download/19.0/Optimizer-19.0.exe">
    <img src="https://github.com/hellzerg/optimizer/blob/master/download-button.png?raw=true">
  </a>
</p>

<center>
<h2>ℹ️ Advanced Privacy and Security Configuration Utility</h2> 
</center>

Welcome to Optimizer, an advanced configuration utility designed to enhance your privacy and security on Windows. This tool is highly recommended for use after a fresh installation of Windows to achieve maximum privacy and security benefits. Depending on your Windows version, Optimizer can also help you apply specific system tweaks.

<center>
<h2> 🏗️ Key Features:</h2> 
</center>

- Full multilingual support (24 languages available)
- **Definitive Closed-Loop Failure Detection & Auto-Repair Engine** with **48 parallel capability-gated probes** (missing OS files/DLLs, PnP hardware drivers, SSD/HDD SMART failure prediction, BSOD BugCheck parser, SMBv1/RDP-NLA/Defender/PowerShell security hardening, registry/shell/audio/NTFS dirty bit symptoms, software & package lock conflicts), automatic **Windows VSS System Restore Points**, 3-phase dependency-ordered atomic repair + verification re-scan, `--fast`, `--dry-run`, and Prometheus (`.prom`) export
- **Universal OS Essentials Advisor, Apps Auto-Detect & Batch App Updater** — inspects ANY operating system (Windows, Linux, macOS, BSD, Solaris, AIX, Haiku, Android, DOS, OS/2, AmigaOS, WASI, POSIX), auto-detects & selects every missing runtime/app needed for full performance, checks all installed app updates via `winget upgrade`, and supports SHA-256 / Authenticode verification
- **1-Click Reversible Optimization Profiles, Real-Time DNS Benchmark + DoH, Deep Cleaner 2.0 & Maintenance Scheduler** — Gaming/Work/Battery/Privacy/Server profiles with atomic rollback, parallel Cloudflare/Google/Quad9/AdGuard/OpenDNS latency benchmark with Windows 11 DoH, GPU shader & dev cache cleanup preview, extended Scheduled Tasks/Shell Extensions audit, and automated weekly maintenance scheduling
- **Zero-Dependency ISO C99 Universal Core (`universal/`) & Embedded Web Dashboard 2.0** — CLI, ANSI TUI, **Multi-Node Fleet Orchestrator (HTTP/HTTPS + SSH + LAN Auto-Discovery)**, Continuous Watchdog (`watch`), optional TLS (`SslStream`), live SVG Health Score Trend Chart, 192-bit CSPRNG auth, rate limiting, CSP/CSRF, and built-in automated test suites (`--selftest` + 88 C99 unit tests)
- **Real-time Runtime Self-Healing & Background Health Watchdog** with automatic recovery of corrupted configs, missing scripts, and resource pressure
- **Multi-OS Atomic Rollback Checkpoints** (`File`, `RegistryValue`, `ServiceState`, `Sysctl`, `Command`) plus Markdown, JSON & Prometheus diagnostic report export
- Enhance system and network performance
- Disable unnecessary Windows services
- Turn off Windows telemetry, Cortana, and more
- Disable Office telemetry (works with Office 2016 or newer)
- Stop automatic Windows 10/11 updates
- Download multiple useful apps quickly
- Disable CoPilot AI in Windows 11 & Edge
- Enable UTC time globally
- Advanced tweaks like disabling HPET, OneDrive, etc.
- Uninstall UWP apps
- Clean system drive and browser profiles
- Fix common registry issues
- Ping IPs and assess latency
- Search IPs on SHODAN.io
- Quickly change DNS server (from a pre-made list)
- Flush DNS cache
- Remove unwanted startup programs
- Edit your HOSTS file
- Edit your System Variables paths
- Monitor your disk activity
- Identify and terminate file lock handles
- Hardware inspection tool
- Add items to the desktop right-click menu
- Define custom commands for the run dialog
- Support silent runs using a template file
- Silent diagnostics, automated repair, and Schema v2 universal templates via CLI (`/diagnose`, `/autofix`, `--fast`, `--dry-run`, `--parallel=N`, `--universal-config`)

<center>
<h2> 🛠️ Failure Detection & Auto-Repair Engine + Universal Multi-OS Core</h2>
</center>

Optimizer includes an integrated **Parallel Failure Detection & Automatic Bug-Fixing Engine** and a **Zero-Dependency ISO C99 Universal Core** (see [UNIVERSAL.md](UNIVERSAL.md)):

- **26 Parallel Capability-Gated Probes**: Executes concurrently with `SemaphoreSlim` (C#) and bounded Win32/`pthread` worker pools (C99), inspecting Optimizer config/assets/logs, `hosts` token syntax & read-only lock, localhost loopback, environment `PATH` hygiene & security, disk/RAM/Temp/WER health, DNS latency & dead proxies, process handle/FD pressure, POSIX services/resolv.conf/inodes/packages/world-writable files, and Windows policies, Firewall, IFEO/Winlogon Shell, startup items, critical services, Windows Update, PFRO, WMI, Event Viewer crashes, Icon Cache, and DISM/SFC.
- **One-Click, Fast Scan, Dry-Run & Telemetry**: Run full or `--fast` scans, simulate fixes safely with `--dry-run`, inspect per-probe ms timings, and apply safe or selective repairs.
- **Multi-OS Atomic Rollback Checkpoints**: Snapshots affected files, Registry values, service states, sysctl keys, and revert commands before making changes so repairs can be reversed safely.
- **Runtime Self-Healing & Watchdog**: Captures unhandled exceptions and logged errors, deduplicates incidents, applies safe runtime remediations automatically, and monitors RAM, handles/FDs, and config integrity in the background.
- **Native Universal Core (`universal/`)**: Zero-dependency ISO C99 binary (`optimizer-uni`) providing Headless CLI, ANSI/VT100 TUI (`tui`), and an XSS/CSRF/Token-hardened Embedded Web Dashboard (`serve --port=8787 --auth`), plus automated C99 unit tests (`opt_tests`).

<center>
<h2> ⬇️ Downloads</h2> 
</center>

Find the latest release of Optimizer on the [Releases](https://github.com/hellzerg/optimizer/releases) page.

<center>
<h2>🖼️ Screenshots</h2> 
</center>

View Optimizer in action through our [Screenshots](https://github.com/hellzerg/optimizer/blob/master/IMAGES.md) collection.

<center>
<h2>🔨 Automation using Templating</h2> 
</center>

Explore the possibilities of automation with Optimizer through our [Automation Guide](https://github.com/hellzerg/optimizer/blob/master/AUTOMATION.md).

<center>
<h2> 🔨 Command-line Options</h2> 
</center>

Check out the [Command-line Options](https://github.com/hellzerg/optimizer/blob/master/CONFS.md) available for Optimizer.

<center>
<h2> ❓ Frequently Asked Questions</h2> 
</center>

Find answers to common queries in the [FAQ Section](https://github.com/hellzerg/optimizer/blob/master/FAQ.md).

<center>
<h2> 📰 Changelog</h2> 
</center>

Stay updated with the latest changes through the [Changelog](https://github.com/hellzerg/optimizer/blob/master/CHANGELOG.md).

<center>
<h2>🛡️ Security Policy</h2> 
</center>

Learn about our security measures in the [Security Policy](https://github.com/hellzerg/optimizer/blob/master/SECURITY.md).

<center>
<h2> 💻 Compatibility</h2> 
</center>

- Requires .NET Framework 4.8
- Compatible with Windows 7, 8, 8.1, 10, 11
- Can run on Windows Server 2008, 2012, 2016, 2019, 2022 using `/unsafe` switch

<center>
<h2> ☕ Buy me a delicious espresso</h2>
</center>

If you find this tool useful, consider showing your support by [donating through PayPal](https://www.paypal.com/paypalme/supportoptimizer).

<center>
<h2> 🌐 Join our Community</h2>
</center>

Be a part of our [Discord](https://discord.gg/RmHYWMxWfJ) community.

<center>
<h2> ❤️ Credits and Acknowledgments</h2>
</center>

- [ByteSize](https://github.com/omar/ByteSize) - A useful library by Omar Rahman
- ColorPicker - Theme engine, courtesy of cat ([GitHub Profile](https://github.com/vadiscode))

<center>
<h2> ❤️ Translations</h2>
</center>

We'd like to extend our gratitude to the following contributors for their translations:

- Russian: mrkaban
- German: theflamehd
- Turkish: Kheasyque
- Spanish: danielcshn
- Portuguese: Cassio
- French: RAFF47
- Italian: Ziocash
- Chinese: btwise
- Czech: Tom Longhorn
- Taiwanese: H3XDaemon
- Korean: VenusGirl
- Polish: Wilamaxin
- Arabic: MesterPerfect
- Romanian: BeamingNG, DefaultUser9148
- Dutch: svanlaere
- Ukrainian: Kirill Ermakov
- Japanese: Yamada Hayao, creeper-0910
- Kurdish: Parwar Andam
- Hungarian: Zan
- Farsi: MjavadH
- Nepali: chapagetti
- Hellenic
- Bulgarian
- Indonesian: ftrsndrya
- Croatian: zZan54

<center>
<h2> ❤️ Contribute with a translation</h2>
</center>

If you would like to translate the app into your language, you can do so, by translating the EN.json and making a PR.
Don't forget to mention your language's official name, as well as its national flag.
- [EN.json](https://github.com/hellzerg/optimizer/blob/master/Optimizer/Resources/i18n/EN.json)
