# Prompts de Aprimoramento — Optimizer Universal Multi-SO & Diagnóstico de Alta Eficiência

Este documento reúne, em formato de **prompts prontos para uso**, todos os aprimoramentos arquiteturais, de portabilidade universal (para rodar no maior número possível de sistemas operacionais já criados), de eficiência do motor de diagnóstico e de endurecimento de segurança/qualidade do **Optimizer**.

---

## Prompt 1 — Arquitetura Desacoplada por Capacidades (Platform Abstraction Layer)
> Refatore o núcleo do Optimizer para eliminar o acoplamento direto ao Windows. Crie uma camada de abstração por capacidades (`PlatformFamily`, `PlatformCapabilities`, `PlatformInfo`, `IPlatformAdapter` e `PlatformManager`) que detecte automaticamente a família do sistema operacional (Windows, Linux, macOS, FreeBSD, OpenBSD, NetBSD, Solaris, AIX, HP-UX, Haiku, QNX, Android, iOS, DOS, OS/2, AmigaOS, z/OS, WASI e POSIX genérico), arquitetura de CPU, init system, gerenciador de pacotes e caminhos nativos. Toda funcionalidade e sonda deve consultar `PlatformCapabilities` antes de executar, degradando de forma segura em vez de falhar em sistemas que não possuam determinado recurso.

---

## Prompt 2 — Motor de Diagnóstico Paralelo de Alta Eficiência
> Otimize o motor de diagnóstico (`FaultDetectionEngine` e o core nativo `opt_diag.c`) para máxima eficiência: substitua o loop sequencial por execução concorrente com limite de workers (`SemaphoreSlim` no C#, lotes limitados por `max_workers` em threads Win32 e `pthreads` no C99, com fallback sequencial em ISO C99 puro). Agende sondas pesadas primeiro para maximizar sobreposição de I/O, adicione telemetria individual de duração em milissegundos por sonda (`ProbeExecutionSummary`), deduplicação de achados, pontuação de saúde (0–100), modo `--fast` (sem sondas pesadas), controle `--parallel=N` e modo de simulação `--dry-run`.

---

## Prompt 3 — Sondas de Diagnóstico Universais e Multi-SO
> Expanda o motor de diagnóstico para cobrir qualquer sistema operacional além do Windows:
> - **Sondas Universais**: integridade do arquivo `hosts` com verificação exata de tokens (ignorando comentários `#`), higiene e segurança da variável `PATH` (`;` no Windows/DOS/OS/2 e `:` no POSIX, detectando diretórios ausentes, duplicados e `.` inseguro), espaço em disco e pressão de RAM, inchaço de arquivos temporários, resolução e latência real de DNS e pressão de memória/handles do processo.
> - **Sondas POSIX (Linux/macOS/BSD/UNIX)**: unidades/serviços falhos (`systemd`, `launchd`, `rc.d`), integridade de `/etc/resolv.conf`, esgotamento de inodes (`df -Pi`), saúde do gerenciador de pacotes (`dpkg --audit`, `rpm`, `pacman`, `brew`, `pkg`) e auditoria de permissões críticas *world-writable* (`/etc/hosts`, `/etc/passwd`, `/etc/sudoers`).
> - **Sondas Windows (habilitadas via capability)**: bloqueios de políticas no Registro (HKCU/HKLM), perfis do Firewall, integridade de Shell/Winlogon e Proxy, serviços críticos, Windows Update, WMI, Event Log, PFRO, Icon Cache e DISM/SFC.

---

## Prompt 4 — Rollback Atômico Multi-SO e Self-Healing Seguro
> Generalize o gerenciador de rollback (`RollbackManager` e `opt_diag.c`) para gravar checkpoints reversíveis além do Registro do Windows, suportando: backups atômicos de arquivos (`File`), chaves do Registro (`RegistryValue`), estados de serviços (`ServiceState`), parâmetros de kernel (`Sysctl`) e comandos de reversão (`Command`). Garanta escrita atômica com arquivos temporários únicos por PID/sequência e proteja o `SelfHealingEngine` para nunca chamar P/Invoke Win32 (`GetGuiResources`) fora do Windows, usando `/proc/self/fd` em Linux/POSIX.

---

## Prompt 5 — Core Nativo Universal em ISO C99 Zero-Dependências
> Crie um núcleo nativo ultraleve (`universal/`) escrito em **ISO C99 estrito** sem nenhuma dependência externa (sem .NET, JVM, Python, Node ou Electron), com compilação condicional limpa para três níveis:
> 1. **Windows nativo (`_WIN32`)**: Win32 API, Registry, Firewall, SCM, Winsock2 e threads nativas.
> 2. **POSIX/UNIX (`Linux`, `macOS`, `BSD`, `Solaris`, `AIX`, `HP-UX`, `Haiku`, `QNX`, `Android`, `z/OS`)**: `uname`, `statvfs`, `/proc`, `/sys`, `sysctl`, BSD sockets e `pthreads`.
> 3. **Fallback ISO C99 puro (`-DOPT_BARE_C99`)**: apenas headers padrão `<stdio.h>`, `<stdlib.h>`, `<string.h>` e `<time.h>`, permitindo compilar e rodar em **MS-DOS/FreeDOS, OS/2, AmigaOS, WebAssembly/WASI e RTOS**.

---

## Prompt 6 — Três Interfaces Integradas (CLI + ANSI TUI + Web Dashboard Embutido)
> Disponibilize no mesmo binário nativo três modos de operação sobre o mesmo motor:
> 1. **CLI Headless**: subcomandos `info`, `capabilities`, `hardware`, `diagnose`, `autofix`, `hosts`, `dns`, `services`, `startup`, `cleaner`, `locks`, `ping`, `rollback` e `apply`, com suporte a `--json`, `--export=.json|.md`, `--dry-run`, `--fast` e `--parallel=N`.
> 2. **TUI Interativa ANSI/VT100 (`tui`)**: menu de terminal sem `ncurses`, compatível com SSH, consoles seriais e sistemas sem servidor gráfico.
> 3. **Servidor HTTP/1.1 + Dashboard Web Embutido (`serve`)**: painel responsivo servido diretamente da memória via sockets puros, permitindo operar o Optimizer a partir de qualquer SO com navegador (inclusive iOS, Android, ChromeOS e acesso remoto).

---

## Prompt 7 — Normalização de Caminhos, Configurações e Automação Schema v2
> Elimine todos os separadores `\` e diretórios Windows hardcoded em `CoreHelper`, `OptionsHelper`, `HostsHelper` e `DiskActivityMonitor`. Respeite a sensibilidade a maiúsculas/minúsculas do sistema de arquivos (`Ordinal` no Linux/BSD vs. `OrdinalIgnoreCase` no Windows/macOS). Crie um esquema universal de templates v2 (`UniversalConfig` / `templates/template-universal.json`) com `Target.OsFamily`, `DryRun`, `Diagnostics`, `Hosts`, `Dns`, `Services` e `Sysctl`, e um catálogo multi-SO (`feed-universal.json`) integrando `winget`, `choco`, `apt`, `dnf`, `pacman`, `flatpak`, `apk`, `brew`, `pkg`, `pkg_add` e `pkgman`.

---

## Prompt 8 — Endurecimento de Segurança, Memória e Correção de Bugs
> Faça uma auditoria completa de bugs e segurança em todo o código C# e C99 e corrija:
> - **Prevenção de Command Injection**: valide rigorosamente IPs, nomes de interfaces, serviços e caminhos antes de montar comandos de shell (`opt_platform.c`, `opt_modules.c` e `PosixPlatformAdapter.cs`, usando aspas simples seguras em `sh -c`).
> - **Prevenção de XSS e CSRF no Dashboard Web**: substitua `innerHTML` por criação segura de nós DOM (`textContent`) em `opt_server.c`, adicione headers `X-Content-Type-Options: nosniff` e `X-Frame-Options: DENY`, e exija `POST` + header `X-Optimizer-Request: 1` em endpoints mutáveis (`/api/autofix` real e `/api/dns/flush`).
> - **Segurança de buffers e JSON válido**: substitua `pos += snprintf(...)` por helper `buf_appendf` com saturação estrita evitando underflow de `size_t`, e passe todos os campos dinâmicos (caminhos Windows com `\`, hostnames, argumentos CLI) por `opt_json_escape`.
> - **Robustez de rede e SO**: implemente `send_all()` para transmissões parciais TCP, timeouts `SO_RCVTIMEO`/`SO_SNDTIMEO` no servidor HTTP, `signal(SIGPIPE, SIG_IGN)` no POSIX, cálculo sem overflow em `QueryPerformanceCounter`, checagem correta de `WIFEXITED`/`WEXITSTATUS` no `pclose`, remoção de backup duplicado no auto-fix de `hosts` e fallback correto de argumentos desconhecidos no `Program.cs`.

---

## Prompt 9 — Build Universal Multiplataforma e Pipeline CI/CD
> Configure scripts e pipelines reproduzíveis para compilar e testar todos os alvos automaticamente: `Makefile` universal, `CMakeLists.txt`, `build.bat` (MSVC `/O2 /W3`), `build.sh` (POSIX `cc`) e workflow `.github/workflows/universal-ci.yaml` executando matriz de build e testes automatizados em Linux, macOS, Windows (nativo + modo `OPT_BARE_C99`) e na solução desktop `Optimizer.sln`.

---

## Prompt 10 — Evolução Futura Recomendada (Próxima Fase)
> Como próxima etapa para unificar ainda mais o ecossistema:
> 1. Migre o projeto C# desktop de `.NET Framework 4.8` + `WinForms` para **.NET 9 (NativeAOT)** + **Avalonia UI**, mantendo a mesma camada `Optimizer/Platform/` e `Optimizer/Diagnostics/`.
> 2. Adicione **autenticação por token efêmero + TLS opcional** e **modo Agente Remoto (SSH/HTTP)** ao servidor `optimizer-uni serve` para diagnosticar e reparar frotas heterogêneas (Linux, macOS, Windows, BSD e containers) a partir de um único painel.
> 3. Adicione testes unitários automatizados (`ctest` / `xUnit`) cobrindo parsers de `hosts`, sanitização de shell, rollback completo e validação de JSON em todos os sistemas da matriz de CI.
