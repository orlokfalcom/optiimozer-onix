using Newtonsoft.Json;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    /// <summary>
    /// Hardened Zero-Dependency Embedded HTTP/1.1 Web Dashboard & REST API Server for Optimizer.exe.
    /// Features: 192-bit CSPRNG ephemeral Bearer token auth, constant-time compare, per-IP rate limiting,
    /// CSP/XFO/nosniff headers, CSRF protection on mutating routes, Prometheus /api/metrics,
    /// /api/health liveness probe, and /api/fleet/scan multi-OS remote orchestration.
    /// </summary>
    internal sealed class EmbeddedDashboardServer : IDisposable {
        sealed class RateBucket {
            internal long WindowStartMs;
            internal int Count;
        }

        sealed class HealthHistoryPoint {
            public string Timestamp { get; set; }
            public int Score { get; set; }
            public int Critical { get; set; }
            public int Warning { get; set; }
        }

        const int RateLimitMax = 60;
        const long RateLimitWindowMs = 10000;

        readonly ConcurrentDictionary<string, RateBucket> _rateBuckets = new ConcurrentDictionary<string, RateBucket>();
        readonly List<HealthHistoryPoint> _healthHistory = new List<HealthHistoryPoint>();
        readonly object _sync = new object();
        TcpListener _listener;
        CancellationTokenSource _cts;
        Task _acceptLoop;
        X509Certificate2 _tlsCert;

        internal bool IsRunning { get; private set; }
        internal bool IsTlsEnabled { get { return _tlsCert != null; } }
        internal string BindHost { get; private set; }
        internal int Port { get; private set; }
        internal string ActiveToken { get; private set; }
        internal string DashboardUrl
        {
            get
            {
                string displayHost = string.Equals(BindHost, "0.0.0.0", StringComparison.Ordinal) ? "127.0.0.1" : (BindHost ?? "127.0.0.1");
                return string.Format(CultureInfo.InvariantCulture, "{0}://{1}:{2}/", IsTlsEnabled ? "https" : "http", displayHost, Port);
            }
        }

        void RecordHealthPoint(DiagnosticReport r)
        {
            if (r == null) return;
            lock (_healthHistory)
            {
                _healthHistory.Add(new HealthHistoryPoint
                {
                    Timestamp = DateTime.Now.ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                    Score = r.HealthScore,
                    Critical = r.CriticalCount,
                    Warning = r.WarningCount
                });
                while (_healthHistory.Count > 24) _healthHistory.RemoveAt(0);
            }
        }

        internal static string GenerateEphemeralToken()
        {
            byte[] raw = new byte[24]; // 192-bit entropy (48 hex chars)
            using (RNGCryptoServiceProvider rng = new RNGCryptoServiceProvider())
            {
                rng.GetBytes(raw);
            }
            StringBuilder sb = new StringBuilder(48);
            for (int i = 0; i < raw.Length; i++) sb.Append(raw[i].ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }

        internal static bool ConstantTimeEquals(string a, string b)
        {
            if (string.IsNullOrEmpty(a) || string.IsNullOrEmpty(b) || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= (a[i] ^ b[i]);
            return diff == 0;
        }

        internal void Start(string bindHost = "127.0.0.1", int port = 8787, string explicitToken = null, bool requireAuth = false, string tlsPfxPath = null, string tlsPassword = null)
        {
            lock (_sync)
            {
                if (IsRunning) return;
                BindHost = string.IsNullOrWhiteSpace(bindHost) ? "127.0.0.1" : bindHost.Trim();
                Port = (port > 0 && port <= 65535) ? port : 8787;

                if (!string.IsNullOrWhiteSpace(tlsPfxPath) && File.Exists(tlsPfxPath))
                {
                    _tlsCert = new X509Certificate2(tlsPfxPath, tlsPassword ?? string.Empty);
                }
                else
                {
                    _tlsCert = null;
                }

                bool allIfaces = string.Equals(BindHost, "0.0.0.0", StringComparison.Ordinal);
                if (!string.IsNullOrWhiteSpace(explicitToken))
                {
                    ActiveToken = explicitToken.Trim();
                }
                else if (requireAuth || allIfaces)
                {
                    ActiveToken = GenerateEphemeralToken();
                }
                else
                {
                    ActiveToken = string.Empty;
                }

                IPAddress addr = allIfaces
                    ? IPAddress.Any
                    : (IPAddress.TryParse(BindHost, out IPAddress parsed) ? parsed : IPAddress.Loopback);

                _listener = new TcpListener(addr, Port);
                _listener.Start(32);
                _cts = new CancellationTokenSource();
                IsRunning = true;
                _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));
            }
        }

        internal void Stop()
        {
            lock (_sync)
            {
                if (!IsRunning) return;
                IsRunning = false;
                try { _cts?.Cancel(); } catch { }
                try { _listener?.Stop(); } catch { }
                _listener = null;
                try { _cts?.Dispose(); } catch { }
                _cts = null;
                try { _tlsCert?.Dispose(); } catch { }
                _tlsCert = null;
            }
        }

        internal void RunBlocking(string bindHost, int port, string explicitToken, bool requireAuth, string tlsPfxPath = null, string tlsPassword = null)
        {
            Start(bindHost, port, explicitToken, requireAuth, tlsPfxPath, tlsPassword);
            Console.WriteLine("Optimizer Desktop Web Dashboard listening on " + DashboardUrl);
            if (!string.IsNullOrEmpty(ActiveToken))
            {
                Console.WriteLine("API Ephemeral Auth Token: " + ActiveToken);
                Console.WriteLine("Pass 'Authorization: Bearer " + ActiveToken + "' or 'X-Optimizer-Token: " + ActiveToken + "' on /api/* requests.");
            }
            using (ManualResetEventSlim quit = new ManualResetEventSlim(false))
            {
                Console.CancelKeyPress += (s, e) => { e.Cancel = true; quit.Set(); };
                quit.Wait();
            }
            Stop();
        }

        public void Dispose()
        {
            Stop();
        }

        async Task AcceptLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                TcpListener listener = _listener;
                if (listener == null) break;
                TcpClient client = null;
                try
                {
                    client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                }
                catch
                {
                    if (ct.IsCancellationRequested) break;
                    continue;
                }

                TcpClient accepted = client;
                Task unused = Task.Run(() => HandleClientAsync(accepted, ct), ct);
            }
        }

        bool CheckRateLimit(string clientIp)
        {
            long now = Environment.TickCount & 0x7FFFFFFF;
            if (_rateBuckets.Count > 512)
            {
                foreach (KeyValuePair<string, RateBucket> kv in _rateBuckets)
                {
                    long age = now - kv.Value.WindowStartMs;
                    if (age < 0 || age >= RateLimitWindowMs) _rateBuckets.TryRemove(kv.Key, out _);
                }
            }
            RateBucket bucket = _rateBuckets.GetOrAdd(clientIp ?? "unknown", _ => new RateBucket { WindowStartMs = now, Count = 0 });
            lock (bucket)
            {
                long elapsed = now - bucket.WindowStartMs;
                if (elapsed < 0 || elapsed >= RateLimitWindowMs)
                {
                    bucket.WindowStartMs = now;
                    bucket.Count = 1;
                    return true;
                }
                if (bucket.Count >= RateLimitMax) return false;
                bucket.Count++;
                return true;
            }
        }

        async Task HandleClientAsync(TcpClient client, CancellationToken ct)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 5000;
                    client.SendTimeout = 5000;
                    string clientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address?.ToString() ?? "127.0.0.1";

                    Stream stream = client.GetStream();
                    SslStream sslStream = null;
                    if (_tlsCert != null)
                    {
                        sslStream = new SslStream(stream, false);
                        await sslStream.AuthenticateAsServerAsync(_tlsCert, false, SslProtocols.Tls12, false).ConfigureAwait(false);
                        stream = sslStream;
                    }
                    using (stream)
                    {
                        byte[] buf = new byte[8192];
                        int totalRead = 0;
                        string raw = string.Empty;
                        using (CancellationTokenSource readCts = CancellationTokenSource.CreateLinkedTokenSource(ct))
                        {
                            readCts.CancelAfter(5000);
                            using (readCts.Token.Register(() => { try { client.Close(); } catch { } }))
                            {
                                while (totalRead < buf.Length)
                                {
                                    int n = await stream.ReadAsync(buf, totalRead, buf.Length - totalRead, readCts.Token).ConfigureAwait(false);
                                    if (n <= 0) break;
                                    totalRead += n;
                                    raw = Encoding.ASCII.GetString(buf, 0, totalRead);
                                    if (raw.IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0 || raw.IndexOf("\n\n", StringComparison.Ordinal) >= 0) break;
                                }
                            }
                        }
                        if (totalRead <= 0) return;
                        string[] lines = raw.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
                        if (lines.Length == 0) return;

                        string[] reqLine = lines[0].Split(' ');
                        if (reqLine.Length < 2)
                        {
                            SendResponse(stream, 400, "Bad Request", "application/json", "{\"error\":\"Bad request\"}");
                            return;
                        }

                        string method = reqLine[0].ToUpperInvariant();
                        string path = reqLine[1];
                        Dictionary<string, string> headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        for (int i = 1; i < lines.Length; i++)
                        {
                            if (string.IsNullOrEmpty(lines[i])) break;
                            int colon = lines[i].IndexOf(':');
                            if (colon > 0)
                            {
                                headers[lines[i].Substring(0, colon).Trim()] = lines[i].Substring(colon + 1).Trim();
                            }
                        }

                        if (method == "GET" && (path == "/" || path == "/index.html"))
                        {
                            SendResponse(stream, 200, "OK", "text/html; charset=utf-8", DashboardHtml);
                            return;
                        }

                        if (method == "GET" && path == "/api/health")
                        {
                            string hJson = JsonConvert.SerializeObject(new { status = "ok", version = Program.GetCurrentVersionTostring(), engine = "Optimizer.exe" });
                            SendResponse(stream, 200, "OK", "application/json", hJson);
                            return;
                        }

                        if (path.StartsWith("/api/", StringComparison.Ordinal))
                        {
                            if (!CheckRateLimit(clientIp))
                            {
                                SendResponse(stream, 429, "Too Many Requests", "application/json", "{\"error\":\"Rate limit exceeded (60 req/10s)\"}");
                                return;
                            }

                            if (!string.IsNullOrEmpty(ActiveToken) && !VerifyToken(headers, ActiveToken))
                            {
                                SendResponse(stream, 401, "Unauthorized", "application/json", "{\"error\":\"Valid Bearer or X-Optimizer-Token required\"}");
                                return;
                            }
                        }

                        if (method == "GET" && path == "/api/info")
                        {
                            PlatformInfo p = PlatformManager.Current;
                            string json = JsonConvert.SerializeObject(new
                            {
                                version = Program.GetCurrentVersionTostring(),
                                family = p.Family.ToString(),
                                osVersion = p.OsVersion,
                                arch = p.Architecture,
                                hostname = Environment.MachineName,
                                initSystem = p.InitSystem,
                                packageManager = p.PackageManager
                            });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        if (method == "GET" && path == "/api/capabilities")
                        {
                            PlatformInfo p = PlatformManager.Current;
                            string json = JsonConvert.SerializeObject(new
                            {
                                family = p.Family.ToString(),
                                capabilities = p.Capabilities.ToString(),
                                mask = (long)p.Capabilities
                            });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        if (method == "GET" && path == "/api/apps/autodetect")
                        {
                            AutoDetectAppsResult ad = OsEssentialsAdvisor.AutoDetectNeededApps();
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(ad, Formatting.Indented));
                            return;
                        }

                        if (method == "GET" && path == "/api/apps/updates")
                        {
                            AppUpdatesReport up = await OsEssentialsAdvisor.CheckInstalledAppUpdatesAsync(ct).ConfigureAwait(false);
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(up));
                            return;
                        }

                        if (method == "GET" && path == "/api/dns/benchmark")
                        {
                            DnsBenchmarkReport bench = await DnsBenchmarkHelper.RunBenchmarkAsync(ct).ConfigureAwait(false);
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(bench));
                            return;
                        }

                        if (method == "GET" && path == "/api/cleanup/preview")
                        {
                            CleanHelper.DeepCleanupSummary clean = CleanHelper.PreviewDeepCleanup();
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(clean));
                            return;
                        }

                        if (method == "GET" && path == "/api/fleet/discover")
                        {
                            List<string> lanNodes = await FleetOrchestrator.DiscoverLanAgentsAsync(Port, ct).ConfigureAwait(false);
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(new { discovered = lanNodes, count = lanNodes.Count }));
                            return;
                        }

                        if (method == "GET" && path == "/api/history")
                        {
                            List<HealthHistoryPoint> snapshot;
                            lock (_healthHistory) snapshot = _healthHistory.ToList();
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(new { history = snapshot }));
                            return;
                        }

                        if (path.StartsWith("/api/profiles/apply", StringComparison.Ordinal))
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            string profName = "work";
                            int pIdx = path.IndexOf("name=", StringComparison.OrdinalIgnoreCase);
                            if (pIdx >= 0)
                            {
                                string tail = path.Substring(pIdx + 5);
                                int amp = tail.IndexOf('&');
                                profName = amp >= 0 ? tail.Substring(0, amp) : tail;
                            }
                            bool dry = path.IndexOf("dry=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            ProfileApplyResult pres = await SystemProfilesManager.ApplyProfileAsync(SystemProfilesManager.ParseProfile(profName), dry, ct).ConfigureAwait(false);
                            SendResponse(stream, 200, "OK", "application/json", JsonConvert.SerializeObject(pres));
                            return;
                        }

                        if (method == "GET" && path.StartsWith("/api/essentials", StringComparison.Ordinal))
                        {
                            string targetOs = "auto";
                            int osIdx = path.IndexOf("os=", StringComparison.OrdinalIgnoreCase);
                            if (osIdx >= 0)
                            {
                                string tail = path.Substring(osIdx + 3);
                                int amp = tail.IndexOf('&');
                                string rawOs = amp >= 0 ? tail.Substring(0, amp) : tail;
                                try { targetOs = Uri.UnescapeDataString(rawOs); } catch { targetOs = rawOs; }
                                if (targetOs.Length > 32) targetOs = targetOs.Substring(0, 32);
                            }
                            OsEssentialsReport ess = OsEssentialsAdvisor.AnalyzeOsFamily(targetOs);
                            SendResponse(stream, 200, "OK", "application/json", OsEssentialsAdvisor.FormatJson(ess));
                            return;
                        }

                        if (method == "GET" && path == "/api/metrics")
                        {
                            DiagnosticScanOptions opts = new DiagnosticScanOptions { FastMode = true, MaxParallelism = 4 };
                            DiagnosticReport report = FaultDetectionEngine.ScanAll(null, ct, opts);
                            string prom = FaultDetectionEngine.FormatPrometheusMetrics(report);
                            SendResponse(stream, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", prom);
                            return;
                        }

                        if (method == "GET" && path.StartsWith("/api/diagnose", StringComparison.Ordinal))
                        {
                            bool fast = path.IndexOf("fast=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            DiagnosticScanOptions opts = new DiagnosticScanOptions { FastMode = fast, MaxParallelism = 4 };
                            DiagnosticReport report = FaultDetectionEngine.ScanAll(null, ct, opts);
                            RecordHealthPoint(report);
                            SendResponse(stream, 200, "OK", "application/json", SerializeDiagReport(report));
                            return;
                        }

                        if (method == "GET" && path == "/api/rollback")
                        {
                            List<RollbackSnapshot> snaps = RollbackManager.GetSnapshots();
                            string json = JsonConvert.SerializeObject(new
                            {
                                checkpoints = snaps.Select(s => new { id = s.Id, ruleId = s.RuleId, target = s.Description, restored = s.Restored, createdAt = s.CreatedAt })
                            });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        // Mutating routes require POST + X-Optimizer-Request: 1
                        if (path.StartsWith("/api/autofix", StringComparison.Ordinal))
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            bool dry = path.IndexOf("dry=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            DiagnosticScanOptions opts = new DiagnosticScanOptions { FastMode = false, DryRun = dry, MaxParallelism = 4 };
                            DiagnosticReport report = FaultDetectionEngine.ScanAll(null, ct, opts);
                            await FaultDetectionEngine.AutoFixAllSafeAsync(report.Findings, null, ct, dry).ConfigureAwait(false);
                            DiagnosticReport updated = FaultDetectionEngine.BuildReport(report.Findings, report.ScanDurationMs);
                            updated.DryRun = dry;
                            updated.WorkerCount = report.WorkerCount;
                            updated.ProbeTimings = report.ProbeTimings;
                            SendResponse(stream, 200, "OK", "application/json", SerializeDiagReport(updated));
                            return;
                        }

                        if (path.StartsWith("/api/repair/definitive", StringComparison.Ordinal))
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            bool dry = path.IndexOf("dry=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            bool fast = path.IndexOf("fast=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            DefinitiveRepairResult res = await FaultDetectionEngine.DefinitiveRepairAsync(
                                includeModerate: true, dryRun: dry, fastMode: fast, progress: null, cancellationToken: ct).ConfigureAwait(false);
                            string json = JsonConvert.SerializeObject(new
                            {
                                dryRun = res.DryRun,
                                beforeScore = res.BeforeScore,
                                afterScore = res.AfterScore,
                                scoreDelta = res.ScoreDelta,
                                repairedCount = res.RepairedCount,
                                verifiedResolved = res.VerifiedResolvedCount,
                                remainingFaults = res.RemainingFaultCount,
                                requiresRestart = res.RequiresRestart,
                                durationMs = res.TotalDurationMs,
                                actionLog = res.ActionLog,
                                healthScore = res.FinalReport != null ? res.FinalReport.HealthScore : res.AfterScore,
                                platform = res.FinalReport != null ? res.FinalReport.PlatformFamily : PlatformManager.Current.Family.ToString(),
                                scanDurationMs = res.TotalDurationMs,
                                criticalCount = res.FinalReport != null ? res.FinalReport.CriticalCount : 0,
                                warningCount = res.FinalReport != null ? res.FinalReport.WarningCount : 0,
                                infoCount = res.FinalReport != null ? res.FinalReport.InfoCount : 0,
                                findings = res.FinalReport != null ? res.FinalReport.Findings.Select(f => new { ruleId = f.RuleId, severity = f.Severity.ToString(), status = f.Status.ToString(), title = f.Title, rootCause = f.RootCause, fixResult = f.FixResultMessage }) : null,
                                probes = res.FinalReport != null ? res.FinalReport.ProbeTimings.Select(p => new { id = p.ProbeId, name = p.ProbeName, skipped = p.Skipped, skipReason = p.SkipReason, durationMs = p.DurationMs, findings = p.FindingsCount }) : null
                            });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        if (path == "/api/dns/flush")
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            bool ok = PlatformManager.Adapter.FlushDnsCache();
                            SendResponse(stream, 200, "OK", "application/json", ok ? "{\"action\":\"flush\",\"ok\":true}" : "{\"action\":\"flush\",\"ok\":false}");
                            return;
                        }

                        if (path == "/api/rollback")
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            RollbackSnapshot latest = RollbackManager.GetLatestRestorableSnapshot();
                            FixOutcome outcome = latest != null ? RollbackManager.RestoreSnapshot(latest.Id) : FixOutcome.Fail("No restorable checkpoint.");
                            string json = JsonConvert.SerializeObject(new { ok = outcome.Succeeded, message = outcome.Summary });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        if (path.StartsWith("/api/fleet/scan", StringComparison.Ordinal))
                        {
                            if (!ValidateMutatingRequest(stream, method, headers)) return;
                            if (!headers.TryGetValue("X-Optimizer-Nodes", out string nodesCsv) || string.IsNullOrWhiteSpace(nodesCsv))
                            {
                                SendResponse(stream, 400, "Bad Request", "application/json", "{\"error\":\"Missing X-Optimizer-Nodes header\"}");
                                return;
                            }
                            string action = path.IndexOf("action=autofix", StringComparison.OrdinalIgnoreCase) >= 0 ? "autofix" : "scan";
                            bool dry = path.IndexOf("dry=1", StringComparison.OrdinalIgnoreCase) >= 0;
                            string[] httpNodes = nodesCsv.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                            FleetReport frep = await FleetOrchestrator.ScanFleetAsync(httpNodes, null, action, ActiveToken, true, dry, ct).ConfigureAwait(false);
                            string json = JsonConvert.SerializeObject(new
                            {
                                nodeCount = frep.NodeCount,
                                reachableCount = frep.ReachableCount,
                                avgHealthScore = frep.AvgHealthScore,
                                minHealthScore = frep.MinHealthScore,
                                totalCritical = frep.TotalCritical,
                                totalWarning = frep.TotalWarning,
                                totalFixed = frep.TotalFixed,
                                durationMs = frep.DurationMs,
                                nodes = frep.Nodes.Select(x => new
                                {
                                    target = x.Target,
                                    transport = x.Transport,
                                    reachable = x.Reachable,
                                    httpStatus = x.HttpStatus,
                                    healthScore = x.HealthScore,
                                    criticalCount = x.CriticalCount,
                                    warningCount = x.WarningCount,
                                    fixedCount = x.FixedCount,
                                    latencyMs = x.LatencyMs,
                                    platform = x.Platform,
                                    hostname = x.Hostname,
                                    error = x.Error
                                })
                            });
                            SendResponse(stream, 200, "OK", "application/json", json);
                            return;
                        }

                        SendResponse(stream, 404, "Not Found", "application/json", "{\"error\":\"Not found\"}");
                    }
                }
                catch { }
            }
        }

        static bool VerifyToken(Dictionary<string, string> headers, string expected)
        {
            if (headers.TryGetValue("Authorization", out string auth) && auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            {
                return ConstantTimeEquals(auth.Substring(7).Trim(), expected);
            }
            if (headers.TryGetValue("X-Optimizer-Token", out string tok))
            {
                return ConstantTimeEquals(tok.Trim(), expected);
            }
            return false;
        }

        static bool ValidateMutatingRequest(Stream stream, string method, Dictionary<string, string> headers)
        {
            if (!string.Equals(method, "POST", StringComparison.Ordinal))
            {
                SendResponse(stream, 405, "Method Not Allowed", "application/json", "{\"error\":\"POST required\"}");
                return false;
            }
            if (!headers.TryGetValue("X-Optimizer-Request", out string csrf) || csrf.Trim() != "1")
            {
                SendResponse(stream, 403, "Forbidden", "application/json", "{\"error\":\"Missing X-Optimizer-Request: 1 header\"}");
                return false;
            }
            return true;
        }

        static string SerializeDiagReport(DiagnosticReport r)
        {
            return JsonConvert.SerializeObject(new
            {
                version = r.OptimizerVersion,
                platform = r.PlatformFamily,
                osVersion = r.OsDetails,
                hostname = Environment.MachineName,
                healthScore = r.HealthScore,
                scanDurationMs = r.ScanDurationMs,
                fastMode = r.FastMode,
                dryRun = r.DryRun,
                workers = r.WorkerCount,
                criticalCount = r.CriticalCount,
                warningCount = r.WarningCount,
                infoCount = r.InfoCount,
                fixedCount = r.FixedCount,
                findings = r.Findings.Select(f => new
                {
                    ruleId = f.RuleId,
                    category = f.Category.ToString(),
                    severity = f.Severity.ToString(),
                    status = f.Status.ToString(),
                    title = f.Title,
                    rootCause = f.RootCause,
                    evidence = f.Evidence,
                    action = f.RecommendedAction,
                    fixResult = f.FixResultMessage,
                    rollbackId = f.RollbackId
                }),
                probes = r.ProbeTimings.Select(p => new
                {
                    id = p.ProbeId,
                    name = p.ProbeName,
                    heavy = p.Heavy,
                    skipped = p.Skipped,
                    durationMs = p.DurationMs,
                    findings = p.FindingsCount,
                    skipReason = p.SkipReason
                })
            });
        }

        static void SendResponse(Stream stream, int status, string statusText, string contentType, string body)
        {
            byte[] bodyBytes = Encoding.UTF8.GetBytes(body ?? string.Empty);
            string header = string.Format(CultureInfo.InvariantCulture,
                "HTTP/1.1 {0} {1}\r\n" +
                "Content-Type: {2}\r\n" +
                "Content-Length: {3}\r\n" +
                "X-Content-Type-Options: nosniff\r\n" +
                "X-Frame-Options: DENY\r\n" +
                "Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'\r\n" +
                "Permissions-Policy: geolocation=(), microphone=(), camera=()\r\n" +
                "Referrer-Policy: no-referrer\r\n" +
                "Cache-Control: no-store\r\n" +
                "Connection: close\r\n\r\n",
                status, statusText, contentType, bodyBytes.Length);
            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
            stream.Write(headerBytes, 0, headerBytes.Length);
            if (bodyBytes.Length > 0) stream.Write(bodyBytes, 0, bodyBytes.Length);
            stream.Flush();
        }

        const string DashboardHtml =
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
            "<title>Optimizer Desktop & Universal Dashboard</title>" +
            "<style>" +
            "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#141418;color:#f2f2f7;margin:0;padding:24px}" +
            ".wrap{max-width:1060px;margin:0 auto}.card{background:#1f1f26;border:1px solid #32323e;border-radius:10px;padding:18px;margin-bottom:16px}" +
            ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin-bottom:16px}" +
            ".stat{background:#252530;border-radius:8px;padding:14px}.stat small{color:#a0a0b4;display:block}.stat strong{font-size:22px;color:#b888ff}" +
            "button{background:#8b5cf6;color:#fff;border:0;border-radius:6px;padding:9px 14px;cursor:pointer;margin:0 8px 8px 0;font-weight:600}" +
            "button.sec{background:#2e2e3b}button:hover{filter:brightness(1.1)}" +
            "input{background:#121218;color:#f2f2f7;border:1px solid #3c3c4c;border-radius:6px;padding:8px 10px;width:300px;margin-right:8px}" +
            ".row{padding:10px;border-bottom:1px solid #2e2e3b}.row:last-child{border-bottom:0}" +
            ".pill{display:inline-block;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:700;margin-right:8px}" +
            ".Critical{background:#5a1d24;color:#ff99a4}.Warning{background:#554016;color:#fce100}.Info{background:#24345a;color:#99c2ff}.Fixed{background:#164a22;color:#6ccb5f}" +
            "</style></head><body><div class=\"wrap\">" +
            "<h1>Optimizer Universal Dashboard (Desktop Embedded Server)</h1>" +
            "<div class=\"grid\">" +
            "<div class=\"stat\"><small>Platform</small><strong id=\"s-plat\">...</strong></div>" +
            "<div class=\"stat\"><small>Health Score</small><strong id=\"s-score\">-</strong></div>" +
            "<div class=\"stat\"><small>Active Faults</small><strong id=\"s-faults\">0</strong></div>" +
            "<div class=\"stat\"><small>Scan Time</small><strong id=\"s-ms\">-</strong></div>" +
            "<div class=\"stat\"><small>Probes</small><strong id=\"s-probes\">-</strong></div>" +
            "</div>" +
            "<div class=\"card\">" +
            "<div style=\"margin-bottom:10px\"><input id=\"tok\" type=\"password\" placeholder=\"Auth Token (if --auth enabled)\"></div>" +
            "<button id=\"b-scan\">Full Scan (48 Probes)</button>" +
            "<button id=\"b-fast\" class=\"sec\">Fast Scan</button>" +
            "<button id=\"b-ess\" class=\"sec\">OS Essentials</button>" +
            "<button id=\"b-dnsb\" class=\"sec\">DNS Benchmark</button>" +
            "<button id=\"b-dry\" class=\"sec\">Simulate Auto-Fix</button>" +
            "<button id=\"b-fix\">Auto-Fix Safe</button>" +
            "<button id=\"b-def\">Definitive Full Repair</button>" +
            "<button id=\"b-dns\" class=\"sec\">Flush DNS</button>" +
            "<button id=\"b-rb\" class=\"sec\">Rollback Checkpoints</button>" +
            "<div id=\"status\" style=\"margin-top:8px;color:#a0a0b4\">Ready.</div>" +
            "</div>" +
            "<div class=\"card\"><h3>Health Score Trend</h3><div id=\"trend\"></div></div>" +
            "<div class=\"card\"><h3>Findings</h3><div id=\"findings\"></div></div>" +
            "<div class=\"card\"><h3>OS Essential Apps & Readiness</h3><div id=\"essentials\"></div></div>" +
            "<div class=\"card\"><h3>Probe Telemetry</h3><div id=\"probes\"></div></div>" +
            "<div class=\"card\"><h3>Multi-Node Fleet Orchestrator</h3>" +
            "<div style=\"margin-bottom:10px\"><input id=\"fnodes\" style=\"width:440px\" placeholder=\"http://127.0.0.1:8787,http://10.0.0.2:8787\">" +
            "<button id=\"b-fscan\" class=\"sec\">Scan Fleet</button><button id=\"b-ffix\" class=\"sec\">Simulate Fleet Fix</button></div>" +
            "<div id=\"fleet\"></div></div>" +
            "<div class=\"card\"><h3>Rollback Checkpoints</h3><div id=\"rollbacks\"></div></div>" +
            "</div><script>" +
            "function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n;}" +
            "function hdrs(isPost,extra){const h=Object.assign({},extra||{});if(isPost)h['X-Optimizer-Request']='1';const t=document.getElementById('tok').value.trim();if(t)h['Authorization']='Bearer '+t;return h;}" +
            "function renderReport(r){" +
            "document.getElementById('s-plat').textContent=r.platform;" +
            "document.getElementById('s-score').textContent=r.healthScore+'/100';" +
            "document.getElementById('s-faults').textContent=String(r.criticalCount+r.warningCount+r.infoCount);" +
            "document.getElementById('s-ms').textContent=r.scanDurationMs+' ms';" +
            "document.getElementById('s-probes').textContent=String((r.probes||[]).length);" +
            "const fl=document.getElementById('findings');fl.replaceChildren();" +
            "if(!r.findings||r.findings.length===0){fl.appendChild(el('div','row','No faults detected.'));}" +
            "else{r.findings.forEach(f=>{const row=el('div','row');row.appendChild(el('span','pill '+(f.status==='Fixed'?'Fixed':f.severity),f.status==='Fixed'?'FIXED':f.severity));" +
            "row.appendChild(el('strong','',f.title+' ['+f.ruleId+']'));" +
            "row.appendChild(el('div','',f.rootCause+(f.fixResult?' -> '+f.fixResult:'')));fl.appendChild(row);});}" +
            "const pl=document.getElementById('probes');pl.replaceChildren();" +
            "(r.probes||[]).forEach(p=>{pl.appendChild(el('div','row',p.name+' — '+(p.skipped?('Skipped: '+p.skipReason):(p.durationMs+' ms ('+p.findings+' finding(s))'))));});" +
            "}" +
            "function renderFleet(f){const box=document.getElementById('fleet');box.replaceChildren();" +
            "box.appendChild(el('div','row','Fleet Health: avg '+f.avgHealthScore+'/100 (min '+f.minHealthScore+') — '+f.reachableCount+'/'+f.nodeCount+' reachable ('+f.durationMs+' ms)'));" +
            "(f.nodes||[]).forEach(n=>{box.appendChild(el('div','row',n.target+' ['+(n.platform||'?')+'] — '+(n.reachable?('Score '+n.healthScore+'/100, '+n.criticalCount+' crit, '+n.latencyMs+' ms'):('OFFLINE: '+n.error))));});}" +
            "function renderEssentials(e){const box=document.getElementById('essentials');box.replaceChildren();" +
            "box.appendChild(el('div','row','OS: '+e.PlatformFamily+' ('+e.PackageManager+') — Readiness: '+e.ReadinessScore+'% ('+e.InstalledCount+'/'+e.TotalEssentials+' installed)'));" +
            "(e.Apps||[]).forEach(a=>{const row=el('div','row');row.appendChild(el('span','pill '+(a.Installed?'Fixed':'Warning'),a.Installed?'INSTALLED':'MISSING'));" +
            "row.appendChild(el('strong','',a.Name+' ['+a.Category+']'));row.appendChild(el('div','',a.WhyNeeded+(a.Installed?'':' -> '+a.InstallCommand)));box.appendChild(row);});}" +
            "function renderTrend(pts){const box=document.getElementById('trend');box.replaceChildren();" +
            "if(!pts||pts.length===0){box.appendChild(el('div','row','Run scans to plot health score trend.'));return;}" +
            "const ns='http://www.w3.org/2000/svg';const svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 600 90');svg.setAttribute('style','width:100%;height:90px;background:#16161d;border-radius:6px');" +
            "const poly=document.createElementNS(ns,'polyline');poly.setAttribute('fill','none');poly.setAttribute('stroke','#8b5cf6');poly.setAttribute('stroke-width','3');" +
            "const coords=pts.map((p,i)=>{const x=pts.length===1?300:(20+i*(560/(pts.length-1)));const y=80-(Math.max(0,Math.min(100,p.Score))*0.7);return x.toFixed(1)+','+y.toFixed(1);}).join(' ');" +
            "poly.setAttribute('points',coords);svg.appendChild(poly);box.appendChild(svg);}" +
            "async function api(url,method,extra){document.getElementById('status').textContent='Running '+url+'...';" +
            "const res=await fetch(url,{method:method||'GET',headers:hdrs(method==='POST',extra)});const j=await res.json();" +
            "if(j.healthScore!==undefined){renderReport(j);api('/api/history','GET');}" +
            "if(j.history!==undefined)renderTrend(j.history);" +
            "if(j.Results!==undefined){const box=document.getElementById('findings');box.replaceChildren();" +
            "j.Results.forEach(d=>box.appendChild(el('div','row',d.Provider+' ('+d.PrimaryIpv4+') — '+(d.Reachable?(d.AvgLatencyMs+' ms avg'):'UNREACHABLE'))));}" +
            "if(j.Apps!==undefined)renderEssentials(j);" +
            "if(j.nodes!==undefined)renderFleet(j);" +
            "if(j.checkpoints){const rl=document.getElementById('rollbacks');rl.replaceChildren();" +
            "if(j.checkpoints.length===0)rl.appendChild(el('div','row','No rollback checkpoints.'));" +
            "else j.checkpoints.forEach(c=>rl.appendChild(el('div','row',c.id+' -> '+c.target)));}" +
            "document.getElementById('status').textContent='Completed '+url+' ('+res.status+')';}" +
            "document.getElementById('b-scan').onclick=()=>api('/api/diagnose','GET');" +
            "document.getElementById('b-fast').onclick=()=>api('/api/diagnose?fast=1','GET');" +
            "document.getElementById('b-ess').onclick=()=>api('/api/essentials','GET');" +
            "document.getElementById('b-dnsb').onclick=()=>api('/api/dns/benchmark','GET');" +
            "document.getElementById('b-dry').onclick=()=>api('/api/autofix?dry=1','POST');" +
            "document.getElementById('b-fix').onclick=()=>api('/api/autofix','POST');" +
            "document.getElementById('b-def').onclick=()=>api('/api/repair/definitive','POST');" +
            "document.getElementById('b-dns').onclick=()=>api('/api/dns/flush','POST');" +
            "document.getElementById('b-rb').onclick=()=>api('/api/rollback','GET');" +
            "document.getElementById('b-fscan').onclick=()=>api('/api/fleet/scan','POST',{'X-Optimizer-Nodes':document.getElementById('fnodes').value.trim()});" +
            "document.getElementById('b-ffix').onclick=()=>api('/api/fleet/scan?action=autofix&dry=1','POST',{'X-Optimizer-Nodes':document.getElementById('fnodes').value.trim()});" +
            "api('/api/diagnose?fast=1','GET');api('/api/rollback','GET');" +
            "</script></body></html>";
    }
}
