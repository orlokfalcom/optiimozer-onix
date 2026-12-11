using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    public sealed class FleetNodeResult {
        public string Target { get; set; }
        public string Transport { get; set; }
        public bool Reachable { get; set; }
        public int HttpStatus { get; set; }
        public int HealthScore { get; set; }
        public int CriticalCount { get; set; }
        public int WarningCount { get; set; }
        public int FixedCount { get; set; }
        public long LatencyMs { get; set; }
        public string Platform { get; set; }
        public string Hostname { get; set; }
        public string Error { get; set; }
    }

    public sealed class FleetReport {
        public DateTime GeneratedAt { get; set; }
        public int NodeCount { get; set; }
        public int ReachableCount { get; set; }
        public int AvgHealthScore { get; set; }
        public int MinHealthScore { get; set; }
        public int TotalCritical { get; set; }
        public int TotalWarning { get; set; }
        public int TotalFixed { get; set; }
        public long DurationMs { get; set; }
        public List<FleetNodeResult> Nodes { get; set; } = new List<FleetNodeResult>();
    }

    /// <summary>
    /// Parallel Multi-OS Remote Fleet Agent Orchestrator (HTTP/HTTPS + SSH).
    /// Queries remote Optimizer Universal agents across Windows, Linux, macOS, BSD, and containers.
    /// </summary>
    internal static class FleetOrchestrator {
        static FleetOrchestrator()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
            catch { }
        }

        internal static bool IsSafeHttpUrl(string url, out Uri parsed)
        {
            parsed = null;
            if (string.IsNullOrWhiteSpace(url)) return false;
            string trimmed = url.Trim();
            foreach (char c in trimmed)
            {
                if (c <= 0x20 || c == 0x7F) return false;
            }
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri u)) return false;
            if (!string.Equals(u.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
                !string.Equals(u.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            if (string.IsNullOrWhiteSpace(u.Host) || u.Port <= 0 || u.Port > 65535) return false;
            parsed = u;
            return true;
        }

        internal static bool IsSafeSshTarget(string target)
        {
            if (string.IsNullOrWhiteSpace(target)) return false;
            string s = target.Trim();
            if (s.Length > 128 || s[0] == '-') return false;
            int atCount = 0;
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c == '@')
                {
                    atCount++;
                    if (atCount > 1 || i == 0 || i == s.Length - 1 || s[i + 1] == '-') return false;
                }
                else if (!(char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_' || c == ':'))
                {
                    return false;
                }
            }
            return true;
        }

        internal static bool IsSafeToken(string token)
        {
            if (string.IsNullOrEmpty(token) || token.Length > 128) return false;
            foreach (char c in token)
            {
                if (c <= 0x20 || c >= 0x7F) return false;
            }
            return true;
        }

        internal static async Task<FleetReport> ScanFleetAsync(
            IEnumerable<string> httpTargets,
            IEnumerable<string> sshTargets,
            string action = "scan",
            string authToken = null,
            bool fastMode = true,
            bool dryRun = true,
            CancellationToken ct = default(CancellationToken))
        {
            Stopwatch totalSw = Stopwatch.StartNew();
            List<Tuple<string, bool>> work = new List<Tuple<string, bool>>();

            if (httpTargets != null)
            {
                foreach (string raw in httpTargets)
                {
                    if (!string.IsNullOrWhiteSpace(raw)) work.Add(Tuple.Create(raw.Trim(), false));
                }
            }
            if (sshTargets != null)
            {
                foreach (string raw in sshTargets)
                {
                    if (!string.IsNullOrWhiteSpace(raw)) work.Add(Tuple.Create(raw.Trim(), true));
                }
            }

            ConcurrentBag<FleetNodeResult> results = new ConcurrentBag<FleetNodeResult>();
            using (SemaphoreSlim gate = new SemaphoreSlim(8, 8))
            {
                List<Task> tasks = new List<Task>(work.Count);
                foreach (Tuple<string, bool> item in work)
                {
                    Tuple<string, bool> current = item;
                    tasks.Add(Task.Run(async () =>
                    {
                        await gate.WaitAsync(ct).ConfigureAwait(false);
                        try
                        {
                            FleetNodeResult r = current.Item2
                                ? QuerySshNode(current.Item1, action, fastMode, dryRun, ct)
                                : QueryHttpNode(current.Item1, action, authToken, fastMode, dryRun, ct);
                            results.Add(r);
                        }
                        finally
                        {
                            gate.Release();
                        }
                    }, ct));
                }
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }

            totalSw.Stop();
            List<FleetNodeResult> ordered = results.OrderBy(n => n.Target, StringComparer.OrdinalIgnoreCase).ToList();
            List<FleetNodeResult> reachable = ordered.Where(n => n.Reachable).ToList();

            return new FleetReport
            {
                GeneratedAt = DateTime.Now,
                NodeCount = ordered.Count,
                ReachableCount = reachable.Count,
                AvgHealthScore = reachable.Count > 0 ? (int)Math.Round(reachable.Average(n => n.HealthScore)) : 0,
                MinHealthScore = reachable.Count > 0 ? reachable.Min(n => n.HealthScore) : 0,
                TotalCritical = reachable.Sum(n => n.CriticalCount),
                TotalWarning = reachable.Sum(n => n.WarningCount),
                TotalFixed = reachable.Sum(n => n.FixedCount),
                DurationMs = totalSw.ElapsedMilliseconds,
                Nodes = ordered
            };
        }

        static FleetNodeResult QueryHttpNode(string targetUrl, string action, string authToken, bool fastMode, bool dryRun, CancellationToken ct)
        {
            FleetNodeResult res = new FleetNodeResult { Target = targetUrl, Transport = "http" };
            Stopwatch sw = Stopwatch.StartNew();

            if (!IsSafeHttpUrl(targetUrl, out Uri baseUri))
            {
                res.Error = "Invalid or unsafe HTTP/HTTPS URL";
                return res;
            }

            bool isPost = string.Equals(action, "autofix", StringComparison.OrdinalIgnoreCase);
            string route;
            if (isPost)
            {
                route = dryRun ? "/api/autofix?dry=1" : "/api/autofix";
            }
            else if (string.Equals(action, "info", StringComparison.OrdinalIgnoreCase))
            {
                route = "/api/info";
            }
            else
            {
                route = fastMode ? "/api/diagnose?fast=1" : "/api/diagnose";
            }

            try
            {
                Uri fullUri = new Uri(baseUri.GetLeftPart(UriPartial.Authority) + route);
                HttpWebRequest req = (HttpWebRequest)WebRequest.Create(fullUri);
                req.Method = isPost ? "POST" : "GET";
                req.Timeout = 8000;
                req.ReadWriteTimeout = 8000;
                req.UserAgent = "Optimizer/" + Program.GetCurrentVersionTostring();
                if (isPost)
                {
                    req.Headers["X-Optimizer-Request"] = "1";
                    req.ContentLength = 0;
                }
                if (IsSafeToken(authToken))
                {
                    req.Headers["Authorization"] = "Bearer " + authToken;
                }

                using (ct.Register(() => { try { req.Abort(); } catch { } }))
                using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                {
                    res.HttpStatus = (int)resp.StatusCode;
                    using (Stream s = resp.GetResponseStream())
                    using (StreamReader sr = new StreamReader(s, Encoding.UTF8))
                    {
                        string body = sr.ReadToEnd();
                        bool parsedOk = ParseNodeJson(body, res);
                        res.Reachable = res.HttpStatus == 200 && parsedOk;
                    }
                }
            }
            catch (WebException wex)
            {
                if (wex.Response is HttpWebResponse errResp)
                {
                    res.HttpStatus = (int)errResp.StatusCode;
                    res.Error = "HTTP " + res.HttpStatus + " " + errResp.StatusDescription;
                    errResp.Dispose();
                }
                else
                {
                    res.Error = wex.Message;
                }
            }
            catch (Exception ex)
            {
                res.Error = ex.Message;
            }
            finally
            {
                sw.Stop();
                res.LatencyMs = sw.ElapsedMilliseconds;
            }

            return res;
        }

        static FleetNodeResult QuerySshNode(string target, string action, bool fastMode, bool dryRun, CancellationToken ct)
        {
            FleetNodeResult res = new FleetNodeResult { Target = target, Transport = "ssh" };
            Stopwatch sw = Stopwatch.StartNew();

            if (!IsSafeSshTarget(target))
            {
                res.Error = "Rejected unsafe SSH target";
                return res;
            }

            string remoteCmd;
            if (string.Equals(action, "autofix", StringComparison.OrdinalIgnoreCase))
            {
                remoteCmd = "optimizer-uni autofix --json" + (dryRun ? " --dry-run" : string.Empty);
            }
            else if (string.Equals(action, "info", StringComparison.OrdinalIgnoreCase))
            {
                remoteCmd = "optimizer-uni info --json";
            }
            else
            {
                remoteCmd = "optimizer-uni diagnose --json" + (fastMode ? " --fast" : string.Empty);
            }

            string cmd = string.Format(CultureInfo.InvariantCulture,
                "ssh -o BatchMode=yes -o ConnectTimeout=5 -- {0} \"{1}\"", target, remoteCmd);
            CommandResult cr = Utilities.RunCommandWithOutput(cmd, 15000, ct);
            sw.Stop();
            res.LatencyMs = sw.ElapsedMilliseconds;

            if (!cr.TimedOut && (cr.ExitCode == 0 || cr.ExitCode == 2) && !string.IsNullOrWhiteSpace(cr.StdOut))
            {
                int brace = cr.StdOut.IndexOf('{');
                if (brace >= 0)
                {
                    res.HttpStatus = 200;
                    res.Reachable = ParseNodeJson(cr.StdOut.Substring(brace), res);
                    return res;
                }
            }

            res.Error = cr.TimedOut ? "SSH timed out" : ("SSH exit " + cr.ExitCode + ": " + (string.IsNullOrWhiteSpace(cr.StdErr) ? cr.StdOut : cr.StdErr));
            return res;
        }

        static bool ParseNodeJson(string json, FleetNodeResult res)
        {
            if (string.IsNullOrWhiteSpace(json))
            {
                res.Error = "Empty JSON response";
                return false;
            }
            try
            {
                JObject obj = JObject.Parse(json);
                res.HealthScore = (int?)obj["healthScore"] ?? (int?)obj["HealthScore"] ?? 100;
                res.CriticalCount = (int?)obj["criticalCount"] ?? (int?)obj["CriticalCount"] ?? 0;
                res.WarningCount = (int?)obj["warningCount"] ?? (int?)obj["WarningCount"] ?? 0;
                res.FixedCount = (int?)obj["fixedCount"] ?? (int?)obj["FixedCount"] ?? 0;
                res.Platform = (string)obj["platform"] ?? (string)obj["PlatformFamily"] ?? (string)obj["family"] ?? (string)obj["Family"] ?? string.Empty;
                res.Hostname = (string)obj["hostname"] ?? (string)obj["MachineName"] ?? string.Empty;
                return true;
            }
            catch (Exception ex)
            {
                res.Error = "JSON parse error: " + ex.Message;
                return false;
            }
        }

        internal static string FormatJson(FleetReport report)
        {
            return JsonConvert.SerializeObject(report, Formatting.Indented);
        }

        /// <summary>
        /// Auto-discovers remote Optimizer / optimizer-uni HTTP agents across the local /24 IPv4 LAN subnet
        /// by probing GET /api/health in parallel with bounded concurrency (32 workers, 350ms timeout).
        /// </summary>
        internal static async Task<List<string>> DiscoverLanAgentsAsync(int port = 8787, CancellationToken ct = default(CancellationToken))
        {
            ConcurrentBag<string> found = new ConcurrentBag<string>();
            HashSet<string> candidates = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            candidates.Add("127.0.0.1");

            try
            {
                foreach (System.Net.NetworkInformation.NetworkInterface nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up ||
                        nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback) continue;
                    foreach (System.Net.NetworkInformation.UnicastIPAddressInformation ua in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address == null || ua.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                        byte[] bytes = ua.Address.GetAddressBytes();
                        if (bytes.Length != 4) continue;
                        if (bytes[0] == 169 && bytes[1] == 254) continue;
                        string prefix = string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.", bytes[0], bytes[1], bytes[2]);
                        for (int host = 1; host <= 254; host++) candidates.Add(prefix + host);
                        break; // Scan primary LAN /24 to keep discovery fast (< 2s)
                    }
                    if (candidates.Count > 2) break;
                }
            }
            catch { }

            using (SemaphoreSlim gate = new SemaphoreSlim(32, 32))
            {
                List<Task> tasks = new List<Task>(candidates.Count);
                foreach (string ip in candidates)
                {
                    string curIp = ip;
                    tasks.Add(Task.Run(async () =>
                    {
                        await gate.WaitAsync(ct).ConfigureAwait(false);
                        try
                        {
                            using (System.Net.Sockets.TcpClient tcp = new System.Net.Sockets.TcpClient())
                            {
                                Task conn = tcp.ConnectAsync(curIp, port);
                                Task done = await Task.WhenAny(conn, Task.Delay(280, ct)).ConfigureAwait(false);
                                if (done == conn && tcp.Connected)
                                {
                                    string url = string.Format(CultureInfo.InvariantCulture, "http://{0}:{1}", curIp, port);
                                    try
                                    {
                                        HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url + "/api/health");
                                        req.Method = "GET";
                                        req.Timeout = 500;
                                        using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                                        {
                                            if ((int)resp.StatusCode == 200) found.Add(url);
                                        }
                                    }
                                    catch { }
                                }
                            }
                        }
                        catch { }
                        finally
                        {
                            gate.Release();
                        }
                    }, ct));
                }
                await Task.WhenAll(tasks).ConfigureAwait(false);
            }

            return found.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList();
        }

        internal static string FormatMarkdown(FleetReport report)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("# Optimizer Universal Fleet Report");
            sb.AppendLine();
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Nodes:** {0}/{1} reachable\n", report.ReachableCount, report.NodeCount);
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Fleet Health:** avg {0}/100 (min {1}/100)\n", report.AvgHealthScore, report.MinHealthScore);
            sb.AppendFormat(CultureInfo.InvariantCulture, "- **Totals:** {0} critical, {1} warning, {2} fixed ({3} ms)\n\n",
                report.TotalCritical, report.TotalWarning, report.TotalFixed, report.DurationMs);
            sb.AppendLine("| Target | Transport | Platform | Hostname | Score | Crit | Warn | Latency (ms) | Status |");
            sb.AppendLine("| --- | --- | --- | --- | ---: | ---: | ---: | ---: | --- |");
            foreach (FleetNodeResult n in report.Nodes)
            {
                sb.AppendFormat(CultureInfo.InvariantCulture, "| {0} | {1} | {2} | {3} | {4} | {5} | {6} | {7} | {8} |\n",
                    n.Target,
                    n.Transport,
                    string.IsNullOrEmpty(n.Platform) ? "-" : n.Platform,
                    string.IsNullOrEmpty(n.Hostname) ? "-" : n.Hostname,
                    n.HealthScore,
                    n.CriticalCount,
                    n.WarningCount,
                    n.LatencyMs,
                    n.Reachable ? "OK" : (string.IsNullOrEmpty(n.Error) ? "OFFLINE" : n.Error));
            }
            return sb.ToString();
        }
    }
}
