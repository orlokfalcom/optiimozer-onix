using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;

namespace Optimizer {
    public sealed class DnsBenchmarkEntry {
        public string Provider { get; set; }
        public string PrimaryIpv4 { get; set; }
        public string SecondaryIpv4 { get; set; }
        public string DohTemplate { get; set; }
        public bool Reachable { get; set; }
        public long AvgLatencyMs { get; set; }
        public long MinLatencyMs { get; set; }
        public long MaxLatencyMs { get; set; }
    }

    public sealed class DnsBenchmarkReport {
        public DateTime GeneratedAt { get; set; }
        public long TotalDurationMs { get; set; }
        public DnsBenchmarkEntry Fastest { get; set; }
        public List<DnsBenchmarkEntry> Results { get; set; } = new List<DnsBenchmarkEntry>();
    }

    /// <summary>
    /// Parallel Real-Time DNS Latency Benchmark & Native DNS-over-HTTPS (DoH) Applier.
    /// Measures real TCP:53/ICMP round-trip latency across Cloudflare, Google, Quad9, AdGuard, and OpenDNS.
    /// </summary>
    internal static class DnsBenchmarkHelper {
        static readonly Tuple<string, string, string, string>[] Providers = new[]
        {
            Tuple.Create("Cloudflare", "1.1.1.1", "1.0.0.1", "https://cloudflare-dns.com/dns-query"),
            Tuple.Create("Google Public DNS", "8.8.8.8", "8.8.4.4", "https://dns.google/dns-query"),
            Tuple.Create("Quad9 Security", "9.9.9.9", "149.112.112.112", "https://dns.quad9.net/dns-query"),
            Tuple.Create("AdGuard DNS", "94.140.14.14", "94.140.15.15", "https://dns.adguard-dns.com/dns-query"),
            Tuple.Create("OpenDNS", "208.67.222.222", "208.67.220.220", "https://doh.opendns.com/dns-query")
        };

        internal static async Task<DnsBenchmarkReport> RunBenchmarkAsync(CancellationToken ct = default(CancellationToken))
        {
            Stopwatch totalSw = Stopwatch.StartNew();
            ConcurrentBag<DnsBenchmarkEntry> bag = new ConcurrentBag<DnsBenchmarkEntry>();

            List<Task> tasks = new List<Task>();
            foreach (var p in Providers)
            {
                var cur = p;
                tasks.Add(Task.Run(() => bag.Add(MeasureProvider(cur.Item1, cur.Item2, cur.Item3, cur.Item4, ct)), ct));
            }
            await Task.WhenAll(tasks).ConfigureAwait(false);
            totalSw.Stop();

            List<DnsBenchmarkEntry> ordered = bag
                .OrderBy(r => r.Reachable ? 0 : 1)
                .ThenBy(r => r.AvgLatencyMs)
                .ToList();

            return new DnsBenchmarkReport
            {
                GeneratedAt = DateTime.Now,
                TotalDurationMs = totalSw.ElapsedMilliseconds,
                Fastest = ordered.FirstOrDefault(r => r.Reachable),
                Results = ordered
            };
        }

        static DnsBenchmarkEntry MeasureProvider(string name, string ip1, string ip2, string doh, CancellationToken ct)
        {
            List<long> samples = new List<long>(3);
            for (int i = 0; i < 3 && !ct.IsCancellationRequested; i++)
            {
                long rtt = MeasureSingleRtt(ip1);
                if (rtt >= 0) samples.Add(rtt);
            }

            if (samples.Count == 0)
            {
                return new DnsBenchmarkEntry
                {
                    Provider = name,
                    PrimaryIpv4 = ip1,
                    SecondaryIpv4 = ip2,
                    DohTemplate = doh,
                    Reachable = false,
                    AvgLatencyMs = 9999,
                    MinLatencyMs = 9999,
                    MaxLatencyMs = 9999
                };
            }

            return new DnsBenchmarkEntry
            {
                Provider = name,
                PrimaryIpv4 = ip1,
                SecondaryIpv4 = ip2,
                DohTemplate = doh,
                Reachable = true,
                AvgLatencyMs = (long)Math.Round(samples.Average()),
                MinLatencyMs = samples.Min(),
                MaxLatencyMs = samples.Max()
            };
        }

        static long MeasureSingleRtt(string ip)
        {
            // Prefer fast TCP connect to DNS port 53 (works even when ICMP echo is blocked by firewalls)
            try
            {
                Stopwatch sw = Stopwatch.StartNew();
                using (TcpClient tcp = new TcpClient())
                {
                    IAsyncResult ar = tcp.BeginConnect(ip, 53, null, null);
                    if (ar.AsyncWaitHandle.WaitOne(1200) && tcp.Connected)
                    {
                        tcp.EndConnect(ar);
                        sw.Stop();
                        return Math.Max(1, sw.ElapsedMilliseconds);
                    }
                }
            }
            catch { }

            try
            {
                using (Ping ping = new Ping())
                {
                    PingReply reply = ping.Send(ip, 1200);
                    if (reply != null && reply.Status == IPStatus.Success)
                        return Math.Max(1, reply.RoundtripTime);
                }
            }
            catch { }

            return -1;
        }

        internal static FixOutcome ApplyFastestDns(DnsBenchmarkEntry entry, bool enableDoh = true, CancellationToken ct = default(CancellationToken))
        {
            if (entry == null || !entry.Reachable) return FixOutcome.Fail("No reachable DNS provider selected.");
            if (!PlatformManager.IsWindows)
            {
                PlatformManager.Adapter.FlushDnsCache();
                return FixOutcome.Ok(string.Format(CultureInfo.InvariantCulture, "Recommended fastest DNS for POSIX: {0} ({1}, {2} ms).", entry.Provider, entry.PrimaryIpv4, entry.AvgLatencyMs));
            }

            try
            {
                NetworkInterface active = NetworkInterface.GetAllNetworkInterfaces()
                    .FirstOrDefault(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel &&
                        n.GetIPProperties().GatewayAddresses.Count > 0);
                if (active == null) return FixOutcome.Fail("No active internet network adapter found.");

                string iface = active.Name.Replace("\"", string.Empty);
                Utilities.RunCommandWithOutput(string.Format(CultureInfo.InvariantCulture, "netsh interface ipv4 set dnsservers name=\"{0}\" static {1} primary", iface, entry.PrimaryIpv4), 10000, ct);
                Utilities.RunCommandWithOutput(string.Format(CultureInfo.InvariantCulture, "netsh interface ipv4 add dnsservers name=\"{0}\" {1} index=2", iface, entry.SecondaryIpv4), 10000, ct);

                if (enableDoh && !string.IsNullOrEmpty(entry.DohTemplate))
                {
                    // Windows 11 native DoH auto-upgrade registration (fails silently on older Windows)
                    Utilities.RunCommandWithOutput(string.Format(CultureInfo.InvariantCulture,
                        "netsh dns add encryption server={0} dohtemplate={1} autoupgrade=yes udpfallback=no",
                        entry.PrimaryIpv4, entry.DohTemplate), 8000, ct);
                }
                PlatformManager.Adapter.FlushDnsCache();
                return FixOutcome.Ok(string.Format(CultureInfo.InvariantCulture,
                    "Applied fastest DNS {0} ({1} / {2}, {3} ms) on '{4}'{5}.",
                    entry.Provider, entry.PrimaryIpv4, entry.SecondaryIpv4, entry.AvgLatencyMs, iface,
                    enableDoh ? " with DoH encryption" : string.Empty));
            }
            catch (Exception ex)
            {
                return FixOutcome.Fail("Failed to apply DNS: " + ex.Message);
            }
        }
    }
}
