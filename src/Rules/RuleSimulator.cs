using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace SingBoxMerger
{
    public class SimulationResult
    {
        public string Input { get; set; }
        public bool IsIpInput { get; set; }
        public bool MatchedExact { get; set; }
        public RuleLayer Layer { get; set; }
        public string RuleId { get; set; }
        public string RuleSummary { get; set; }
        public string Target { get; set; }
        public string DnsTarget { get; set; }
        public string MatchDetail { get; set; }
        public List<string> SkippedRemoteRuleSets { get; set; }

        public SimulationResult()
        {
            SkippedRemoteRuleSets = new List<string>();
        }
    }

    /// <summary>
    /// 分流域名/IP 模拟器：严格按 RulePipeline 的 L0~L6->Final 顺序逐条推导，
    /// 对内联规则精确命中；若本地存在缓存的 .srs 文件且提供 sing-box.exe，可调用 `sing-box rule-set match` 做真实二进制匹配。
    /// </summary>
    public static class RuleSimulator
    {
        public static SimulationResult Simulate(
            string rawInput,
            CompiledPipeline pipeline,
            string singBoxExePath,
            string localRuleSetDir)
        {
            string query = NormalizeQuery(rawInput);
            string finalTarget = (pipeline != null && !string.IsNullOrEmpty(pipeline.FinalTarget)) ? pipeline.FinalTarget : "Proxy";
            bool finalIsDirect = string.Equals(finalTarget, "Direct", StringComparison.OrdinalIgnoreCase);
            var res = new SimulationResult
            {
                Input = query,
                Layer = RuleLayer.Final,
                RuleId = "Final",
                RuleSummary = "未命中内联或已缓存规则集，由兜底策略处理",
                Target = finalTarget,
                DnsTarget = finalIsDirect
                    ? "DNS-Direct（国内 DoH）"
                    : (pipeline != null && pipeline.UseFakeIp ? "DNS-FakeIP (A/AAAA) / DNS-Proxy" : "DNS-Proxy")
            };

            if (string.IsNullOrEmpty(query) || pipeline == null) return res;

            IPAddress ip;
            bool isIp = IPAddress.TryParse(query, out ip);
            bool isProcess = false;
            if (!isIp)
            {
                if (query.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    isProcess = true;
                }
                else
                {
                    foreach (var rr in pipeline.Rules)
                    {
                        foreach (var pn in rr.ProcessNames)
                        {
                            if (string.Equals(query, pn, StringComparison.OrdinalIgnoreCase))
                            {
                                isProcess = true;
                                break;
                            }
                        }
                        if (isProcess) break;
                    }
                }
            }
            res.IsIpInput = isIp;

            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                if (r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve)
                    continue;
                if (r.IsQuicReject || !string.IsNullOrEmpty(r.ClashMode) || !string.IsNullOrEmpty(r.Protocol))
                    continue;
                if (!isProcess && r.ProcessNames.Count > 0)
                    continue;
                if (r.Ports.Count > 0 && r.Domains.Count == 0 && r.DomainSuffixes.Count == 0 && r.RuleSets.Count == 0 && !r.IpIsPrivate && r.ProcessNames.Count == 0)
                    continue;

                // v5.4.3 直接使用 RulePipeline 动态重算后的 ExcludeDomainSuffixes（精确响应增删覆盖）
                if (!isIp && !isProcess && r.ExcludeDomainSuffixes != null && r.ExcludeDomainSuffixes.Count > 0)
                {
                    bool excluded = false;
                    foreach (var exSuf in r.ExcludeDomainSuffixes)
                    {
                        if (MatchesDomainSuffix(query, exSuf))
                        {
                            excluded = true;
                            break;
                        }
                    }
                    if (excluded) continue;
                }

                string hitDetail = null;

                if (isProcess)
                {
                    if (r.ProcessNames.Count > 0)
                    {
                        foreach (var proc in r.ProcessNames)
                        {
                            if (string.Equals(query, proc, StringComparison.OrdinalIgnoreCase))
                            {
                                hitDetail = "匹配进程名: " + proc;
                                break;
                            }
                        }
                    }
                }
                else if (isIp)
                {
                    if (r.IpIsPrivate && IsPrivateIp(ip))
                        hitDetail = "匹配私有局域网 IP";
                    else if (r.IpCidrs.Count > 0 && MatchesAnyCidr(ip, r.IpCidrs))
                        hitDetail = "匹配 IP CIDR (" + string.Join(", ", r.IpCidrs.ToArray()) + ")";
                }
                else
                {
                    if (r.Domains.Count > 0)
                    {
                        foreach (var d in r.Domains)
                        {
                            if (string.Equals(query, d, StringComparison.OrdinalIgnoreCase))
                            {
                                hitDetail = "精确匹配域名: " + d;
                                break;
                            }
                        }
                    }

                    if (hitDetail == null && r.DomainSuffixes.Count > 0)
                    {
                        foreach (var suf in r.DomainSuffixes)
                        {
                            if (MatchesDomainSuffix(query, suf))
                            {
                                hitDetail = "匹配域名后缀: *." + suf;
                                break;
                            }
                        }
                    }
                }

                // 尝试匹配本地已缓存的 .srs（如果存在）
                if (hitDetail == null && !isProcess && r.RuleSets.Count > 0)
                {
                    foreach (var rsTag in r.RuleSets)
                    {
                        RuleSetDef def;
                        if (!RuleCatalog.RemoteSets.TryGetValue(rsTag, out def)) continue;
                        if (isIp && !def.IsGeoIp) continue;
                        if (!isIp && def.IsGeoIp) continue;

                        string localSrs = FindLocalSrsFile(localRuleSetDir, def);
                        if (!string.IsNullOrEmpty(localSrs) && !string.IsNullOrEmpty(singBoxExePath) && File.Exists(singBoxExePath))
                        {
                            if (RunSingBoxRuleSetMatch(singBoxExePath, localSrs, query))
                            {
                                hitDetail = string.Format("真实匹配本地规则集: {0} ({1})", rsTag, Path.GetFileName(localSrs));
                                break;
                            }
                        }
                        else
                        {
                            res.SkippedRemoteRuleSets.Add(string.Format("{0} ({1} → {2})", rsTag, RuleSpec.GetLayerTitle(r.Layer), r.Target));
                        }
                    }
                }

                if (hitDetail != null)
                {
                    res.MatchedExact = true;
                    res.Layer = r.Layer;
                    res.RuleId = r.Id;
                    res.RuleSummary = r.Summary;
                    res.Target = r.Target;
                    res.DnsTarget = isProcess
                        ? "仅路由按进程直连（DNS 按域名分流）"
                        : DescribeDnsPolicy(r.ResolveEffectiveDnsPolicy(), pipeline.UseFakeIp, isIp);
                    res.MatchDetail = hitDetail;
                    return res;
                }
            }

            if (res.SkippedRemoteRuleSets.Count > 0)
            {
                res.MatchDetail = string.Format("未命中内联名单；实际运行时将依次经过 {0} 个远程规则集（未命中则落入 Final → {1}）",
                    res.SkippedRemoteRuleSets.Count, finalTarget);
            }
            else
            {
                res.MatchDetail = "未命中任何规则，直接落入 Final → " + finalTarget;
            }
            return res;
        }

        private static string DescribeDnsPolicy(DnsPolicy policy, bool useFakeIp, bool isIp)
        {
            if (isIp) return "纯 IP 直连/路由（无需 DNS 解析）";
            switch (policy)
            {
                case DnsPolicy.LocalNoCache: return "DNS-Local（系统本地 DHCP，不缓存）";
                case DnsPolicy.Direct: return "DNS-Direct（国内 DoH 真实 IP）";
                case DnsPolicy.ProxyForceRealIp: return "DNS-Proxy（海外 DoH，强制真实 IP）";
                case DnsPolicy.ProxyAllowFakeIp:
                    return useFakeIp ? "DNS-FakeIP (A/AAAA) + DNS-Proxy (其他记录)" : "DNS-Proxy（海外 DoH）";
                case DnsPolicy.NxDomain: return "NXDOMAIN（DNS 层直接拦截）";
                default: return "跳过 DNS 规则";
            }
        }

        private static string NormalizeQuery(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            string s = raw.Trim();
            if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    var u = new Uri(s);
                    s = u.DnsSafeHost;
                }
                catch { }
            }
            int slash = s.IndexOf('/');
            if (slash > 0) s = s.Substring(0, slash);
            s = s.Trim();
            // 剥离 [IPv6]:port 或 host:port（仅当单个冒号且后缀为纯数字端口时）
            if (s.StartsWith("["))
            {
                int close = s.IndexOf(']');
                if (close > 1) s = s.Substring(1, close - 1);
            }
            else
            {
                int colon = s.LastIndexOf(':');
                if (colon > 0 && s.IndexOf(':') == colon)
                {
                    int dummyPort;
                    if (int.TryParse(s.Substring(colon + 1), out dummyPort) && dummyPort > 0 && dummyPort <= 65535)
                        s = s.Substring(0, colon);
                }
            }
            return s.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        }

        public static bool MatchesDomainSuffix(string domain, string suffix)
        {
            if (string.IsNullOrEmpty(domain) || string.IsNullOrEmpty(suffix)) return false;
            string s = suffix.Trim().TrimStart('.').ToLowerInvariant();
            if (domain.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
            return domain.Length > s.Length &&
                   domain.EndsWith("." + s, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsPrivateIp(IPAddress ip)
        {
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 0) return true;
                if (b[0] == 10) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] >= 224 && b[0] <= 239) return true;
                return false;
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                if ((b[0] & 0xFE) == 0xFC) return true; // fc00::/7
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true; // fe80::/10
            }
            return false;
        }

        private static bool MatchesAnyCidr(IPAddress ip, List<string> cidrs)
        {
            foreach (var cidr in cidrs)
            {
                if (MatchesCidr(ip, cidr)) return true;
            }
            return false;
        }

        private static bool MatchesCidr(IPAddress ip, string cidr)
        {
            int slash = cidr.IndexOf('/');
            if (slash <= 0) return false;
            IPAddress net;
            int prefixLen;
            if (!IPAddress.TryParse(cidr.Substring(0, slash), out net)) return false;
            if (!int.TryParse(cidr.Substring(slash + 1), out prefixLen)) return false;
            if (ip.AddressFamily != net.AddressFamily) return false;

            byte[] ipBytes = ip.GetAddressBytes();
            byte[] netBytes = net.GetAddressBytes();
            if (prefixLen < 0 || prefixLen > ipBytes.Length * 8) return false;
            int fullBytes = prefixLen / 8;
            int remBits = prefixLen % 8;

            for (int i = 0; i < fullBytes && i < ipBytes.Length; i++)
            {
                if (ipBytes[i] != netBytes[i]) return false;
            }
            if (remBits > 0 && fullBytes < ipBytes.Length)
            {
                int mask = (byte)(0xFF << (8 - remBits));
                if ((ipBytes[fullBytes] & mask) != (netBytes[fullBytes] & mask)) return false;
            }
            return true;
        }

        private static string FindLocalSrsFile(string dir, RuleSetDef def)
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return null;
            string[] candidates = new[]
            {
                Path.Combine(dir, def.Tag + ".srs"),
                Path.Combine(dir, (def.IsGeoIp ? "geoip-" : "geosite-") + def.MetaCubeXName + ".srs"),
                Path.Combine(dir, (def.IsGeoIp ? "geoip-" : "geosite-") + def.SagerNetName + ".srs")
            };
            foreach (var c in candidates)
            {
                if (File.Exists(c)) return c;
            }
            return null;
        }

        private static bool RunSingBoxRuleSetMatch(string singBoxExe, string srsPath, string query)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = singBoxExe,
                    Arguments = string.Format("rule-set match --disable-color -f binary \"{0}\" \"{1}\"", srsPath, query),
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8
                };
                var output = new StringBuilder();
                var sync = new object();
                using (var proc = new Process { StartInfo = psi })
                {
                    proc.OutputDataReceived += (s, e) =>
                    {
                        if (e.Data != null)
                        {
                            lock (sync) { output.AppendLine(e.Data); }
                        }
                    };
                    proc.ErrorDataReceived += (s, e) =>
                    {
                        if (e.Data != null)
                        {
                            lock (sync) { output.AppendLine(e.Data); }
                        }
                    };
                    proc.Start();
                    proc.BeginOutputReadLine();
                    proc.BeginErrorReadLine();
                    if (!proc.WaitForExit(4000))
                    {
                        try { proc.Kill(); } catch { }
                        return false;
                    }
                    // 无参 WaitForExit 确保异步 stdout/stderr 事件回调全部刷新完成
                    proc.WaitForExit();
                    string combined;
                    lock (sync) { combined = output.ToString(); }
                    // sing-box rule-set match 无论命中与否都返回退出码 0，仅命中时输出 "match rules.[...]"
                    return proc.ExitCode == 0 && combined.IndexOf("match ", StringComparison.OrdinalIgnoreCase) >= 0;
                }
            }
            catch
            {
                return false;
            }
        }
    }
}
