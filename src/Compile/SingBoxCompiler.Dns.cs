using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    public static partial class SingBoxCompiler
    {
        private static Dictionary<string, object> CompileDns(
            PlatformTarget platform,
            CompiledPipeline pipeline,
            GeneratorOptions opts,
            InlineRegistry reg,
            Dictionary<string, List<string>> customHosts,
            string hostsInlineTag)
        {
            string foreignHost, foreignPath, domesticHost, domesticPath;
            int foreignPort, domesticPort;
            bool foreignHasExplicitPort, domesticHasExplicitPort;
            RuleCatalog.ParseDohServerAndPath(opts.ForeignDns, "1.1.1.1", out foreignHost, out foreignPath, out foreignPort, out foreignHasExplicitPort);
            RuleCatalog.ParseDohServerAndPath(opts.DomesticDns, "223.5.5.5", out domesticHost, out domesticPath, out domesticPort, out domesticHasExplicitPort);

            string foreignServerIp, foreignSni;
            RuleCatalog.ResolveKnownForeignDoh(foreignHost, out foreignServerIp, out foreignSni);

            bool forWasHttps = !string.IsNullOrEmpty(opts.ForeignDns) &&
                               opts.ForeignDns.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            bool domWasHttps = !string.IsNullOrEmpty(opts.DomesticDns) &&
                               opts.DomesticDns.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase);

            string proxyDnsType = RuleCatalog.ResolveEffectiveDnsProtocol(opts.DnsProtocol, foreignHost);
            string directDnsType = RuleCatalog.ResolveEffectiveDnsProtocol(opts.DnsProtocol, domesticHost);
            bool isProxyQuicDns = proxyDnsType == "quic";
            bool isDirectQuicDns = directDnsType == "quic";

            var dnsProxy = new Dictionary<string, object>
            {
                { "tag", "DNS-Proxy" },
                { "type", proxyDnsType },
                { "server", foreignServerIp },
                { "detour", "Proxy" }
            };
            if (!isProxyQuicDns) dnsProxy["path"] = foreignPath;
            if (!string.IsNullOrEmpty(foreignSni))
            {
                dnsProxy["tls"] = new Dictionary<string, object>
                {
                    { "enabled", true },
                    { "server_name", foreignSni }
                };
            }
            int defaultProxyPort = isProxyQuicDns ? 853 : 443;
            if (foreignHasExplicitPort && foreignPort > 0 && foreignPort != defaultProxyPort && !(isProxyQuicDns && forWasHttps && foreignPort == 443))
                dnsProxy["server_port"] = foreignPort;

            System.Net.IPAddress dummyIp;
            bool needForeignBootstrap = !System.Net.IPAddress.TryParse(foreignServerIp, out dummyIp);
            if (needForeignBootstrap)
                dnsProxy["domain_resolver"] = "DNS-Bootstrap";

            var dnsDirect = new Dictionary<string, object>
            {
                { "tag", "DNS-Direct" },
                { "type", directDnsType },
                { "server", domesticHost }
            };
            if (!isDirectQuicDns) dnsDirect["path"] = domesticPath;
            int defaultDirectPort = isDirectQuicDns ? 853 : 443;
            if (domesticHasExplicitPort && domesticPort > 0 && domesticPort != defaultDirectPort && !(isDirectQuicDns && domWasHttps && domesticPort == 443))
                dnsDirect["server_port"] = domesticPort;
            if (!System.Net.IPAddress.TryParse(domesticHost, out dummyIp))
                dnsDirect["domain_resolver"] = "DNS-Local";

            var servers = new List<object>();
            if (customHosts != null && customHosts.Count > 0)
            {
                var predefined = new Dictionary<string, object>();
                foreach (var kv in customHosts) predefined[kv.Key] = ToObjList(kv.Value);
                servers.Add(new Dictionary<string, object>
                {
                    { "tag", "DNS-Hosts" },
                    { "type", "hosts" },
                    { "predefined", predefined }
                });
            }
            servers.Add(dnsProxy);
            servers.Add(dnsDirect);
            servers.Add(new Dictionary<string, object>
            {
                { "tag", "DNS-Local" },
                { "type", "local" }
            });

            if (needForeignBootstrap)
            {
                servers.Add(new Dictionary<string, object>
                {
                    { "tag", "DNS-Bootstrap" },
                    { "type", "https" },
                    { "server", "1.1.1.1" },
                    { "path", "/dns-query" },
                    { "detour", "Proxy" }
                });
            }

            bool localIpv4Only = opts.Ipv6 == Ipv6Mode.LocalIpv4First;

            if (pipeline.UseFakeIp)
            {
                var fakeServer = new Dictionary<string, object>
                {
                    { "tag", "DNS-FakeIP" },
                    { "type", "fakeip" },
                    { "inet4_range", "198.18.0.0/15" },
                    { "inet6_range", "2001:2::/48" }
                };
                servers.Add(fakeServer);
            }

            // v5.0 相邻同策略 DNS 规则自动聚合（严格保持优先级顺序，大幅压缩规则条数）
            var steps = new List<DnsCoalesceStep>();
            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                var policy = r.ResolveEffectiveDnsPolicy();
                if (policy == DnsPolicy.Skip) continue;

                var tags = CollectRuleSetTags(r, reg);
                string clashMode = r.ClashMode ?? "";
                List<string> exTags = null;
                reg.RuleToExcludeTags.TryGetValue(r.Id, out exTags);

                if (tags.Count == 0 && string.IsNullOrEmpty(clashMode)) continue;

                bool hasEx = exTags != null && exTags.Count > 0;
                bool canMerge = string.IsNullOrEmpty(clashMode) && !hasEx && tags.Count > 0 &&
                                steps.Count > 0 &&
                                steps[steps.Count - 1].Policy == policy &&
                                string.IsNullOrEmpty(steps[steps.Count - 1].ClashMode) &&
                                steps[steps.Count - 1].ExcludeTags.Count == 0 &&
                                steps[steps.Count - 1].RuleSets.Count > 0;

                if (canMerge)
                {
                    var prev = steps[steps.Count - 1];
                    for (int i = 0; i < tags.Count; i++)
                    {
                        if (!prev.RuleSets.Contains(tags[i]))
                            prev.RuleSets.Add(tags[i]);
                    }
                }
                else
                {
                    var st = new DnsCoalesceStep
                    {
                        Policy = policy,
                        ClashMode = clashMode
                    };
                    if (hasEx) st.ExcludeTags.AddRange(exTags);
                    st.RuleSets.AddRange(tags);
                    steps.Add(st);
                }
            }

            var dnsRules = new List<object>();
            // v5.2.11 仅在 LocalIpv4First 下屏蔽 Type 64/65 (SVCB/HTTPS)，防 ipv6hint 绕过；NativeDualStack 保留 ECH / HTTP/3
            if (localIpv4Only)
            {
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "query_type", new List<object> { "HTTPS", "SVCB" } },
                    { "action", "predefined" },
                    { "rcode", "NOERROR" }
                });
            }
            if (!string.IsNullOrEmpty(hostsInlineTag))
            {
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "rule_set", hostsInlineTag },
                    { "server", "DNS-Hosts" }
                });
            }
            string clientSubnet = (opts.DnsClientSubnet ?? "").Trim();

            Action<Dictionary<string, object>, DnsPolicy> emitDnsRule = (matcher, policy) =>
            {
                if (matcher == null || matcher.Count == 0) return;

                switch (policy)
                {
                    case DnsPolicy.LocalNoCache:
                        // 局域网保留 AAAA，不屏蔽纯 IPv6 NAS/内网设备解析
                        matcher["server"] = "DNS-Local";
                        matcher["disable_cache"] = true;
                        dnsRules.Add(matcher);
                        break;

                    case DnsPolicy.Direct:
                        if (localIpv4Only)
                        {
                            var aaaaDrop = JsonHelper.DeepCloneDict(matcher);
                            aaaaDrop["query_type"] = "AAAA";
                            aaaaDrop["action"] = "predefined";
                            aaaaDrop["rcode"] = "NOERROR";
                            dnsRules.Add(aaaaDrop);
                        }
                        matcher["server"] = "DNS-Direct";
                        dnsRules.Add(matcher);
                        break;

                    case DnsPolicy.ProxyForceRealIp:
                        matcher["server"] = "DNS-Proxy";
                        if (!string.IsNullOrEmpty(clientSubnet)) matcher["client_subnet"] = clientSubnet;
                        dnsRules.Add(matcher);
                        break;

                    case DnsPolicy.ProxyAllowFakeIp:
                        if (pipeline.UseFakeIp)
                        {
                            var fakeRule = JsonHelper.DeepCloneDict(matcher);
                            fakeRule["query_type"] = new List<object> { "A", "AAAA" };
                            fakeRule["server"] = "DNS-FakeIP";
                            dnsRules.Add(fakeRule);

                            matcher["server"] = "DNS-Proxy";
                            if (!string.IsNullOrEmpty(clientSubnet)) matcher["client_subnet"] = clientSubnet;
                            dnsRules.Add(matcher);
                        }
                        else
                        {
                            matcher["server"] = "DNS-Proxy";
                            if (!string.IsNullOrEmpty(clientSubnet)) matcher["client_subnet"] = clientSubnet;
                            dnsRules.Add(matcher);
                        }
                        break;

                    case DnsPolicy.NxDomain:
                        matcher["action"] = "predefined";
                        matcher["rcode"] = "NXDOMAIN";
                        dnsRules.Add(matcher);
                        break;
                }
            };

            var trustedSsids = RuleCatalog.ParseCommaList(opts.TrustedWifiSsids);
            bool wifiDnsEmitted = trustedSsids.Count == 0;
            Action emitWifiDns = () =>
            {
                if (wifiDnsEmitted) return;
                if (localIpv4Only)
                {
                    dnsRules.Add(new Dictionary<string, object>
                    {
                        { "wifi_ssid", ToObjList(trustedSsids) },
                        { "query_type", "AAAA" },
                        { "action", "predefined" },
                        { "rcode", "NOERROR" }
                    });
                }
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "wifi_ssid", ToObjList(trustedSsids) },
                    { "server", "DNS-Direct" }
                });
                wifiDnsEmitted = true;
            };

            foreach (var st in steps)
            {
                if (!wifiDnsEmitted && st.Policy != DnsPolicy.LocalNoCache)
                    emitWifiDns();

                Dictionary<string, object> matcher;
                if (st.ExcludeTags.Count > 0)
                {
                    matcher = new Dictionary<string, object>
                    {
                        { "type", "logical" },
                        { "mode", "and" },
                        {
                            "rules", new List<object>
                            {
                                new Dictionary<string, object> { { "rule_set", SingleOrList(st.RuleSets) } },
                                new Dictionary<string, object> { { "rule_set", SingleOrList(st.ExcludeTags) }, { "invert", true } }
                            }
                        }
                    };
                }
                else
                {
                    matcher = new Dictionary<string, object>();
                    if (!string.IsNullOrEmpty(st.ClashMode))
                        matcher["clash_mode"] = st.ClashMode;
                    if (st.RuleSets.Count > 0)
                        matcher["rule_set"] = SingleOrList(st.RuleSets);
                }
                emitDnsRule(matcher, st.Policy);
            }
            emitWifiDns();

            bool finalIsDirect = string.Equals(pipeline.FinalTarget, "Direct", StringComparison.OrdinalIgnoreCase);
            bool hasNonCn = pipeline.RequiredRuleSets.Any(s => s.Tag == "GeoSite-NonCN");
            bool hasGeoIpCn = pipeline.RequiredRuleSets.Any(s => s.Tag == "GeoIP-CN");
            bool useMosDns = !finalIsDirect && !pipeline.UseFakeIp && hasNonCn && hasGeoIpCn;

            if (!finalIsDirect && pipeline.UseFakeIp)
            {
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "query_type", new List<object> { "A", "AAAA" } },
                    { "server", "DNS-FakeIP" }
                });
            }
            else if (useMosDns)
            {
                // v5.2.12 sing-box 1.14 原生 MosDNS 智能响应分流（evaluate + match_response + respond，避免旧版地址过滤 FATAL）：
                // 未知域名先由 DNS-Direct 评估，仅当返回中国 IP (GeoIP-CN) 时接受（LocalIpv4First 下仅屏蔽该类国内 AAAA，不误杀海外纯 IPv6），否则自动回落 final: DNS-Proxy
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "action", "evaluate" },
                    { "server", "DNS-Direct" }
                });
                if (localIpv4Only)
                {
                    dnsRules.Add(new Dictionary<string, object>
                    {
                        { "match_response", true },
                        { "rule_set", "GeoIP-CN" },
                        { "query_type", "AAAA" },
                        { "action", "predefined" },
                        { "rcode", "NOERROR" }
                    });
                }
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "match_response", true },
                    { "rule_set", "GeoIP-CN" },
                    { "action", "respond" }
                });
            }
            else if (finalIsDirect && localIpv4Only)
            {
                dnsRules.Add(new Dictionary<string, object>
                {
                    { "query_type", "AAAA" },
                    { "action", "predefined" },
                    { "rcode", "NOERROR" }
                });
            }

            var dnsObj = new Dictionary<string, object>
            {
                { "servers", servers },
                { "rules", dnsRules },
                { "optimistic", true },
                { "final", finalIsDirect ? "DNS-Direct" : "DNS-Proxy" }
            };
            if (platform != PlatformTarget.iOS)
                dnsObj["reverse_mapping"] = true;
            return dnsObj;
        }

    }
}
