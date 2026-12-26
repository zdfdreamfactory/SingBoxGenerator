using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// Mihomo (Clash Meta 1.19+) 编译器：与 sing-box 共用同一份 RulePipeline (RuleIR) 与 GroupPlan，
    /// 自动推导 rules、nameserver-policy、fake-ip-filter 与 rule-providers（MetaCubeX .mrs）。
    /// </summary>
    public static class MihomoCompiler
    {
        public static string GetOutputFileName(bool enableTun)
        {
            return GetOutputFileName(enableTun, RoutingMode.WhitelistProxy);
        }

        public static string GetOutputFileName(bool enableTun, RoutingMode routing)
        {
            return GetOutputFileName(enableTun, routing, RuleProfileTier.Balanced);
        }

        public static string GetOutputFileName(bool enableTun, RoutingMode routing, RuleProfileTier tier)
        {
            return GetOutputFileName(PlatformTarget.Windows, enableTun, routing, tier);
        }

        public static string GetOutputFileName(PlatformTarget platform, bool enableTun, RoutingMode routing, RuleProfileTier tier)
        {
            string tierName = tier == RuleProfileTier.Lite ? "Lite" : (tier == RuleProfileTier.Full ? "Full" : "Balanced");
            string modeName = routing == RoutingMode.BlacklistDirect ? "Blacklist" : "Whitelist";
            return string.Format("Mihomo-{0}-{1}-{2}-{3}.yaml", platform, enableTun ? "TUN" : "NoTUN", tierName, modeName);
        }

        public static string Generate(
            bool enableTun,
            List<ParsedNode> inputNodes,
            GeneratorOptions opts,
            out int injectedCount,
            out int skippedCount)
        {
            return Generate(PlatformTarget.Windows, enableTun, inputNodes, opts, out injectedCount, out skippedCount);
        }

        public static string Generate(
            PlatformTarget platform,
            bool enableTun,
            List<ParsedNode> inputNodes,
            GeneratorOptions opts,
            out int injectedCount,
            out int skippedCount)
        {
            if (opts == null) opts = new GeneratorOptions();
            var candidateNodes = new List<ParsedNode>();
            if (inputNodes != null)
            {
                foreach (var n in inputNodes)
                {
                    if (opts.StripTemplateNodes)
                    {
                        string reason;
                        if (NodeParser.IsTemplateOrDummyNode(n, out reason)) continue;
                    }
                    candidateNodes.Add(new ParsedNode
                    {
                        Selected = n.Selected,
                        Tag = n.Tag,
                        Type = n.Type,
                        Server = n.Server,
                        Source = n.Source,
                        IsEndpoint = n.IsEndpoint,
                        Raw = JsonHelper.DeepCloneDict(n.Raw)
                    });
                }
            }

            NodeParser.DeduplicateTags(candidateNodes);

            List<string> convertedTags;
            var mihomoProxies = MihomoProxyConverter.ConvertAll(candidateNodes, opts, out convertedTags, out skippedCount);
            injectedCount = convertedTags.Count;

            var pipeline = RulePipeline.Build(platform, true, enableTun, opts, false, convertedTags.Count);
            var groupPlan = GroupBuilder.BuildPlan(convertedTags, opts, pipeline, "DIRECT");

            int mixedPort = (opts.MixedPort > 0 && opts.MixedPort <= 65535) ? opts.MixedPort : 7890;
            int clashPort = (opts.ClashApiPort > 0 && opts.ClashApiPort <= 65535) ? opts.ClashApiPort : 9090;
            string clashSecret = string.IsNullOrWhiteSpace(opts.ClashApiSecret) ? GeneratorOptions.GenerateDefaultSecret() : opts.ClashApiSecret.Trim();
            bool useDomesticMirror = RuleCatalog.UsesDomesticMirror(opts.RuleSource, opts.MirrorPrefix);
            bool localIpv4Only = opts.Ipv6 == Ipv6Mode.LocalIpv4First;
            bool allowLanEffective = platform == PlatformTarget.Windows && opts.AllowLan;

            var root = new Dictionary<string, object>
            {
                { "mixed-port", mixedPort },
                { "allow-lan", allowLanEffective }
            };
            if (allowLanEffective)
                root["bind-address"] = "*";

            root["mode"] = "rule";
            root["log-level"] = "info";
            root["ipv6"] = !localIpv4Only;
            root["find-process-mode"] = pipeline.Rules.Any(r => r.ProcessNames.Count > 0) ? "strict" : "off";
            root["unified-delay"] = true;
            root["tcp-concurrent"] = true;
            root["keep-alive-interval"] = 15;
            root["keep-alive-idle"] = 600;
            root["global-client-fingerprint"] = "chrome";
            root["external-controller"] = "127.0.0.1:" + clashPort;
            root["secret"] = clashSecret;
            if (opts.EnableExternalUi)
            {
                var mihomoUi = (opts.ExternalUi == ExternalUiKind.SingBoxDashboard || opts.ExternalUi == ExternalUiKind.SingDeck)
                    ? ExternalUiKind.Metacubexd
                    : opts.ExternalUi;
                string uiUrl = RuleCatalog.GetExternalUiDownloadUrl(mihomoUi, opts.MirrorPrefix, opts.CustomExternalUiUrl);
                string uiDir = RuleCatalog.GetExternalUiDirName(mihomoUi);
                if (!string.IsNullOrEmpty(uiUrl) && !string.IsNullOrEmpty(uiDir))
                {
                    root["external-ui"] = uiDir;
                    root["external-ui-url"] = uiUrl;
                }
            }
            var customHosts = RuleCatalog.ParseCustomHosts(opts.CustomHosts);
            if (customHosts.Count > 0)
            {
                var hostsMap = new Dictionary<string, object>();
                foreach (var kv in customHosts)
                {
                    hostsMap[kv.Key] = kv.Value.Count == 1 ? (object)kv.Value[0] : kv.Value.Cast<object>().ToList();
                }
                root["hosts"] = hostsMap;
            }

            var profile = new Dictionary<string, object> { { "store-selected", true } };
            if (pipeline.UseFakeIp) profile["store-fake-ip"] = true;
            root["profile"] = profile;

            root["sniffer"] = BuildSniffer();

            if (enableTun)
            {
                var excludeAddrs = new List<object>();
                if (platform == PlatformTarget.Windows && opts.EnableEnterpriseVpnBypass) excludeAddrs.Add("10.0.0.0/8");
                excludeAddrs.Add("100.64.0.0/10");
                excludeAddrs.Add("172.16.0.0/15");
                excludeAddrs.Add("172.18.0.0/16");
                excludeAddrs.Add("172.20.0.0/14");
                excludeAddrs.Add("172.24.0.0/13");
                excludeAddrs.Add("224.0.0.0/4");
                excludeAddrs.Add("ff00::/8");

                var tunDict = new Dictionary<string, object>
                {
                    { "enable", true },
                    { "stack", "mixed" },
                    { "auto-route", true },
                    { "auto-redirect", false },
                    { "auto-detect-interface", true },
                    { "strict-route", true },
                    { "route-exclude-address", excludeAddrs },
                    { "dns-hijack", new List<object> { "any:53", "tcp://any:53" } }
                };
                if (platform == PlatformTarget.Android && opts.EnableAndroidEnhancements)
                {
                    var pkgSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var excludePkgs = new List<object>();
                    foreach (var p in RuleCatalog.AndroidExcludePackages)
                    {
                        if (!string.IsNullOrWhiteSpace(p) && pkgSet.Add(p.Trim())) excludePkgs.Add(p.Trim());
                    }
                    foreach (var cp in RuleCatalog.ParseDomainList(opts.CustomAndroidExcludePackages))
                    {
                        if (!string.IsNullOrWhiteSpace(cp) && pkgSet.Add(cp.Trim())) excludePkgs.Add(cp.Trim());
                    }
                    if (excludePkgs.Count > 0)
                        tunDict["exclude-package"] = excludePkgs;
                }
                // 注：Mihomo 的 tun.route-exclude-address-set 仅在 Linux + auto-redirect: true 下生效，此处不误发无效字段
                root["tun"] = tunDict;
            }

            root["dns"] = CompileDns(pipeline, opts, localIpv4Only, customHosts);
            root["proxies"] = new List<object>(mihomoProxies.Cast<object>());
            root["proxy-groups"] = CompileProxyGroups(groupPlan);
            root["rule-providers"] = CompileRuleProviders(pipeline, opts, useDomesticMirror);
            root["rules"] = CompileRules(pipeline, opts, customHosts);

            var sb = new StringBuilder();
            sb.AppendLine(string.Format("# Generated by SingBoxGenerator v6 (Mihomo / Clash Meta 1.19+ · {0})", platform));
            sb.AppendLine(string.Format("# Profile: {0} | IPv6: {1} | Topology: {2} | 5-Layer RuleIR",
                pipeline.EffectiveTier,
                localIpv4Only ? "Local-IPv4-First" : "Native-Dual-Stack",
                pipeline.SingleNodeFolded ? "SingleNode-Folded" : "MultiNode-Full"));
            YamlWriter.WriteMap(sb, root, 0);
            return sb.ToString();
        }

        private static Dictionary<string, object> BuildSniffer()
        {
            return new Dictionary<string, object>
            {
                { "enable", true },
                { "force-dns-mapping", true },
                { "parse-pure-ip", true },
                { "override-destination", true },
                {
                    "sniff", new Dictionary<string, object>
                    {
                        { "HTTP", new Dictionary<string, object> { { "ports", new List<object> { 80, "8080-8880" } }, { "override-destination", true } } },
                        { "TLS", new Dictionary<string, object> { { "ports", new List<object> { 443, 8443 } } } },
                        { "QUIC", new Dictionary<string, object> { { "ports", new List<object> { 443, 8443 } } } }
                    }
                },
                { "skip-domain", new List<object> { "Mijia Cloud", "+.push.apple.com" } }
            };
        }

        private static string FormatDohUrl(string effProto, string server, string path, int port, bool hasExplicitPort, bool wasHttpsInput, string suffixHash)
        {
            string host = server;
            if (host.Contains(":") && !host.StartsWith("[")) host = "[" + host + "]";
            if (effProto == "quic")
            {
                bool emitPort = hasExplicitPort && port > 0 && port != 853 && !(wasHttpsInput && port == 443);
                string qPort = emitPort ? (":" + port) : "";
                return "quic://" + host + qPort + (suffixHash ?? "");
            }
            string portPart = (hasExplicitPort && port > 0 && port != 443) ? (":" + port) : "";
            string cleanPath = string.IsNullOrEmpty(path) ? "/dns-query" : (path.StartsWith("/") ? path : "/" + path);
            string h3Flag = effProto == "h3" ? "&h3=true" : "";
            return "https://" + host + portPart + cleanPath + (suffixHash ?? "") + h3Flag;
        }

        private static Dictionary<string, object> CompileDns(CompiledPipeline pipeline, GeneratorOptions opts, bool localIpv4Only, Dictionary<string, List<string>> customHosts)
        {
            string foreignHost, foreignPath, domesticHost, domesticPath;
            int foreignPort, domesticPort;
            bool foreignExplicitPort, domesticExplicitPort;
            RuleCatalog.ParseDohServerAndPath(opts.ForeignDns, "1.1.1.1", out foreignHost, out foreignPath, out foreignPort, out foreignExplicitPort);
            RuleCatalog.ParseDohServerAndPath(opts.DomesticDns, "223.5.5.5", out domesticHost, out domesticPath, out domesticPort, out domesticExplicitPort);

            bool forWasHttps = !string.IsNullOrEmpty(opts.ForeignDns) &&
                               opts.ForeignDns.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase);
            bool domWasHttps = !string.IsNullOrEmpty(opts.DomesticDns) &&
                               opts.DomesticDns.Trim().StartsWith("https://", StringComparison.OrdinalIgnoreCase);

            string domProto = RuleCatalog.ResolveEffectiveDnsProtocol(opts.DnsProtocol, domesticHost);
            string forProto = RuleCatalog.ResolveEffectiveDnsProtocol(opts.DnsProtocol, foreignHost);

            // 国内 DoH 必须带 #DIRECT；海外保留原始 hostname 以维持 SNI（Mihomo #Proxy 会远程解析）
            string domesticDoh = FormatDohUrl(domProto, domesticHost, domesticPath, domesticPort, domesticExplicitPort, domWasHttps, "#DIRECT");
            string foreignDoh = FormatDohUrl(forProto, foreignHost, foreignPath, foreignPort, foreignExplicitPort, forWasHttps, "#Proxy");

            var dns = new Dictionary<string, object>
            {
                { "enable", true },
                { "ipv6", !localIpv4Only },
                { "respect-rules", true },
                { "cache-algorithm", "arc" },
                { "use-hosts", true },
                { "enhanced-mode", pipeline.UseFakeIp ? "fake-ip" : "redir-host" }
            };

            // 从 RuleIR 严格按 L0->L6 顺序推导 fake-ip-filter 与 nameserver-policy（first-write-wins，防后写覆盖撕裂）
            bool finalIsDirect = string.Equals(pipeline.FinalTarget, "Direct", StringComparison.OrdinalIgnoreCase);
            var fakeFilterSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var fakeFilter = new List<object>();
            Action<string> addFakeFilter = item =>
            {
                if (!string.IsNullOrEmpty(item) && fakeFilterSet.Add(item))
                    fakeFilter.Add(item);
            };
            if (!finalIsDirect)
            {
                addFakeFilter("+.lan");
                addFakeFilter("+.local");
                if (customHosts != null)
                {
                    foreach (var kv in customHosts)
                        addFakeFilter(kv.Key);
                }
            }

            var policy = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

            RuleSpec gdRuleDns = null, peRuleDns = null;
            RuleSpec iosAiRuleDns = null, iosPushRuleDns = null, androidFcmRuleDns = null, androidXtraRuleDns = null;
            foreach (var pr in pipeline.Rules)
            {
                if (pr.IsDisabled) continue;
                if (pr.Id == "S3-guard-direct") gdRuleDns = pr;
                else if (pr.Id == "S3-proxy-exceptions") peRuleDns = pr;
                else if (pr.Id == "S3-ios-apple-ai-geo") iosAiRuleDns = pr;
                else if (pr.Id == "S3-ios-apple-push-loc") iosPushRuleDns = pr;
                else if (pr.Id == "S3-android-fcm-domains") androidFcmRuleDns = pr;
                else if (pr.Id == "S3-android-xtra") androidXtraRuleDns = pr;
            }

            Action<string, DnsPolicy> emitGuardDnsEntry = (key, pol) =>
            {
                if (string.IsNullOrEmpty(key) || pol == DnsPolicy.Skip) return;
                if (pol == DnsPolicy.NxDomain)
                {
                    if (!policy.ContainsKey(key)) policy[key] = new List<object> { "rcode://name_error" };
                    return;
                }
                object srv = null;
                if (pol == DnsPolicy.LocalNoCache) srv = "system";
                else if (pol == DnsPolicy.Direct) srv = new List<object> { domesticDoh };
                else if (pol == DnsPolicy.ProxyForceRealIp || pol == DnsPolicy.ProxyAllowFakeIp) srv = new List<object> { foreignDoh };

                bool toFilter = finalIsDirect
                    ? (pol == DnsPolicy.ProxyAllowFakeIp)
                    : (pol == DnsPolicy.LocalNoCache || pol == DnsPolicy.Direct || pol == DnsPolicy.ProxyForceRealIp);
                if (toFilter) addFakeFilter(key);
                if (srv != null && !policy.ContainsKey(key)) policy[key] = srv;
            };

            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                // Mihomo 对带 ExcludeDomainSuffixes 的广告规则，在 DNS 侧先放行当前激活的保护规则（尊重禁用与改目标覆盖）
                if (r.ExcludeDomainSuffixes != null && r.ExcludeDomainSuffixes.Count > 0)
                {
                    if (gdRuleDns != null)
                    {
                        var gdPol = gdRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in gdRuleDns.DomainSuffixes) emitGuardDnsEntry("+." + d, gdPol);
                    }
                    if (peRuleDns != null)
                    {
                        var pePol = peRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in peRuleDns.DomainSuffixes) emitGuardDnsEntry("+." + d, pePol);
                    }
                    if (iosAiRuleDns != null)
                    {
                        var pPol = iosAiRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in iosAiRuleDns.Domains) emitGuardDnsEntry(d, pPol);
                    }
                    if (iosPushRuleDns != null)
                    {
                        var pPol = iosPushRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in iosPushRuleDns.DomainSuffixes) emitGuardDnsEntry("+." + d, pPol);
                    }
                    if (androidFcmRuleDns != null)
                    {
                        var pPol = androidFcmRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in androidFcmRuleDns.Domains) emitGuardDnsEntry(d, pPol);
                    }
                    if (androidXtraRuleDns != null)
                    {
                        var pPol = androidXtraRuleDns.ResolveEffectiveDnsPolicy();
                        foreach (var d in androidXtraRuleDns.DomainSuffixes) emitGuardDnsEntry("+." + d, pPol);
                    }
                    foreach (var arr in new[] { RuleCatalog.GuardAiSuffixes, RuleCatalog.GuardFinanceSuffixes, RuleCatalog.GuardMediaSuffixes })
                    {
                        foreach (var d in arr)
                        {
                            string k = "+." + d;
                            if (finalIsDirect) addFakeFilter(k);
                            if (!policy.ContainsKey(k)) policy[k] = new List<object> { foreignDoh };
                        }
                    }
                }

                var p = r.ResolveEffectiveDnsPolicy();
                if (p == DnsPolicy.Skip) continue;

                if (p == DnsPolicy.NxDomain)
                {
                    // 仅在 RealIP 且非广告规则（防止覆盖保护白名单）或先写入白名单后再写拦截规则
                    foreach (var rs in r.RuleSets)
                    {
                        string k = "rule-set:" + rs;
                        if (!policy.ContainsKey(k)) policy[k] = new List<object> { "rcode://name_error" };
                    }
                    foreach (var d in r.Domains)
                    {
                        if (!policy.ContainsKey(d)) policy[d] = new List<object> { "rcode://name_error" };
                    }
                    foreach (var suf in r.DomainSuffixes)
                    {
                        string k = "+." + suf;
                        if (!policy.ContainsKey(k)) policy[k] = new List<object> { "rcode://name_error" };
                    }
                    continue;
                }

                object policyServer = null;
                if (p == DnsPolicy.LocalNoCache) policyServer = "system";
                else if (p == DnsPolicy.Direct) policyServer = new List<object> { domesticDoh };
                else if (p == DnsPolicy.ProxyForceRealIp || p == DnsPolicy.ProxyAllowFakeIp)
                    policyServer = new List<object> { foreignDoh };

                // 白名单模式：fake-ip-filter 为 blacklist（排除 Local/Direct/ForceRealIp）；
                // 黑名单模式：fake-ip-filter 为 whitelist（仅对 ProxyAllowFakeIp 域名返回 FakeIP，其余未知直连兜底拿真实 IP！）
                bool addToFilter = finalIsDirect
                    ? (p == DnsPolicy.ProxyAllowFakeIp)
                    : (p == DnsPolicy.LocalNoCache || p == DnsPolicy.Direct || p == DnsPolicy.ProxyForceRealIp);

                Action<string> recordKey = key =>
                {
                    if (addToFilter) addFakeFilter(key);
                    if (policyServer != null && !policy.ContainsKey(key))
                        policy[key] = policyServer;
                };

                foreach (var rs in r.RuleSets) recordKey("rule-set:" + rs);
                foreach (var d in r.Domains) recordKey(d);
                foreach (var suf in r.DomainSuffixes) recordKey("+." + suf);
            }

            if (pipeline.UseFakeIp)
            {
                dns["fake-ip-range"] = "198.18.0.1/16";
                if (!localIpv4Only) dns["fake-ip-range6"] = "2001:2::/48";
                if (finalIsDirect)
                    dns["fake-ip-filter-mode"] = "whitelist";
                dns["fake-ip-filter"] = fakeFilter;
            }

            dns["default-nameserver"] = new List<object> { "223.5.5.5", "119.29.29.29" };
            dns["proxy-server-nameserver"] = new List<object> { domesticDoh };
            dns["direct-nameserver"] = new List<object> { domesticDoh };
            dns["nameserver"] = new List<object> { finalIsDirect ? domesticDoh : foreignDoh };
            dns["nameserver-policy"] = policy;
            return dns;
        }

        private static List<object> CompileProxyGroups(GroupPlan plan)
        {
            var groups = new List<object>();
            foreach (var g in plan.Groups)
            {
                if (g.IsFallback)
                {
                    groups.Add(new Dictionary<string, object>
                    {
                        { "name", g.Tag },
                        { "type", "fallback" },
                        { "url", "https://www.gstatic.com/generate_204" },
                        { "interval", g.IntervalSec > 0 ? g.IntervalSec : 300 },
                        { "proxies", g.Members.Cast<object>().ToList() }
                    });
                }
                else if (g.IsUrlTest)
                {
                    groups.Add(new Dictionary<string, object>
                    {
                        { "name", g.Tag },
                        { "type", "url-test" },
                        { "url", "https://www.gstatic.com/generate_204" },
                        { "interval", g.IntervalSec },
                        { "tolerance", g.ToleranceMs },
                        { "proxies", g.Members.Cast<object>().ToList() }
                    });
                }
                else
                {
                    groups.Add(new Dictionary<string, object>
                    {
                        { "name", g.Tag },
                        { "type", "select" },
                        { "proxies", g.Members.Cast<object>().ToList() }
                    });
                }
            }
            return groups;
        }

        private static Dictionary<string, object> CompileRuleProviders(CompiledPipeline pipeline, GeneratorOptions opts, bool useDomesticMirror)
        {
            string dlProxy = useDomesticMirror ? "DIRECT" : "Proxy";
            var p = new Dictionary<string, object>();
            foreach (var def in pipeline.RequiredRuleSets)
            {
                string url = RuleCatalog.BuildMihomoMrsUrl(def, opts.RuleSource, opts.MirrorPrefix);
                p[def.Tag] = new Dictionary<string, object>
                {
                    { "type", "http" },
                    { "behavior", def.IsGeoIp ? "ipcidr" : "domain" },
                    { "format", "mrs" },
                    { "url", url },
                    { "interval", def.MihomoIntervalSec },
                    { "proxy", dlProxy }
                };
            }
            return p;
        }

        private static bool IsPrivateOrCgnatIp(string ipStr)
        {
            System.Net.IPAddress ip;
            if (!System.Net.IPAddress.TryParse((ipStr ?? "").Trim().Trim('[', ']'), out ip)) return false;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            byte[] b = ip.GetAddressBytes();
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && b.Length == 4)
            {
                if (b[0] == 10 || b[0] == 127) return true;
                if (b[0] == 169 && b[1] == 254) return true;
                if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
                if (b[0] == 192 && b[1] == 168) return true;
                if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
                return false;
            }
            if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && b.Length == 16)
            {
                if (System.Net.IPAddress.IsLoopback(ip)) return true;
                if ((b[0] & 0xFE) == 0xFC) return true; // fc00::/7
                if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true; // fe80::/10
                return false;
            }
            return false;
        }

        private static List<object> CompileRules(CompiledPipeline pipeline, GeneratorOptions opts, Dictionary<string, List<string>> customHosts)
        {
            var rules = new List<object>();
            var emittedRules = new HashSet<string>(StringComparer.Ordinal);
            Action<string> addRule = line =>
            {
                if (emittedRules.Add(line))
                    rules.Add(line);
            };
            bool useDrop = opts != null && opts.UseDropForAds;

            // 预收集当前激活的保护规则，严格尊重用户禁用与改目标覆盖
            RuleSpec gdRule = null, peRule = null;
            RuleSpec iosAiRule = null, iosPushRule = null, androidFcmRule = null, androidXtraRule = null;
            foreach (var pr in pipeline.Rules)
            {
                if (pr.IsDisabled) continue;
                if (pr.Id == "S3-guard-direct") gdRule = pr;
                else if (pr.Id == "S3-proxy-exceptions") peRule = pr;
                else if (pr.Id == "S3-ios-apple-ai-geo") iosAiRule = pr;
                else if (pr.Id == "S3-ios-apple-push-loc") iosPushRule = pr;
                else if (pr.Id == "S3-android-fcm-domains") androidFcmRule = pr;
                else if (pr.Id == "S3-android-xtra") androidXtraRule = pr;
            }

            // 静态 hosts 若全部指向内网/CGNAT IP，显式输出 DOMAIN,<host>,DIRECT，防止 no-resolve 跳过后落入 MATCH,Proxy
            bool privateHostsEmitted = false;
            Action emitPrivateHosts = () =>
            {
                if (privateHostsEmitted || customHosts == null || customHosts.Count == 0) return;
                foreach (var kv in customHosts)
                {
                    if (kv.Value == null || kv.Value.Count == 0) continue;
                    bool allPriv = true;
                    foreach (var ipVal in kv.Value)
                    {
                        if (!IsPrivateOrCgnatIp(ipVal)) { allPriv = false; break; }
                    }
                    if (allPriv) addRule("DOMAIN," + kv.Key + ",DIRECT");
                }
                privateHostsEmitted = true;
            };

            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                if (r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve)
                    continue;

                if (!privateHostsEmitted && r.Layer >= RuleLayer.S1_User)
                    emitPrivateHosts();

                // Mihomo 不使用嵌套 NOT，对带 ExcludeDomainSuffixes 的去广告规则先输出激活保护规则的真实目标
                if (r.ExcludeDomainSuffixes != null && r.ExcludeDomainSuffixes.Count > 0)
                {
                    bool fold = pipeline.SingleNodeFolded;
                    string aiTgt = (!fold && pipeline.ReferencedTargets.Contains("AI")) ? "AI" : "Proxy";
                    string finTgt = (!fold && pipeline.ReferencedTargets.Contains("Finance")) ? "Finance" : "Proxy";
                    string medTgt = (!fold && pipeline.ReferencedTargets.Contains("Media")) ? "Media" : "Proxy";
                    if (gdRule != null)
                    {
                        string gdTgt = MapTarget(gdRule, useDrop);
                        foreach (var d in gdRule.DomainSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + gdTgt);
                    }
                    if (peRule != null)
                    {
                        string peTgt = MapTarget(peRule, useDrop);
                        foreach (var d in peRule.DomainSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + peTgt);
                    }
                    if (iosAiRule != null)
                    {
                        string t = MapTarget(iosAiRule, useDrop);
                        foreach (var d in iosAiRule.Domains) addRule("DOMAIN," + d + "," + t);
                    }
                    if (iosPushRule != null)
                    {
                        string t = MapTarget(iosPushRule, useDrop);
                        foreach (var d in iosPushRule.DomainSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + t);
                    }
                    if (androidFcmRule != null)
                    {
                        string t = MapTarget(androidFcmRule, useDrop);
                        foreach (var d in androidFcmRule.Domains) addRule("DOMAIN," + d + "," + t);
                    }
                    if (androidXtraRule != null)
                    {
                        string t = MapTarget(androidXtraRule, useDrop);
                        foreach (var d in androidXtraRule.DomainSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + t);
                    }
                    foreach (var d in RuleCatalog.GuardAiSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + aiTgt);
                    foreach (var d in RuleCatalog.GuardFinanceSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + finTgt);
                    foreach (var d in RuleCatalog.GuardMediaSuffixes) addRule("DOMAIN-SUFFIX," + d + "," + medTgt);
                }

                string target = MapTarget(r, useDrop);

                if (r.IpIsPrivate)
                {
                    addRule("IP-CIDR,127.0.0.0/8," + target + ",no-resolve");
                    addRule("IP-CIDR,10.0.0.0/8," + target + ",no-resolve");
                    addRule("IP-CIDR,169.254.0.0/16," + target + ",no-resolve");
                    addRule("IP-CIDR,172.16.0.0/12," + target + ",no-resolve");
                    addRule("IP-CIDR,192.168.0.0/16," + target + ",no-resolve");
                    addRule("IP-CIDR6,::1/128," + target + ",no-resolve");
                    addRule("IP-CIDR6,fc00::/7," + target + ",no-resolve");
                    addRule("IP-CIDR6,fe80::/10," + target + ",no-resolve");
                }

                if (r.IsQuicReject)
                {
                    foreach (var rs in r.RuleSets)
                        addRule("AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET," + rs + "))," + target);
                    foreach (var suf in r.DomainSuffixes)
                        addRule("AND,((NETWORK,UDP),(DST-PORT,443),(DOMAIN-SUFFIX," + suf + "))," + target);
                    continue;
                }

                foreach (var cidr in r.IpCidrs)
                {
                    string prefix = cidr.Contains(":") ? "IP-CIDR6" : "IP-CIDR";
                    addRule(prefix + "," + cidr + "," + target + (r.MihomoNoResolve ? ",no-resolve" : ""));
                }

                foreach (var port in r.Ports)
                {
                    addRule("DST-PORT," + port + "," + target);
                }

                foreach (var proc in r.ProcessNames)
                {
                    addRule("PROCESS-NAME," + proc + "," + target);
                }

                foreach (var rs in r.RuleSets)
                {
                    RuleSetDef def;
                    bool isGeoIp = RuleCatalog.RemoteSets.TryGetValue(rs, out def) && def.IsGeoIp;
                    addRule("RULE-SET," + rs + "," + target + (isGeoIp && r.MihomoNoResolve ? ",no-resolve" : ""));
                }

                foreach (var d in r.Domains)
                    addRule("DOMAIN," + d + "," + target);

                foreach (var suf in r.DomainSuffixes)
                    addRule("DOMAIN-SUFFIX," + suf + "," + target);
            }

            emitPrivateHosts();
            string finalTarget = string.Equals(pipeline.FinalTarget, "Direct", StringComparison.OrdinalIgnoreCase) ? "DIRECT" : "Proxy";
            addRule("MATCH," + finalTarget);
            return rules;
        }

        private static string MapTarget(RuleSpec r, bool useDropForAds)
        {
            if (r.Action == RuleAction.Reject)
            {
                bool isAdRule = r.Id != null && r.Id.StartsWith("S2-block-ads", StringComparison.Ordinal);
                return (useDropForAds && isAdRule) ? "REJECT-DROP" : "REJECT";
            }
            if (string.Equals(r.Target, "Direct", StringComparison.OrdinalIgnoreCase)) return "DIRECT";
            return r.Target;
        }
    }
}
