using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// sing-box 1.14 / 1.15 v5.0 现代编译器：
    /// - 原生 type:"inline" rule_set（彻底消除内联域名在 dns.rules 与 route.rules 中的 3 倍复制）
    /// - 去广告原生 logical AND + invert: true（正交内置防误杀白名单）
    /// - dns.rules 按相邻相同策略自动合并（从 40+ 条压缩到 ~10 条，严格保序）
    /// - 单节点自动拓扑折叠 + 企业 VPN 兼容
    /// </summary>
    public static partial class SingBoxCompiler
    {
        internal static readonly HashSet<string> SupportedSingBoxTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "vless", "vmess", "trojan", "shadowsocks", "shadowtls",
            "hysteria", "hysteria2", "tuic", "anytls", "naive",
            "socks", "http", "ssh", "tor", "wireguard", "tailscale"
        };

        public static bool IsSupportedNodeForPlatform(ParsedNode n, PlatformTarget platform, GeneratorOptions opts)
        {
            if (n == null || n.Raw == null) return false;
            string rawType = NodeParser.GetStr(n.Raw, "type").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(rawType) || !SupportedSingBoxTypes.Contains(rawType)) return false;
            if (platform == PlatformTarget.Windows && opts != null && opts.SkipNaiveOnWindows && rawType == "naive") return false;
            return true;
        }

        private class InlineRegistry
        {
            public List<object> InlineDefs = new List<object>();
            public Dictionary<string, string> RuleToInlineTag = new Dictionary<string, string>(StringComparer.Ordinal);
            public Dictionary<string, List<string>> RuleToExcludeTags = new Dictionary<string, List<string>>(StringComparer.Ordinal);
            private HashSet<string> _usedTags = new HashSet<string>(StringComparer.Ordinal);

            public string RegisterInline(string preferredTag, List<object> headlessRules)
            {
                if (headlessRules == null || headlessRules.Count == 0) return null;
                string tag = string.IsNullOrEmpty(preferredTag) ? "Inline-Rule" : preferredTag;
                int suffix = 2;
                while (!_usedTags.Add(tag))
                {
                    tag = preferredTag + "-" + suffix;
                    suffix++;
                }
                InlineDefs.Add(new Dictionary<string, object>
                {
                    { "tag", tag },
                    { "type", "inline" },
                    { "rules", headlessRules }
                });
                return tag;
            }
        }

        private class DnsCoalesceStep
        {
            public DnsPolicy Policy;
            public string ClashMode;
            public List<string> ExcludeTags = new List<string>();
            public List<string> RuleSets = new List<string>();
        }

        public static string GetOutputFileName(PlatformTarget platform, bool enableTun)
        {
            return GetOutputFileName(platform, enableTun, RoutingMode.WhitelistProxy);
        }

        public static string GetOutputFileName(PlatformTarget platform, bool enableTun, RoutingMode routing)
        {
            RuleProfileTier defaultTier = platform == PlatformTarget.iOS ? RuleProfileTier.Lite : RuleProfileTier.Balanced;
            return GetOutputFileName(platform, enableTun, routing, defaultTier);
        }

        public static string GetOutputFileName(PlatformTarget platform, bool enableTun, RoutingMode routing, RuleProfileTier tier)
        {
            string pName = platform == PlatformTarget.iOS ? "iOS" : platform.ToString();
            string tierName = tier == RuleProfileTier.Lite ? "Lite" : (tier == RuleProfileTier.Full ? "Full" : "Balanced");
            string modeName = routing == RoutingMode.BlacklistDirect ? "Blacklist" : "Whitelist";
            return string.Format("{0}-{1}-{2}-{3}.json", pName, enableTun ? "TUN" : "NoTUN", tierName, modeName);
        }

        public static string Generate(
            PlatformTarget platform,
            bool enableTun,
            List<ParsedNode> inputNodes,
            GeneratorOptions opts,
            out int injectedCount,
            out int skippedNaiveCount)
        {
            if (opts == null) opts = new GeneratorOptions();
            skippedNaiveCount = 0;

            var effectiveNodes = new List<ParsedNode>();
            if (inputNodes != null)
            {
                foreach (var n in inputNodes)
                {
                    if (opts.StripTemplateNodes)
                    {
                        string reason;
                        if (NodeParser.IsTemplateOrDummyNode(n, out reason)) continue;
                    }
                    string preType = n.Raw != null ? NodeParser.GetStr(n.Raw, "type").Trim().ToLowerInvariant() : "";
                    if (string.IsNullOrEmpty(preType) || !SupportedSingBoxTypes.Contains(preType))
                    {
                        skippedNaiveCount++;
                        continue;
                    }
                    if (platform == PlatformTarget.Windows && opts.SkipNaiveOnWindows && preType == "naive")
                    {
                        skippedNaiveCount++;
                        continue;
                    }
                    var rawCopy = JsonHelper.DeepCloneDict(n.Raw);
                    string rawType = NodeParser.GetStr(rawCopy, "type").Trim().ToLowerInvariant();
                    if (rawType == "wireguard") rawCopy = NodeParser.MigrateLegacyWireGuardIfNeeded(rawCopy);
                    NodeParser.SanitizeNodeFor114(rawCopy);
                    bool isEp = n.IsEndpoint || NodeParser.IsEndpointType(rawType);
                    if (!isEp) ApplyDialAndMuxOptions(rawCopy, rawType, opts);
                    effectiveNodes.Add(new ParsedNode
                    {
                        Selected = true,
                        Tag = n.Tag,
                        Type = n.Type,
                        Server = n.Server,
                        Source = n.Source,
                        IsEndpoint = isEp,
                        Raw = rawCopy
                    });
                }
            }

            NodeParser.DeduplicateTags(effectiveNodes);
            GroupBuilder.SanitizeSingBoxDetours(effectiveNodes, opts.EnableTailscaleEndpoint);

            var outboundNodes = effectiveNodes.Where(x => !x.IsEndpoint).ToList();
            var endpointNodes = effectiveNodes.Where(x => x.IsEndpoint).ToList();
            var allTags = effectiveNodes.Select(x => x.Tag).ToList();
            injectedCount = allTags.Count;

            var pipeline = RulePipeline.Build(platform, false, enableTun, opts, false, allTags.Count);
            var groupPlan = GroupBuilder.BuildPlan(allTags, opts, pipeline, "Direct");
            var inlineReg = BuildInlineRegistry(pipeline);

            // v5.1 / v5.2 静态 Hosts（0ms 解析自建 VPS / NAS，并自动绑定匹配出站/WireGuard endpoint 的 domain_resolver）
            var customHosts = RuleCatalog.ParseCustomHosts(opts.CustomHosts);
            string hostsInlineTag = null;
            if (customHosts.Count > 0)
            {
                var hostNames = customHosts.Keys.ToList();
                hostsInlineTag = inlineReg.RegisterInline("Inline-Hosts", new List<object>
                {
                    new Dictionary<string, object> { { "domain", ToObjList(hostNames) } }
                });
                foreach (var ob in outboundNodes)
                {
                    string srv = NodeParser.GetStr(ob.Raw, "server");
                    if (!string.IsNullOrEmpty(srv) && customHosts.ContainsKey(srv))
                        ob.Raw["domain_resolver"] = "DNS-Hosts";
                }
                foreach (var ep in endpointNodes)
                {
                    if (ep.Raw != null && ep.Raw.ContainsKey("peers") && ep.Raw["peers"] is System.Collections.IList)
                    {
                        // 仅当全部非 IP peer 域名均在 customHosts 中时才绑定 DNS-Hosts，防止多 peer 中公网域名解析失败
                        bool anyHostMatched = false;
                        bool allHostsMatched = true;
                        foreach (var pObj in (System.Collections.IList)ep.Raw["peers"])
                        {
                            var pd = pObj as Dictionary<string, object>;
                            if (pd == null) continue;
                            string addr = NodeParser.GetStr(pd, "address").Trim().Trim('[', ']');
                            if (string.IsNullOrEmpty(addr)) continue;
                            System.Net.IPAddress pIp;
                            if (System.Net.IPAddress.TryParse(addr, out pIp)) continue;
                            if (customHosts.ContainsKey(addr)) anyHostMatched = true;
                            else allHostsMatched = false;
                        }
                        if (anyHostMatched && allHostsMatched)
                            ep.Raw["domain_resolver"] = "DNS-Hosts";
                    }
                }
            }

            // v5.1 TLS Fragment route-options（抗轻度 SNI 干扰）
            string tlsFragInlineTag = null;
            if (opts.EnableTlsFragment)
            {
                tlsFragInlineTag = inlineReg.RegisterInline("Inline-TLS-Fragment", new List<object>
                {
                    new Dictionary<string, object>
                    {
                        { "domain_suffix", new List<object> { "github.com", "githubusercontent.com", "wikipedia.org", "wikimedia.org" } }
                    }
                });
            }

            bool useDomesticMirrorHttp = RuleCatalog.UsesDomesticMirror(opts.RuleSource, opts.MirrorPrefix);
            bool useNativeApiService = opts.EnableExternalUi &&
                (opts.ExternalUi == ExternalUiKind.SingBoxDashboard || opts.ExternalUi == ExternalUiKind.SingDeck);
            bool uiUsesMirror = !string.IsNullOrWhiteSpace(opts.MirrorPrefix);
            int clashPort = (opts.ClashApiPort > 0 && opts.ClashApiPort <= 65535) ? opts.ClashApiPort : 9090;
            string clashSecret = string.IsNullOrWhiteSpace(opts.ClashApiSecret) ? GeneratorOptions.GenerateDefaultSecret() : opts.ClashApiSecret.Trim();

            var root = new Dictionary<string, object>();
            root["log"] = new Dictionary<string, object>
            {
                { "level", "info" },
                { "timestamp", true }
            };

            var httpClients = new List<object>();
            if (useDomesticMirrorHttp)
            {
                httpClients.Add(new Dictionary<string, object>
                {
                    { "tag", "Direct-HTTP" }
                });
            }
            else
            {
                httpClients.Add(new Dictionary<string, object>
                {
                    { "tag", "Proxy-HTTP" },
                    { "detour", "Proxy" }
                });
                if (useNativeApiService && uiUsesMirror)
                {
                    httpClients.Add(new Dictionary<string, object>
                    {
                        { "tag", "Direct-HTTP" }
                    });
                }
            }
            root["http_clients"] = httpClients;

            root["dns"] = CompileDns(platform, pipeline, opts, inlineReg, customHosts, hostsInlineTag);
            root["inbounds"] = CompileInbounds(platform, enableTun, opts, pipeline);
            root["outbounds"] = CompileOutbounds(groupPlan, outboundNodes);

            var allEndpoints = new List<object>();
            foreach (var ep in endpointNodes) allEndpoints.Add(ep.Raw);
            if (opts.EnableTailscaleEndpoint)
            {
                var tsEp = new Dictionary<string, object>
                {
                    { "type", "tailscale" },
                    { "tag", "ts-ep" },
                    { "state_directory", "tailscale" },
                    { "hostname", string.IsNullOrWhiteSpace(opts.TailscaleHostname) ? "sing-box" : opts.TailscaleHostname.Trim() },
                    { "accept_routes", true }
                };
                if (!string.IsNullOrWhiteSpace(opts.TailscaleAuthKey))
                    tsEp["auth_key"] = opts.TailscaleAuthKey.Trim();
                allEndpoints.Add(tsEp);
            }
            if (allEndpoints.Count > 0)
                root["endpoints"] = allEndpoints;

            root["route"] = CompileRoute(pipeline, opts, useDomesticMirrorHttp, inlineReg, tlsFragInlineTag, hostsInlineTag);

            string pCode = platform == PlatformTarget.iOS ? "ios" : (platform == PlatformTarget.Android ? "android" : "win");
            string cacheId = string.Format("{0}-{1}-{2}-{3}",
                pCode,
                enableTun ? "tun" : "notun",
                opts.Routing == RoutingMode.BlacklistDirect ? "bl" : "wl",
                pipeline.UseFakeIp ? "fakeip" : "realip");

            var cacheFile = new Dictionary<string, object>
            {
                { "enabled", true },
                { "cache_id", cacheId },
                { "store_dns", true }
            };
            if (pipeline.UseFakeIp) cacheFile["store_fakeip"] = true;

            var experimental = new Dictionary<string, object>
            {
                { "cache_file", cacheFile }
            };

            if (useNativeApiService)
            {
                root["services"] = new List<object>
                {
                    new Dictionary<string, object>
                    {
                        { "type", "api" },
                        { "tag", "api-srv" },
                        { "listen", "127.0.0.1" },
                        { "listen_port", clashPort },
                        { "secret", clashSecret },
                        { "dashboard", new Dictionary<string, object>
                            {
                                { "enabled", true },
                                { "path", RuleCatalog.GetExternalUiDirName(opts.ExternalUi) },
                                { "download_url", RuleCatalog.GetExternalUiDownloadUrl(opts.ExternalUi, opts.MirrorPrefix) },
                                { "http_client", uiUsesMirror ? "Direct-HTTP" : "Proxy-HTTP" }
                            }
                        }
                    }
                };
            }
            else
            {
                var clashApi = new Dictionary<string, object>
                {
                    { "external_controller", "127.0.0.1:" + clashPort },
                    { "secret", clashSecret },
                    { "default_mode", "rule" }
                };
                if (opts.EnableExternalUi)
                {
                    string uiUrl = RuleCatalog.GetExternalUiDownloadUrl(opts.ExternalUi, opts.MirrorPrefix, opts.CustomExternalUiUrl);
                    string uiDir = RuleCatalog.GetExternalUiDirName(opts.ExternalUi);
                    if (!string.IsNullOrEmpty(uiUrl) && !string.IsNullOrEmpty(uiDir))
                    {
                        clashApi["external_ui"] = uiDir;
                        clashApi["external_ui_download_url"] = uiUrl;
                        clashApi["external_ui_download_detour"] = uiUsesMirror ? "Direct" : "Proxy";
                    }
                }
                experimental["clash_api"] = clashApi;
            }

            root["experimental"] = experimental;

            return JsonHelper.Format(root);
        }

        private static void ApplyDialAndMuxOptions(Dictionary<string, object> raw, string rawType, GeneratorOptions opts)
        {
            if (raw == null) return;
            // 默认 5s 连接超时，防止坏节点卡死几十秒
            if (!raw.ContainsKey("connect_timeout"))
                raw["connect_timeout"] = "5s";

            bool isTcpCapable = rawType == "vless" || rawType == "vmess" || rawType == "trojan" ||
                                rawType == "shadowsocks" || rawType == "socks" || rawType == "http";
            if (isTcpCapable)
            {
                if (opts.EnableTcpFastOpen) raw["tcp_fast_open"] = true;
                if (opts.EnableTcpMultiPath) raw["tcp_multi_path"] = true;
            }

            if (opts.EnableMultiplex && !raw.ContainsKey("multiplex"))
            {
                bool hasVisionFlow = rawType == "vless" && !string.IsNullOrEmpty(NodeParser.GetStr(raw, "flow"));
                string trType = "";
                if (raw.ContainsKey("transport") && raw["transport"] is Dictionary<string, object>)
                    trType = NodeParser.GetStr((Dictionary<string, object>)raw["transport"], "type").Trim().ToLowerInvariant();
                bool isH2Transport = trType == "grpc" || trType == "http";
                bool muxSafe = !isH2Transport && (rawType == "vmess" || rawType == "trojan" || rawType == "shadowsocks" || (rawType == "vless" && !hasVisionFlow));
                if (muxSafe)
                {
                    raw["multiplex"] = new Dictionary<string, object>
                    {
                        { "enabled", true },
                        { "protocol", "h2mux" },
                        { "max_connections", 4 },
                        { "min_streams", 4 },
                        { "padding", true }
                    };
                }
            }
        }

        private static InlineRegistry BuildInlineRegistry(CompiledPipeline pipeline)
        {
            var reg = new InlineRegistry();

            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                if (r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve)
                    continue;

                var headless = new List<object>();
                if (r.Domains != null && r.Domains.Count > 0)
                    headless.Add(new Dictionary<string, object> { { "domain", ToObjList(r.Domains) } });
                if (r.DomainSuffixes != null && r.DomainSuffixes.Count > 0)
                    headless.Add(new Dictionary<string, object> { { "domain_suffix", ToObjList(r.DomainSuffixes) } });
                if (r.ProcessNames != null && r.ProcessNames.Count > 0)
                    headless.Add(new Dictionary<string, object> { { "process_name", ToObjList(r.ProcessNames) } });

                if (headless.Count > 0)
                {
                    string pref = !string.IsNullOrEmpty(r.InlineSetTag) ? r.InlineSetTag : ("Inline-" + r.Id);
                    string tag = reg.RegisterInline(pref, headless);
                    if (!string.IsNullOrEmpty(tag))
                        reg.RuleToInlineTag[r.Id] = tag;
                }
            }

            // v5.2 零重复去广告白名单：复用 Inline-Guard-Direct + Inline-Proxy-Exceptions，仅补注册海外保护小表
            string sharedOverseasAllowTag = null;
            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled || r.ExcludeDomainSuffixes == null || r.ExcludeDomainSuffixes.Count == 0)
                    continue;

                var exTags = new List<string>();
                bool hasBothActiveDomainOnly = false;
                RuleSpec gdSpec = pipeline.Rules.FirstOrDefault(x => x.Id == "S3-guard-direct" && !x.IsDisabled);
                RuleSpec peSpec = pipeline.Rules.FirstOrDefault(x => x.Id == "S3-proxy-exceptions" && !x.IsDisabled);
                if (gdSpec != null && peSpec != null &&
                    gdSpec.Domains.Count == 0 && gdSpec.ProcessNames.Count == 0 && gdSpec.IpCidrs.Count == 0 &&
                    peSpec.Domains.Count == 0 && peSpec.ProcessNames.Count == 0 && peSpec.IpCidrs.Count == 0)
                {
                    string t1, t2;
                    if (reg.RuleToInlineTag.TryGetValue("S3-guard-direct", out t1) && !string.IsNullOrEmpty(t1) &&
                        reg.RuleToInlineTag.TryGetValue("S3-proxy-exceptions", out t2) && !string.IsNullOrEmpty(t2))
                    {
                        exTags.Add(t1);
                        exTags.Add(t2);
                        hasBothActiveDomainOnly = true;
                    }
                }

                if (hasBothActiveDomainOnly)
                {
                    if (sharedOverseasAllowTag == null)
                    {
                        var overseas = RuleCatalog.GetOverseasAdAllowlistSuffixes();
                        if (overseas.Count > 0)
                        {
                            sharedOverseasAllowTag = reg.RegisterInline("Inline-Guard-Overseas", new List<object>
                            {
                                new Dictionary<string, object> { { "domain_suffix", ToObjList(overseas) } }
                            });
                        }
                    }
                    if (!string.IsNullOrEmpty(sharedOverseasAllowTag))
                        exTags.Add(sharedOverseasAllowTag);

                    // 零重复复用平台关键保护内联表（Android Play/FCM/XTRA、iOS Apple AI Geo / Push）
                    string[] platGuardIds = new[] { "S3-android-fcm-domains", "S3-android-xtra", "S3-ios-apple-ai-geo", "S3-ios-apple-push-loc" };
                    for (int pi = 0; pi < platGuardIds.Length; pi++)
                    {
                        string pid = platGuardIds[pi];
                        RuleSpec pSpec = pipeline.Rules.FirstOrDefault(x => x.Id == pid && !x.IsDisabled);
                        if (pSpec != null && pSpec.ProcessNames.Count == 0 && pSpec.IpCidrs.Count == 0 &&
                            (pSpec.Domains.Count > 0 || pSpec.DomainSuffixes.Count > 0))
                        {
                            string pt;
                            if (reg.RuleToInlineTag.TryGetValue(pid, out pt) && !string.IsNullOrEmpty(pt) && !exTags.Contains(pt))
                                exTags.Add(pt);
                        }
                    }
                }
                else
                {
                    string perRuleTag = reg.RegisterInline("Inline-Ad-Allow-" + r.Id, new List<object>
                    {
                        new Dictionary<string, object> { { "domain_suffix", ToObjList(r.ExcludeDomainSuffixes) } }
                    });
                    if (!string.IsNullOrEmpty(perRuleTag))
                        exTags.Add(perRuleTag);
                }

                if (exTags.Count > 0)
                    reg.RuleToExcludeTags[r.Id] = exTags;
            }

            return reg;
        }

        private static List<string> CollectRuleSetTags(RuleSpec r, InlineRegistry reg)
        {
            var tags = new List<string>();
            if (r.RuleSets != null)
            {
                for (int i = 0; i < r.RuleSets.Count; i++)
                {
                    if (!tags.Contains(r.RuleSets[i])) tags.Add(r.RuleSets[i]);
                }
            }
            string inlineTag;
            if (reg.RuleToInlineTag.TryGetValue(r.Id, out inlineTag) && !string.IsNullOrEmpty(inlineTag))
            {
                if (!tags.Contains(inlineTag)) tags.Add(inlineTag);
            }
            return tags;
        }

        private static object SingleOrList(List<string> tags)
        {
            if (tags.Count == 1) return tags[0];
            return ToObjList(tags);
        }

        private static List<object> CompileInbounds(PlatformTarget platform, bool enableTun, GeneratorOptions opts, CompiledPipeline pipeline)
        {
            var inbounds = new List<object>();
            int mixedPort = (opts.MixedPort > 0 && opts.MixedPort <= 65535) ? opts.MixedPort : 7890;

            if (enableTun)
            {
                var tunAddrs = new List<object>
                {
                    "172.19.0.1/30",
                    "fdfe:dcba:9876::1/126"
                };

                var excludeAddrs = new List<object>();
                if (platform == PlatformTarget.Windows && opts.EnableEnterpriseVpnBypass)
                    excludeAddrs.Add("10.0.0.0/8");
                if (!opts.EnableTailscaleEndpoint)
                    excludeAddrs.Add("100.64.0.0/10");
                if (platform == PlatformTarget.Windows)
                {
                    // 拆分排除 WSL2 / Docker 的 172.16.0.0/12，避开 TUN 自身的 172.19.0.1/30
                    excludeAddrs.Add("172.16.0.0/15");
                    excludeAddrs.Add("172.18.0.0/16");
                    excludeAddrs.Add("172.20.0.0/14");
                    excludeAddrs.Add("172.24.0.0/13");
                }
                excludeAddrs.Add("224.0.0.0/4");
                excludeAddrs.Add("ff00::/8");

                var tun = new Dictionary<string, object>
                {
                    { "type", "tun" },
                    { "tag", "Tun-In" },
                    { "address", tunAddrs },
                    { "auto_route", true },
                    { "strict_route", true },
                    { "route_exclude_address", excludeAddrs },
                    { "dns_mode", "hijack" }
                };

                bool hasGeoIpCn = pipeline != null && pipeline.RequiredRuleSets.Any(s => s.Tag == "GeoIP-CN");
                if (opts.EnableTunExcludeCnIp && platform != PlatformTarget.iOS && pipeline != null && !pipeline.UseFakeIp && hasGeoIpCn)
                    tun["route_exclude_address_set"] = new List<object> { "GeoIP-CN" };

                if (platform == PlatformTarget.iOS)
                {
                    tun["platform"] = new Dictionary<string, object>
                    {
                        {
                            "http_proxy", new Dictionary<string, object>
                            {
                                { "enabled", true },
                                { "server", "127.0.0.1" },
                                { "server_port", mixedPort }
                            }
                        }
                    };
                }

                if (platform == PlatformTarget.Android && opts.EnableAndroidEnhancements)
                {
                    var pkgs = new List<object>();
                    var existing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    var basePkgs = (opts.Overrides != null && opts.Overrides.AndroidExcludePackagesOverride != null)
                        ? opts.Overrides.AndroidExcludePackagesOverride
                        : new List<string>(RuleCatalog.AndroidExcludePackages);
                    foreach (var p in basePkgs)
                    {
                        if (!string.IsNullOrWhiteSpace(p) && existing.Add(p.Trim())) pkgs.Add(p.Trim());
                    }
                    foreach (var extra in RuleCatalog.ParseDomainList(opts.CustomAndroidExcludePackages))
                    {
                        if (existing.Add(extra)) pkgs.Add(extra);
                    }
                    tun["exclude_package"] = pkgs;
                }

                inbounds.Add(tun);
            }

            string mixedListen = (platform == PlatformTarget.Windows && opts.AllowLan)
                ? "::"
                : "127.0.0.1";
            var mixed = new Dictionary<string, object>
            {
                { "type", "mixed" },
                { "tag", "Mixed-In" },
                { "listen", mixedListen },
                { "listen_port", mixedPort }
            };
            if (!enableTun && platform == PlatformTarget.Windows && opts.EnableWinSystemProxyForNoTun)
                mixed["set_system_proxy"] = true;

            inbounds.Add(mixed);
            return inbounds;
        }

        private static List<object> CompileOutbounds(GroupPlan plan, List<ParsedNode> outboundNodes)
        {
            var outbounds = new List<object>();
            foreach (var g in plan.Groups)
            {
                if (g.IsUrlTest)
                {
                    outbounds.Add(new Dictionary<string, object>
                    {
                        { "type", "urltest" },
                        { "tag", g.Tag },
                        { "outbounds", ToObjList(g.Members) },
                        { "url", "https://www.gstatic.com/generate_204" },
                        { "interval", Math.Max(1, g.IntervalSec / 60) + "m" },
                        { "tolerance", g.ToleranceMs }
                    });
                }
                else
                {
                    var sel = new Dictionary<string, object>
                    {
                        { "type", "selector" },
                        { "tag", g.Tag },
                        { "outbounds", ToObjList(g.Members) },
                        { "default", g.DefaultMember }
                    };
                    if (g.InterruptExistConnections)
                        sel["interrupt_exist_connections"] = true;
                    outbounds.Add(sel);
                }
            }

            foreach (var n in outboundNodes) outbounds.Add(n.Raw);

            outbounds.Add(new Dictionary<string, object>
            {
                { "type", "direct" },
                { "tag", "Direct" }
            });

            return outbounds;
        }

        private static List<object> ToObjList(List<string> items)
        {
            var list = new List<object>(items.Count);
            for (int i = 0; i < items.Count; i++) list.Add(items[i]);
            return list;
        }

        public static bool RunSingBoxCheck(string singBoxExe, string configPath, out string output)
        {
            var psi = new ProcessStartInfo
            {
                FileName = singBoxExe,
                Arguments = string.Format("check -c \"{0}\"", configPath),
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            };

            var outBuf = new StringBuilder();
            var errBuf = new StringBuilder();
            using (var proc = Process.Start(psi))
            {
                proc.OutputDataReceived += (s, e) => { if (e.Data != null) outBuf.AppendLine(e.Data); };
                proc.ErrorDataReceived += (s, e) => { if (e.Data != null) errBuf.AppendLine(e.Data); };
                proc.BeginOutputReadLine();
                proc.BeginErrorReadLine();
                bool exited = proc.WaitForExit(15000);
                if (!exited)
                {
                    try { proc.Kill(); } catch { }
                    output = "sing-box check 超时 (>15s)";
                    return false;
                }
                proc.WaitForExit();
                output = (outBuf.ToString() + "\r\n" + errBuf.ToString()).Trim();
                return proc.ExitCode == 0;
            }
        }
    }
}
