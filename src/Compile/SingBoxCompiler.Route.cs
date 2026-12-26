using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    public static partial class SingBoxCompiler
    {
        private static Dictionary<string, object> CompileRoute(
            CompiledPipeline pipeline,
            GeneratorOptions opts,
            bool useDomesticMirrorHttp,
            InlineRegistry reg,
            string tlsFragInlineTag,
            string hostsInlineTag)
        {
            var ruleSets = new List<object>();
            // 先输出原生 inline rule_set（单次定义，dns 与 route 共用）
            ruleSets.AddRange(reg.InlineDefs);

            bool isLite = pipeline.EffectiveTier == RuleProfileTier.Lite;
            foreach (var def in pipeline.RequiredRuleSets)
            {
                string url = RuleCatalog.BuildSingBoxRuleSetUrl(def, opts.RuleSource, opts.MirrorPrefix);
                string interval = isLite ? def.LiteInterval : def.Interval;
                ruleSets.Add(new Dictionary<string, object>
                {
                    { "tag", def.Tag },
                    { "type", "remote" },
                    { "format", "binary" },
                    { "url", url },
                    { "update_interval", interval }
                });
            }

            var trustedSsids = RuleCatalog.ParseCommaList(opts.TrustedWifiSsids);
            bool useMosDns = !string.Equals(pipeline.FinalTarget, "Direct", StringComparison.OrdinalIgnoreCase) &&
                             !pipeline.UseFakeIp &&
                             pipeline.RequiredRuleSets.Any(s => s.Tag == "GeoSite-NonCN") &&
                             pipeline.RequiredRuleSets.Any(s => s.Tag == "GeoIP-CN");
            bool tlsFragEmitted = false;
            bool hostsMixedResolveEmitted = false;
            bool s0LocalBatchEmitted = false;
            bool wifiRouteEmitted = trustedSsids.Count == 0;
            var s0LocalBatchTags = new List<string>();
            foreach (var sr in pipeline.Rules)
            {
                if (!sr.IsDisabled && sr.Layer == RuleLayer.S0_System && sr.RequiresMixedLocalResolve &&
                    sr.Action == RuleAction.Route && string.Equals(sr.Target, "Direct", StringComparison.OrdinalIgnoreCase))
                {
                    foreach (var tg in CollectRuleSetTags(sr, reg))
                    {
                        if (!s0LocalBatchTags.Contains(tg)) s0LocalBatchTags.Add(tg);
                    }
                }
            }
            var rules = new List<object>();
            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;

                // 可信 Wi-Fi 自动直连置于 S0 系统底层（sniff / hijack-dns / Hosts / Tailscale / 私有 IP / 本地域名）之后、clash_mode 与 S1 之前
                if (!wifiRouteEmitted && (!string.IsNullOrEmpty(r.ClashMode) || r.Layer >= RuleLayer.S1_User))
                {
                    rules.Add(new Dictionary<string, object>
                    {
                        { "wifi_ssid", ToObjList(trustedSsids) },
                        { "outbound", "Direct" }
                    });
                    wifiRouteEmitted = true;
                }

                // 在 S3 业务路由之前插入 TLS Fragment route-options
                if (!tlsFragEmitted && !string.IsNullOrEmpty(tlsFragInlineTag) && r.Layer >= RuleLayer.S3_Service)
                {
                    rules.Add(new Dictionary<string, object>
                    {
                        { "rule_set", tlsFragInlineTag },
                        { "action", "route-options" },
                        { "tls_fragment", true }
                    });
                    tlsFragEmitted = true;
                }

                if (r.Action == RuleAction.Sniff)
                {
                    // 跳过 SSH/SMTP/IMAP/POP3/MySQL/PostgreSQL/Redis 等服务端先发 banner 端口，并显式指定 sniffer 白名单（含 stun）
                    rules.Add(new Dictionary<string, object>
                    {
                        { "port", new List<object> { 22, 25, 110, 143, 465, 587, 993, 995, 3306, 5432, 6379 } },
                        { "invert", true },
                        { "action", "sniff" },
                        { "sniffer", new List<object> { "http", "tls", "quic", "dns", "stun", "bittorrent" } },
                        { "timeout", "300ms" }
                    });
                    continue;
                }
                if (r.Action == RuleAction.HijackDns)
                {
                    rules.Add(new Dictionary<string, object>
                    {
                        { "type", "logical" },
                        { "mode", "or" },
                        {
                            "rules", new List<object>
                            {
                                new Dictionary<string, object> { { "protocol", "dns" } },
                                new Dictionary<string, object> { { "port", 53 } }
                            }
                        },
                        { "action", "hijack-dns" }
                    });
                    // NoTUN (Mixed-In) 模式下无条件先用 DNS-Hosts 解析自定义静态域名（不依赖 S0-private-ip 是否启用）
                    if (!hostsMixedResolveEmitted && !string.IsNullOrEmpty(hostsInlineTag))
                    {
                        rules.Add(new Dictionary<string, object>
                        {
                            { "inbound", "Mixed-In" },
                            { "rule_set", hostsInlineTag },
                            { "action", "resolve" },
                            { "server", "DNS-Hosts" }
                        });
                        hostsMixedResolveEmitted = true;
                    }
                    // Tailscale Endpoint 路由与 S0-private-ip 解耦，且置于 ip_is_private 之前防 fd7a::/48 被 fc00::/7 截胡
                    if (opts.EnableTailscaleEndpoint)
                    {
                        rules.Add(new Dictionary<string, object>
                        {
                            { "ip_cidr", new List<object> { "100.64.0.0/10", "fd7a:115c:a1e0::/48" } },
                            { "outbound", "ts-ep" }
                        });
                    }
                    continue;
                }
                if (r.Action == RuleAction.Resolve)
                {
                    var resRule = new Dictionary<string, object>
                    {
                        { "action", "resolve" }
                    };
                    if (!(useMosDns && string.Equals(r.Id, "S4-region-resolve", StringComparison.Ordinal)))
                    {
                        resRule["server"] = r.ResolveServer ?? "DNS-Proxy";
                        if (string.Equals(r.Id, "S4-region-resolve", StringComparison.Ordinal) &&
                            opts.Ipv6 == Ipv6Mode.LocalIpv4First)
                        {
                            resRule["strategy"] = "ipv4_only";
                        }
                    }
                    if (!string.IsNullOrEmpty(r.Inbound))
                        resRule["inbound"] = r.Inbound;
                    rules.Add(resRule);
                    continue;
                }

                if (r.IpIsPrivate && r.IpCidrs.Count > 0)
                {
                    var privRule = new Dictionary<string, object> { { "ip_is_private", true } };
                    if (r.Action == RuleAction.Reject) privRule["action"] = "reject";
                    else privRule["outbound"] = r.Target;
                    rules.Add(privRule);

                    var remainingCidrs = opts.EnableTailscaleEndpoint
                        ? r.IpCidrs.Where(c => !string.Equals(c, "100.64.0.0/10", StringComparison.OrdinalIgnoreCase)).ToList()
                        : r.IpCidrs;
                    if (remainingCidrs.Count > 0)
                    {
                        var cidrRule = new Dictionary<string, object> { { "ip_cidr", ToObjList(remainingCidrs) } };
                        if (r.Action == RuleAction.Reject) cidrRule["action"] = "reject";
                        else cidrRule["outbound"] = r.Target;
                        rules.Add(cidrRule);
                    }
                    continue;
                }

                // v5.2.1 合并 S0 全部 RequiresMixedLocalResolve 规则（仅合并仍指向 Direct 的规则，尊重用户覆盖）
                if (r.Layer == RuleLayer.S0_System && r.RequiresMixedLocalResolve && s0LocalBatchTags.Count > 0 &&
                    r.Action == RuleAction.Route && string.Equals(r.Target, "Direct", StringComparison.OrdinalIgnoreCase))
                {
                    if (!s0LocalBatchEmitted)
                    {
                        rules.Add(new Dictionary<string, object>
                        {
                            { "inbound", "Mixed-In" },
                            { "rule_set", SingleOrList(s0LocalBatchTags) },
                            { "action", "resolve" },
                            { "server", "DNS-Local" },
                            { "disable_cache", true }
                        });
                        rules.Add(new Dictionary<string, object>
                        {
                            { "rule_set", SingleOrList(s0LocalBatchTags) },
                            { "outbound", "Direct" }
                        });
                        s0LocalBatchEmitted = true;
                    }
                    continue;
                }

                var allTags = CollectRuleSetTags(r, reg);

                // QUIC 降级：合并远程 GeoSite-YouTube 与 Inline-Quic-Downgrade 为单条规则（rule_set 数组为 OR）
                if (r.IsQuicReject)
                {
                    if (allTags.Count > 0)
                    {
                        var qRule = new Dictionary<string, object>
                        {
                            { "protocol", "quic" },
                            { "rule_set", SingleOrList(allTags) }
                        };
                        if (r.Action == RuleAction.Reject) qRule["action"] = "reject";
                        else qRule["outbound"] = r.Target;
                        rules.Add(qRule);
                    }
                    continue;
                }

                // 带逻辑取反白名单的规则（去广告：GeoSite-Ads AND NOT [Inline-Guard-Direct, Inline-Proxy-Exceptions, Inline-Guard-Overseas]）
                List<string> exTags;
                if (reg.RuleToExcludeTags.TryGetValue(r.Id, out exTags) && exTags != null && exTags.Count > 0 && allTags.Count > 0)
                {
                    var logicalRule = new Dictionary<string, object>
                    {
                        { "type", "logical" },
                        { "mode", "and" },
                        {
                            "rules", new List<object>
                            {
                                new Dictionary<string, object> { { "rule_set", SingleOrList(allTags) } },
                                new Dictionary<string, object> { { "rule_set", SingleOrList(exTags) }, { "invert", true } }
                            }
                        }
                    };
                    if (r.Action == RuleAction.Reject)
                    {
                        logicalRule["action"] = "reject";
                        if (opts.UseDropForAds && r.Id.StartsWith("S2-block-ads", StringComparison.Ordinal))
                            logicalRule["method"] = "drop";
                    }
                    else
                        logicalRule["outbound"] = r.Target;
                    rules.Add(logicalRule);
                    continue;
                }

                if (r.RequiresMixedLocalResolve && allTags.Count > 0)
                {
                    rules.Add(new Dictionary<string, object>
                    {
                        { "inbound", "Mixed-In" },
                        { "rule_set", SingleOrList(allTags) },
                        { "action", "resolve" },
                        { "server", "DNS-Local" },
                        { "disable_cache", true }
                    });
                }

                var ruleObj = new Dictionary<string, object>();
                if (!string.IsNullOrEmpty(r.Inbound)) ruleObj["inbound"] = r.Inbound;
                if (!string.IsNullOrEmpty(r.ClashMode)) ruleObj["clash_mode"] = r.ClashMode;
                if (!string.IsNullOrEmpty(r.Network)) ruleObj["network"] = r.Network;
                if (!string.IsNullOrEmpty(r.Protocol)) ruleObj["protocol"] = r.Protocol;
                if (r.IpIsPrivate) ruleObj["ip_is_private"] = true;
                if (r.IpCidrs.Count > 0) ruleObj["ip_cidr"] = ToObjList(r.IpCidrs);
                if (r.Ports.Count == 1) ruleObj["port"] = r.Ports[0];
                else if (r.Ports.Count > 1) ruleObj["port"] = r.Ports.Cast<object>().ToList();
                if (allTags.Count > 0) ruleObj["rule_set"] = SingleOrList(allTags);

                if (r.Action == RuleAction.Reject)
                {
                    ruleObj["action"] = "reject";
                    if (opts.UseDropForAds && r.Id != null && r.Id.StartsWith("S2-block-ads", StringComparison.Ordinal))
                        ruleObj["method"] = "drop";
                    rules.Add(ruleObj);
                    continue;
                }

                // FakeIP 下 BT/网盘进程先通过 DNS-Direct 拿真实 IP，避免客户端拿到 198.18.x.x 后上报 Tracker 失败
                bool isWinBtFakeIpResolve = pipeline.UseFakeIp &&
                    string.Equals(r.Id, "S3-win-processes", StringComparison.Ordinal) &&
                    r.Action == RuleAction.Route &&
                    string.Equals(r.Target, "Direct", StringComparison.OrdinalIgnoreCase) &&
                    allTags.Count > 0;
                if (isWinBtFakeIpResolve)
                {
                    var btRes = new Dictionary<string, object>
                    {
                        { "rule_set", SingleOrList(allTags) },
                        { "action", "resolve" },
                        { "server", "DNS-Direct" }
                    };
                    if (opts.Ipv6 == Ipv6Mode.LocalIpv4First)
                        btRes["strategy"] = "ipv4_only";
                    rules.Add(btRes);
                }

                // v5.2 相邻同目标纯 rule_set 路由规则自动聚合（大幅精简 route.rules 行数）
                bool isSimpleRouteSetRule =
                    !isWinBtFakeIpResolve &&
                    r.Action == RuleAction.Route &&
                    allTags.Count > 0 &&
                    string.IsNullOrEmpty(r.Inbound) &&
                    string.IsNullOrEmpty(r.ClashMode) &&
                    string.IsNullOrEmpty(r.Network) &&
                    string.IsNullOrEmpty(r.Protocol) &&
                    !r.IpIsPrivate &&
                    r.IpCidrs.Count == 0 &&
                    r.Ports.Count == 0 &&
                    !r.RequiresMixedLocalResolve;

                if (isSimpleRouteSetRule && rules.Count > 0)
                {
                    var prevDict = rules[rules.Count - 1] as Dictionary<string, object>;
                    if (prevDict != null &&
                        prevDict.ContainsKey("rule_set") &&
                        prevDict.ContainsKey("outbound") &&
                        string.Equals(Convert.ToString(prevDict["outbound"]), r.Target, StringComparison.Ordinal) &&
                        !prevDict.ContainsKey("inbound") &&
                        !prevDict.ContainsKey("clash_mode") &&
                        !prevDict.ContainsKey("network") &&
                        !prevDict.ContainsKey("protocol") &&
                        !prevDict.ContainsKey("ip_is_private") &&
                        !prevDict.ContainsKey("ip_cidr") &&
                        !prevDict.ContainsKey("port"))
                    {
                        var merged = new List<string>();
                        object prevRs = prevDict["rule_set"];
                        if (prevRs is string) merged.Add((string)prevRs);
                        else if (prevRs is List<object>)
                        {
                            foreach (var x in (List<object>)prevRs)
                                if (x != null && !merged.Contains(Convert.ToString(x))) merged.Add(Convert.ToString(x));
                        }
                        for (int ti = 0; ti < allTags.Count; ti++)
                        {
                            if (!merged.Contains(allTags[ti])) merged.Add(allTags[ti]);
                        }
                        prevDict["rule_set"] = SingleOrList(merged);
                        continue;
                    }
                }

                ruleObj["outbound"] = r.Target;
                rules.Add(ruleObj);
            }

            if (!wifiRouteEmitted)
            {
                rules.Add(new Dictionary<string, object>
                {
                    { "wifi_ssid", ToObjList(trustedSsids) },
                    { "outbound", "Direct" }
                });
            }

            object defaultResolver = opts.Ipv6 == Ipv6Mode.LocalIpv4First
                ? (object)new Dictionary<string, object> { { "server", "DNS-Direct" }, { "strategy", "prefer_ipv4" } }
                : "DNS-Direct";

            return new Dictionary<string, object>
            {
                { "auto_detect_interface", true },
                { "default_domain_resolver", defaultResolver },
                { "default_http_client", useDomesticMirrorHttp ? "Direct-HTTP" : "Proxy-HTTP" },
                { "rule_set", ruleSets },
                { "rules", rules },
                { "final", string.IsNullOrEmpty(pipeline.FinalTarget) ? "Proxy" : pipeline.FinalTarget }
            };
        }

    }
}
