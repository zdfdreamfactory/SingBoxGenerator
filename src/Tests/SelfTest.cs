using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// v4.0 全链路自检：节点解析、4 条流水线铁律、3 档位 × 3 平台 sing-box 1.14.9 真实校验（0 警告）、
    /// IPv6 双模式、域名模拟器、Mihomo YAML 双内核一致性、v3 settings 迁移、QRS 与局域网分享闭环
    /// </summary>
    public static partial class SelfTest
    {
        public static int Run()
        {
            string appDir = AppDomain.CurrentDomain.BaseDirectory;
            string logPath = Path.Combine(appDir, "self-test.log");
            var log = new StringBuilder();
            log.AppendLine("version=" + MainWindow.GetAppVersion());
            log.AppendLine("timestamp=" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));

            try
            {
                // 1. 节点解析、IPv6 去方括号、假节点识别、Clash YAML 解析与备份回环
                string sampleLinks = string.Join("\n", new[]
                {
                    "vless://11111111-1111-1111-1111-111111111111@[2001:db8::1]:443?security=reality&sni=www.apple.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01ab&flow=xtls-rprx-vision#HK-VLESS-v6",
                    "hysteria2://my-secret-pass@[2001:db8::2]:443?sni=us.myproxy.test&fp=chrome&insecure=0#US-Hy2-v6",
                    "anytls://my-anytls-pass@jp2.myproxy.test:443/?sni=jp2.myproxy.test&insecure=0&fp=chrome&alpn=h2,http/1.1#JP-AnyTLS",
                    "ss://MjAyMi1ibGFrZTMtYWVzLTEyOC1nY206QkJCQkJCQkJCQkJCQkJCQkJCQkJCQT09@sg.myproxy.test:8388#SG-SS",
                    "wireguard://AAA/BBB/CCC+DDD/EEE/FFF/GGG/HHH/III/JJJ/KKK=@us-wg.myproxy.test:51820?publickey=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=&address=10.0.0.2/32,fd00::2/128&mtu=1408#US-WG",
                    "vless://00000000-0000-0000-0000-000000000000@your-server-1.example.com:443#node-1",
                    "trojan://dummy@info.myproxy.test:443#%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%EF%BC%9A99GB"
                });

                var warnings = new List<string>();
                var nodes = NodeParser.ParseText(sampleLinks, "self-test", warnings);
                if (nodes.Count != 7 || warnings.Count > 0)
                    return Fail(logPath, log, 2, "PARSE FAILED: " + string.Join("; ", warnings));

                string v6Server = NodeParser.GetStr(nodes[0].Raw, "server");
                if (v6Server != "2001:db8::1")
                    return Fail(logPath, log, 6, "IPV6 BRACKET BUG: got " + v6Server);

                string clashYaml = "proxies:\n  - { name: Clash-SS, type: ss, server: ss.myproxy.test, port: 8388, cipher: aes-256-gcm, password: clash-password }\n  - { name: Clash-WS, type: vless, server: ws.myproxy.test, port: 443, uuid: 22222222-2222-2222-2222-222222222222, tls: true, network: ws, ws-opts: { path: /ws, headers: { Host: ws.myproxy.test } } }\n";
                var clashNodes = NodeParser.ParseText(clashYaml, "clash-test", warnings);
                if (clashNodes.Count != 2 || !clashNodes[1].Raw.ContainsKey("transport"))
                    return Fail(logPath, log, 11, "CLASH YAML PARSE FAILED");
                nodes.AddRange(clashNodes);

                string backupPath = Path.Combine(appDir, "self-test-backup.json");
                NodeParser.SaveNodesToFile(backupPath, clashNodes);
                var reimported = NodeParser.ParseText(File.ReadAllText(backupPath, Encoding.UTF8), "backup", warnings);
                try { File.Delete(backupPath); } catch { }
                if (reimported.Count != 2)
                    return Fail(logPath, log, 21, "BACKUP REIMPORT FAILED");
                var hy1Test = new Dictionary<string, object>
                {
                    { "type", "hysteria" },
                    { "tag", "hy1-old" },
                    { "server", "hy1.test" },
                    { "server_port", 443 },
                    { "recv_window_conn", 12345 },
                    { "recv_window", 54321 },
                    { "recv_window_client", 1000 },
                    { "max_conn_client", 10 },
                    { "disable_mtu_discovery", true }
                };
                NodeParser.SanitizeNodeFor114(hy1Test);
                if (hy1Test.ContainsKey("recv_window_conn") || hy1Test.ContainsKey("recv_window") ||
                    hy1Test.ContainsKey("recv_window_client") || hy1Test.ContainsKey("max_conn_client") ||
                    hy1Test.ContainsKey("disable_mtu_discovery"))
                    return Fail(logPath, log, 151, "HYSTERIA V1 DEPRECATED 1.14 FIELDS NOT STRIPPED");
                log.AppendLine("node_engine_ok: ipv6_clean=" + v6Server + ", clash=2, backup_roundtrip=OK, hy1_114_clean=OK");

                // 2. 真实 sing-box 1.14.9 校验（覆盖 3 种预设/档位 + 2 种规则源 + 2 种 IPv6 模式 + FakeIP）
                string outDir = Path.Combine(appDir, "self-test-out");
                Directory.CreateDirectory(outDir);
                string sbExe = Path.Combine(appDir, "sing-box.exe");
                var utf8NoBom = new UTF8Encoding(false);

                var testCases = new[]
                {
                    new { Name = "Balanced-DualStack", Preset = PresetKind.BalancedAll, Src = RuleSetSource.MetaCubeXJsDelivr, Ipv6 = Ipv6Mode.NativeDualStack, FakeIp = false },
                    new { Name = "GeekFull-FakeIP-SagerNet", Preset = PresetKind.GeekFine, Src = RuleSetSource.SagerNetGitHub, Ipv6 = Ipv6Mode.NativeDualStack, FakeIp = true },
                    new { Name = "Minimal-LocalIpv4First", Preset = PresetKind.MinimalSafe, Src = RuleSetSource.MetaCubeXGitHub, Ipv6 = Ipv6Mode.LocalIpv4First, FakeIp = true }
                };

                foreach (var tc in testCases)
                {
                    var opts = new GeneratorOptions();
                    PresetManager.ApplyPreset(opts, tc.Preset);
                    opts.RuleSource = tc.Src;
                    opts.Ipv6 = tc.Ipv6;
                    opts.EnableFakeIp = tc.FakeIp;
                    opts.DomesticDns = tc.Src == RuleSetSource.SagerNetGitHub ? "https://dns.alidns.com/dns-query" : "223.5.5.5";
                    opts.ForeignDns = tc.Src == RuleSetSource.SagerNetGitHub ? "dns.google" : "1.1.1.1";
                    opts.CustomAndroidExcludePackages = "com.custom.bank";
                    opts.CustomDirectDomains = "nas.home.cn";
                    opts.CustomProxyDomains = "my-custom.org";
                    opts.CustomBlockDomains = "ad.bad.test";
                    opts.AllowLan = true;
                    opts.MixedPort = 7891;
                    opts.ClashApiPort = 9091;

                    foreach (var p in new[] { PlatformTarget.Windows, PlatformTarget.Android, PlatformTarget.iOS })
                    {
                        foreach (var tun in new[] { true, false })
                        {
                            string fileName = tc.Name + "-" + SingBoxCompiler.GetOutputFileName(p, tun, opts.Routing, opts.GetEffectiveProfile(p, false));
                            string dst = Path.Combine(outDir, fileName);
                            int injected, skippedNaive;
                            string json = SingBoxCompiler.Generate(p, tun, nodes, opts, out injected, out skippedNaive);

                            // 硬性约束断言（NativeDualStack 禁止 prefer_ipv4/ipv4_only；LocalIpv4First 的 default_domain_resolver 允许 prefer_ipv4）
                            if (json.Contains("independent_cache"))
                                return Fail(logPath, log, 30, "DEPRECATED independent_cache in " + fileName);
                            if (!json.Contains("\"timestamp\": true"))
                                return Fail(logPath, log, 152, "MISSING log.timestamp in " + fileName);

                            // IPv6 模式断言
                            if (tc.Ipv6 == Ipv6Mode.NativeDualStack)
                            {
                                if (json.Contains("ipv4_only") || json.Contains("prefer_ipv4") || json.Contains("\"query_type\": \"AAAA\""))
                                    return Fail(logPath, log, 31, "UNEXPECTED IPv4-only filter in NativeDualStack: " + fileName);
                                if (tun && !json.Contains("fdfe:dcba:9876::1/126"))
                                    return Fail(logPath, log, 32, "MISSING TUN IPv6 in NativeDualStack: " + fileName);
                            }
                            else
                            {
                                // LocalIpv4First 必须保留 TUN IPv6 地址，保证代理流量仍能通过 TUN 访问海外 IPv6，
                                // 同时直连 DNS 规则前插入 AAAA -> NOERROR 避免僵尸 IPv6 超时，default_domain_resolver 使用 prefer_ipv4 兼容纯 IPv6 节点
                                if (tun && !json.Contains("fdfe:dcba:9876::1/126"))
                                    return Fail(logPath, log, 33, "MISSING TUN IPv6 (needed for proxy IPv6) in LocalIpv4First: " + fileName);
                                if (!json.Contains("\"query_type\": \"AAAA\"") || !json.Contains("\"rcode\": \"NOERROR\""))
                                    return Fail(logPath, log, 34, "MISSING direct AAAA NOERROR filter in LocalIpv4First: " + fileName);
                                if (!json.Contains("\"strategy\": \"prefer_ipv4\""))
                                    return Fail(logPath, log, 66, "MISSING default_domain_resolver prefer_ipv4 in LocalIpv4First: " + fileName);
                            }

                            if (tun && (!json.Contains("route_exclude_address") || !json.Contains("100.64.0.0/10") || !json.Contains("224.0.0.0/4")))
                                return Fail(logPath, log, 67, "MISSING TUN route_exclude_address in " + fileName);
                            if (json.Contains("\"endpoint_independent_nat\""))
                                return Fail(logPath, log, 131, "DEPRECATED tun.endpoint_independent_nat must be omitted: " + fileName);
                            if (tun && tc.FakeIp)
                            {
                                if (!json.Contains("\"inet6_range\": \"2001:2::/48\"") || json.Contains("fc00::/18"))
                                    return Fail(logPath, log, 144, "FAKEIP IPV6 RANGE MUST BE 2001:2::/48: " + fileName);
                            }
                            if (tc.Ipv6 == Ipv6Mode.NativeDualStack)
                            {
                                if (json.Contains("\"SVCB\""))
                                    return Fail(logPath, log, 145, "NATIVEDUALSTACK MUST NOT SUPPRESS HTTPS/SVCB: " + fileName);
                            }
                            else
                            {
                                if (!json.Contains("\"SVCB\""))
                                    return Fail(logPath, log, 146, "LOCALIPV4FIRST MUST SUPPRESS HTTPS/SVCB: " + fileName);
                            }
                            if (p != PlatformTarget.iOS)
                            {
                                if (!json.Contains("\"reverse_mapping\": true"))
                                    return Fail(logPath, log, 128, "MISSING dns.reverse_mapping on non-iOS: " + fileName);
                            }
                            else
                            {
                                if (json.Contains("\"reverse_mapping\""))
                                    return Fail(logPath, log, 130, "UNEXPECTED dns.reverse_mapping on iOS: " + fileName);
                            }
                            if (!json.Contains("\"Clean-Auto\""))
                                return Fail(logPath, log, 68, "MISSING Clean-Auto failover group in " + fileName);

                            // 档位精简断言
                            var effTier = opts.GetEffectiveProfile(p, false);
                            if (effTier == RuleProfileTier.Lite)
                            {
                                if (json.Contains("GeoSite-Ads") || json.Contains("GeoSite-NonCN") || json.Contains("GeoSite-CN-Extra"))
                                    return Fail(logPath, log, 35, "LITE PROFILE BLOAT in " + fileName);
                            }
                            if (p == PlatformTarget.iOS && !json.Contains("GeoSite-Apple-Intelligence"))
                                return Fail(logPath, log, 8, "MISSING Apple-Intelligence on iOS: " + fileName);
                            if (p != PlatformTarget.iOS && json.Contains("GeoSite-Apple-Intelligence"))
                                return Fail(logPath, log, 7, "UNEXPECTED Apple-Intelligence on non-iOS: " + fileName);
                            if (p == PlatformTarget.Android && tun && (!json.Contains("com.autonavi.minimap") || !json.Contains("com.custom.bank")))
                                return Fail(logPath, log, 9, "MISSING Android exclude_package: " + fileName);
                            if (p == PlatformTarget.Android && json.Contains("\"port\": 853"))
                                return Fail(logPath, log, 36, "FORBIDDEN port 853 block on Android: " + fileName);
                            if (p == PlatformTarget.Windows)
                            {
                                string[] mustHaveProcs = new[] { "Weixin.exe", "WeChat.exe", "QQ.exe", "DingTalk.exe", "AliSupplier.exe", "Douyin.exe", "Feishu.exe", "wps.exe" };
                                foreach (var procName in mustHaveProcs)
                                {
                                    if (!json.Contains("\"" + procName + "\""))
                                        return Fail(logPath, log, 37, "MISSING Windows CN app process " + procName + " in " + fileName);
                                }
                            }
                            else if (json.Contains("\"Weixin.exe\""))
                            {
                                return Fail(logPath, log, 38, "UNEXPECTED Windows CN app process on non-Windows: " + fileName);
                            }
                            if (!json.Contains("nas.home.cn") || !json.Contains("my-custom.org") || !json.Contains("ad.bad.test"))
                                return Fail(logPath, log, 10, "MISSING custom L2 domains in " + fileName);
                            if (!json.Contains("\"clash_api\"") ||
                                !json.Contains("\"external_ui\": \"ui-zashboard\"") ||
                                !json.Contains("Zephyruso/zashboard/releases/latest/download/dist.zip") ||
                                !json.Contains("\"external_ui_download_detour\": \"Proxy\""))
                                return Fail(logPath, log, 118, "MISSING default Zashboard / ui-zashboard / detour in " + fileName);

                            File.WriteAllText(dst, json, utf8NoBom);
                            string checkOut;
                            bool ok = SingBoxCompiler.RunSingBoxCheck(sbExe, dst, out checkOut);
                            bool hasWarn = !string.IsNullOrWhiteSpace(checkOut) &&
                                           checkOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                            log.AppendLine(string.Format("{0}: tier={1}, injected={2}, check={3}, out={4}",
                                fileName, effTier, injected, ok, checkOut));
                            if (!ok || injected != 7 || hasWarn)
                                return Fail(logPath, log, 3, "SING-BOX CHECK FAILED OR WARNED on " + fileName + ": " + checkOut);
                        }
                    }
                }

                // 3. 域名模拟器与 L5 顺序修复断言（验证 7 层顺序与 AI 先于 Apple-CN / Microsoft-CN）
                {
                    var simOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(simOpts, PresetKind.GeekFine);
                    simOpts.CustomDirectDomains = "nas.home.cn";
                    simOpts.CustomProxyDomains = "my-custom.org";
                    simOpts.CustomBlockDomains = "ad.bad.test";

                    var winPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, simOpts);
                    var iosPipe = RulePipeline.Build(PlatformTarget.iOS, false, true, simOpts);

                    int idxAi = winPipe.Rules.FindIndex(r => r.Id == "S3-service-ai-set");
                    int idxVendorCn = winPipe.Rules.FindIndex(r => r.Id == "S3-cn-vendor-sets");
                    int idxAds = winPipe.Rules.FindIndex(r => r.Id == "S2-block-ads-remote" || r.Id == "S2-block-ads-lite");
                    int idxCnApps = winPipe.Rules.FindIndex(r => r.Id == "S3-win-cn-apps" && r.ProcessNames.Contains("Weixin.exe"));
                    if (idxAi < 0 || idxVendorCn < 0 || idxAi > idxVendorCn)
                        return Fail(logPath, log, 52, "S3 ORDER BUG: S3-service-ai-set must precede S3-cn-vendor-sets");
                    if (idxCnApps < 0 || idxAds < 0 || idxCnApps < idxAds || idxCnApps > idxAi)
                        return Fail(logPath, log, 61, "S3-win-cn-apps must sit after S2 ad-block and before S3 AI");

                    if (!AssertSim(winPipe, "192.168.1.1", RuleLayer.S0_System, "Direct", log)) return Fail(logPath, log, 40, "SIM FAIL 192.168.1.1");
                    if (!AssertSim(winPipe, "nas.home.cn", RuleLayer.S1_User, "Direct", log)) return Fail(logPath, log, 41, "SIM FAIL nas.home.cn");
                    if (!AssertSim(winPipe, "my-custom.org", RuleLayer.S1_User, "Proxy", log)) return Fail(logPath, log, 42, "SIM FAIL my-custom.org");
                    if (!AssertSim(winPipe, "ad.bad.test", RuleLayer.S1_User, "REJECT", log)) return Fail(logPath, log, 43, "SIM FAIL ad.bad.test");
                    if (!AssertSim(winPipe, "amap.com", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 44, "SIM FAIL amap.com");
                    if (!AssertSim(winPipe, "alibaba.com", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 45, "SIM FAIL alibaba.com");
                    if (!AssertSim(winPipe, "deepseek.com", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 46, "SIM FAIL deepseek.com");
                    if (!AssertSim(winPipe, "qwen.ai", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 62, "SIM FAIL qwen.ai");
                    if (!AssertSim(winPipe, "antigravity.google", RuleLayer.S3_Service, "AI", log)) return Fail(logPath, log, 63, "SIM FAIL antigravity.google");
                    if (!AssertSim(winPipe, "ab.chatgpt.com", RuleLayer.S3_Service, "AI", log)) return Fail(logPath, log, 63, "SIM FAIL ab.chatgpt.com (must bypass S2 ads via invert)");
                    if (!AssertSim(winPipe, "Weixin.exe", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 64, "SIM FAIL Weixin.exe");
                    if (!AssertSim(winPipe, "qbittorrent.exe", RuleLayer.S3_Service, "Direct", log)) return Fail(logPath, log, 65, "SIM FAIL qbittorrent.exe");
                    if (!AssertSim(winPipe, "chatgpt.com", RuleLayer.S3_Service, "AI", log)) return Fail(logPath, log, 47, "SIM FAIL chatgpt.com");
                    if (!AssertSim(winPipe, "paypal.com", RuleLayer.S3_Service, "Finance", log)) return Fail(logPath, log, 48, "SIM FAIL paypal.com");
                    if (!AssertSim(iosPipe, "gspe1-ssl.ls.apple.com", RuleLayer.S3_Service, "AI", log)) return Fail(logPath, log, 49, "SIM FAIL gspe1-ssl.ls.apple.com");
                    if (!AssertSim(iosPipe, "doubleclick.net", RuleLayer.S2_Block, "REJECT", log)) return Fail(logPath, log, 50, "SIM FAIL doubleclick.net on iOS Lite");
                    log.AppendLine("simulator_ok: 16/16 domain/IP/process/invert assertions + S3 order passed");
                }

                // 3.5 手动规则编辑 (RuleOverrideSet) 全链路验证（保存/读取、改匹配项、改去向、禁用、新增自定义规则、Android 包名覆盖）
                {
                    var ov = new RuleOverrideSet();
                    ov.SetEntry(new RuleOverrideEntry
                    {
                        RuleId = "S3-cn-exceptions",
                        CustomItems = new List<string> { "custom-cn.test" }
                    });
                    ov.SetEntry(new RuleOverrideEntry
                    {
                        RuleId = "S3-service-finance",
                        TargetOverride = "Proxy"
                    });
                    ov.SetEntry(new RuleOverrideEntry
                    {
                        RuleId = "S2-block-ads-remote",
                        Enabled = false
                    });
                    ov.CustomRules.Add(new CustomUserRule
                    {
                        Id = ov.NextCustomRuleId(),
                        Enabled = true,
                        Layer = RuleLayer.S1_User,
                        Summary = "Custom AI test rule",
                        MatchKind = "domain_suffix",
                        Items = new List<string> { "my-custom-rule.test" },
                        Target = "AI",
                        DnsPolicy = DnsPolicy.Auto
                    });
                    ov.AndroidExcludePackagesOverride = new List<string> { "com.only.override" };

                    string ovPath = Path.Combine(outDir, "rule-overrides-test.json");
                    ov.SaveToFile(ovPath);
                    var ovLoaded = RuleOverrideSet.LoadFromFile(ovPath);
                    if (ovLoaded.GetTotalOverrideCount() != 5)
                        return Fail(logPath, log, 53, "RULE OVERRIDE ROUNDTRIP COUNT MISMATCH: " + ovLoaded.GetTotalOverrideCount());

                    var ovOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(ovOpts, PresetKind.BalancedAll);
                    ovOpts.Overrides = ovLoaded;

                    var ovPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, ovOpts, false);
                    var ovUiPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, ovOpts, true);
                    if (ovPipe.Rules.Exists(r => r.Id == "S2-block-ads-remote"))
                        return Fail(logPath, log, 54, "DISABLED RULE STILL ACTIVE");
                    if (!ovUiPipe.Rules.Exists(r => r.Id == "S2-block-ads-remote" && r.IsDisabled))
                        return Fail(logPath, log, 55, "DISABLED RULE MISSING FROM UI PIPELINE");
                    if (!AssertSim(ovPipe, "my-custom-rule.test", RuleLayer.S1_User, "AI", log))
                        return Fail(logPath, log, 56, "CUSTOM USER RULE SIM FAIL");
                    if (!AssertSim(ovPipe, "custom-cn.test", RuleLayer.S3_Service, "Direct", log))
                        return Fail(logPath, log, 57, "MODIFIED S3-cn-exceptions SIM FAIL");
                    if (!AssertSim(ovPipe, "paypal.com", RuleLayer.S3_Service, "Proxy", log))
                        return Fail(logPath, log, 58, "OVERRIDDEN S3-service-finance TARGET SIM FAIL");

                    int ovInj, ovSkip;
                    string ovSbJson = SingBoxCompiler.Generate(PlatformTarget.Android, true, nodes, ovOpts, out ovInj, out ovSkip);
                    string ovYaml = MihomoCompiler.Generate(true, nodes, ovOpts, out ovInj, out ovSkip);
                    string ovSbPath = Path.Combine(outDir, "Overrides-Android-TUN.json");
                    File.WriteAllText(ovSbPath, ovSbJson, utf8NoBom);
                    string ovCheckOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, ovSbPath, out ovCheckOut))
                        return Fail(logPath, log, 59, "OVERRIDES SING-BOX CHECK FAIL: " + ovCheckOut);
                    if (!ovSbJson.Contains("com.only.override") || ovSbJson.Contains("com.autonavi.minimap") ||
                        !ovSbJson.Contains("my-custom-rule.test") || ovSbJson.Contains("GeoSite-Ads") ||
                        !ovYaml.Contains("DOMAIN-SUFFIX,my-custom-rule.test,AI") || ovYaml.Contains("RULE-SET,GeoSite-Ads,REJECT"))
                        return Fail(logPath, log, 60, "OVERRIDES COMPILER OUTPUT MISMATCH");

                    log.AppendLine("rule_overrides_ok: 5 overrides persisted, sing-box check=OK, Mihomo parity=OK");
                }

                // 3.6 v4.2 黑名单省流模式 (Final -> Direct) + 去广告独立 3 档验证
                {
                    var blOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(blOpts, PresetKind.BalancedAll);
                    blOpts.Routing = RoutingMode.BlacklistDirect;
                    blOpts.AdBlock = AdBlockMode.LiteInline;

                    int blInj, blSkip;
                    string blSbJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, blOpts, out blInj, out blSkip);
                    string blSbPath = Path.Combine(outDir, "Blacklist-LiteAd-Windows-TUN.json");
                    File.WriteAllText(blSbPath, blSbJson, utf8NoBom);
                    string blCheckOut;
                    bool blOk = SingBoxCompiler.RunSingBoxCheck(sbExe, blSbPath, out blCheckOut);
                    bool blWarn = !string.IsNullOrWhiteSpace(blCheckOut) && blCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!blOk || blWarn)
                        return Fail(logPath, log, 69, "BLACKLIST SING-BOX CHECK FAIL: " + blCheckOut);
                    if (!blSbJson.Contains("\"final\": \"Direct\"") || !blSbJson.Contains("\"final\": \"DNS-Direct\"") ||
                        !blSbJson.Contains("GeoSite-NonCN") || blSbJson.Contains("GeoSite-Ads") || !blSbJson.Contains("doubleclick.net"))
                        return Fail(logPath, log, 70, "BLACKLIST OR LITEINLINE AD ASSERTION FAILED");

                    string blYaml = MihomoCompiler.Generate(true, nodes, blOpts, out blInj, out blSkip);
                    if (!blYaml.Contains("MATCH,DIRECT") || !blYaml.Contains("route-exclude-address:") ||
                        !blYaml.Contains("name: Clean-Auto") || !blYaml.Contains("type: fallback") ||
                        blYaml.Contains("RULE-SET,GeoSite-Ads,REJECT"))
                        return Fail(logPath, log, 71, "MIHOMO BLACKLIST / FALLBACK ASSERTION FAILED");

                    log.AppendLine("v42_features_ok: BlacklistDirect + LiteInlineAd + Clean-Auto fallback + route_exclude_address");

                    // v4.3 深度审计修复断言：
                    // (a) 文件名体现 档位 (Lite / Balanced / Full) 与 Whitelist / Blacklist
                    if (SingBoxCompiler.GetOutputFileName(PlatformTarget.Android, true, RoutingMode.WhitelistProxy, RuleProfileTier.Balanced) != "Android-TUN-Balanced-Whitelist.json" ||
                        SingBoxCompiler.GetOutputFileName(PlatformTarget.Android, true, RoutingMode.BlacklistDirect, RuleProfileTier.Full) != "Android-TUN-Full-Blacklist.json" ||
                        SingBoxCompiler.GetOutputFileName(PlatformTarget.iOS, true, RoutingMode.WhitelistProxy, RuleProfileTier.Lite) != "iOS-TUN-Lite-Whitelist.json" ||
                        MihomoCompiler.GetOutputFileName(true, RoutingMode.WhitelistProxy, RuleProfileTier.Balanced) != "Mihomo-Windows-TUN-Balanced-Whitelist.yaml" ||
                        MihomoCompiler.GetOutputFileName(false, RoutingMode.BlacklistDirect, RuleProfileTier.Lite) != "Mihomo-Windows-NoTUN-Lite-Blacklist.yaml" ||
                        MihomoCompiler.GetOutputFileName(true, RoutingMode.WhitelistProxy, RuleProfileTier.Full) != "Mihomo-Windows-TUN-Full-Whitelist.yaml")
                        return Fail(logPath, log, 72, "OUTPUT FILENAME TIER/MODE SUFFIX MISMATCH");

                    // (b) Blacklist + FakeIP 下 Mihomo 必须使用 fake-ip-filter-mode: whitelist
                    blOpts.EnableFakeIp = true;
                    string blFakeYaml = MihomoCompiler.Generate(true, nodes, blOpts, out blInj, out blSkip);
                    if (!blFakeYaml.Contains("fake-ip-filter-mode: whitelist"))
                        return Fail(logPath, log, 73, "MIHOMO BLACKLIST FAKEIP MISSING whitelist MODE");

                    // (c) DnsPolicy.Auto：把 S2-block-ads-remote 的 Target 改为 Direct 时，DNS 必须自动转为 Direct 而非 NXDOMAIN
                    var dnsSyncOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(dnsSyncOpts, PresetKind.BalancedAll);
                    dnsSyncOpts.Overrides.SetEntry(new RuleOverrideEntry { RuleId = "S2-block-ads-remote", TargetOverride = "Direct" });
                    var dnsSyncPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, dnsSyncOpts);
                    var adsRule = dnsSyncPipe.Rules.Find(r => r.Id == "S2-block-ads-remote");
                    if (adsRule == null || adsRule.ResolveEffectiveDnsPolicy() != DnsPolicy.Direct)
                        return Fail(logPath, log, 74, "TARGET OVERRIDE DNS DESYNC ON S2-block-ads-remote");

                    // (d) TryLoadFromFile 拒绝非法 JSON 且不吞错
                    string badJsonPath = Path.Combine(outDir, "bad-overrides.json");
                    File.WriteAllText(badJsonPath, "{\"win\":true}", utf8NoBom);
                    RuleOverrideSet badLoaded;
                    string badErr;
                    if (RuleOverrideSet.TryLoadFromFile(badJsonPath, out badLoaded, out badErr))
                        return Fail(logPath, log, 75, "TRYLOAD SHOULD REJECT NON-OVERRIDE JSON");

                    // (e) MihomoProxyConverter 支持 Hy2 server_ports (无 server_port) & httpupgrade host
                    var extraNodes = new List<ParsedNode>
                    {
                        NodeParser.WrapNode(new Dictionary<string, object>
                        {
                            { "type", "hysteria2" }, { "tag", "Hy2-Hop" }, { "server", "hop.myproxy.test" },
                            { "server_ports", new List<object> { "20000:30000" } }, { "password", "pw" }
                        }, "test", false),
                        NodeParser.WrapNode(new Dictionary<string, object>
                        {
                            { "type", "vless" }, { "tag", "Vless-HU" }, { "server", "hu.myproxy.test" },
                            { "server_port", 443 }, { "uuid", "33333333-3333-3333-3333-333333333333" },
                            { "transport", new Dictionary<string, object> { { "type", "httpupgrade" }, { "path", "/hu" }, { "host", "cdn.myproxy.test" } } }
                        }, "test", false)
                    };
                    List<string> exTags;
                    int exSkip;
                    var exProxies = MihomoProxyConverter.ConvertAll(extraNodes, out exTags, out exSkip);
                    if (exSkip != 0 || exProxies.Count != 2 ||
                        !exProxies[0].ContainsKey("ports") || Convert.ToString(exProxies[0]["ports"]) != "20000-30000" ||
                        Convert.ToInt32(exProxies[0]["port"]) != 20000 ||
                        !((Dictionary<string, object>)((Dictionary<string, object>)exProxies[1]["ws-opts"])["headers"]).ContainsKey("Host"))
                        return Fail(logPath, log, 76, "MIHOMO PROTOCOL CONVERSION FIX FAILED");

                    // (f) RuleSimulator 剥离 host:port 且校验 CIDR 合法前缀
                    var simPipe43 = RulePipeline.Build(PlatformTarget.Windows, false, true, new GeneratorOptions());
                    if (!AssertSim(simPipe43, "alibaba.com:8443/path", RuleLayer.S3_Service, "Direct", log))
                        return Fail(logPath, log, 77, "SIMULATOR HOST:PORT NORMALIZE FAILED");

                    // (g) WhitelistProxy Mihomo nameserver-policy 包含 GeoSite-AI 且先于 GeoSite-CN
                    string wlYaml = MihomoCompiler.Generate(true, nodes, new GeneratorOptions(), out blInj, out blSkip);
                    int posAi = wlYaml.IndexOf("\"rule-set:GeoSite-AI\":", StringComparison.Ordinal);
                    int posCn = wlYaml.IndexOf("\"rule-set:GeoSite-CN\":", StringComparison.Ordinal);
                    if (posAi < 0 || posCn < 0 || posAi > posCn)
                        return Fail(logPath, log, 78, "MIHOMO NAMESERVER-POLICY AI MUST PRECEDE CN");

                    log.AppendLine("v43_audit_fixes_ok: filenames + dns_auto + tryload + hy2_mport + httpupgrade + sim_port + mihomo_policy");

                    // (h) v4.3.1 深度复盘回归断言
                    var liteFakeOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(liteFakeOpts, PresetKind.MinimalSafe);
                    liteFakeOpts.EnableFakeIp = true;
                    liteFakeOpts.Ipv6 = Ipv6Mode.LocalIpv4First;
                    string liteTunJson = SingBoxCompiler.Generate(PlatformTarget.Android, true, nodes, liteFakeOpts, out blInj, out blSkip);
                    // 1. Lite + TUN + FakeIP 恢复 0-RTT（L6-region-resolve 限制 Mixed-In），Balanced/Full + TUN + FakeIP 放开 Tun-In
                    int idxResAction = liteTunJson.IndexOf("\"action\": \"resolve\",\r\n        \"server\": \"DNS-Proxy\"", StringComparison.Ordinal);
                    if (idxResAction < 0)
                        idxResAction = liteTunJson.IndexOf("\"action\": \"resolve\",\n        \"server\": \"DNS-Proxy\"", StringComparison.Ordinal);
                    if (idxResAction < 0)
                        return Fail(logPath, log, 79, "LITE+TUN+FAKEIP MISSING L6 RESOLVE");
                    string resSnippet = liteTunJson.Substring(idxResAction, Math.Min(160, liteTunJson.Length - idxResAction));
                    if (!resSnippet.Contains("\"inbound\": \"Mixed-In\""))
                        return Fail(logPath, log, 80, "LITE+TUN+FAKEIP L6 RESOLVE MUST RESTRICT TO MIXED-IN FOR 0-RTT");

                    // 2. Speedtest DNS 指向 DNS-Direct（非 DNS-FakeIP）
                    var geekOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(geekOpts, PresetKind.GeekFine);
                    string geekJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, geekOpts, out blInj, out blSkip);
                    int idxGeekRes = geekJson.IndexOf("\"action\": \"resolve\",\r\n        \"server\": \"DNS-Proxy\"", StringComparison.Ordinal);
                    if (idxGeekRes < 0)
                        idxGeekRes = geekJson.IndexOf("\"action\": \"resolve\",\n        \"server\": \"DNS-Proxy\"", StringComparison.Ordinal);
                    if (idxGeekRes < 0)
                        return Fail(logPath, log, 80, "FULL+TUN+FAKEIP MISSING L6 RESOLVE");
                    string geekResSnippet = geekJson.Substring(idxGeekRes, Math.Min(160, geekJson.Length - idxGeekRes));
                    if (geekResSnippet.Contains("\"inbound\": \"Mixed-In\""))
                        return Fail(logPath, log, 80, "FULL+TUN+FAKEIP L6 RESOLVE MUST ALLOW TUN-IN");
                    if (!geekJson.Contains("\"speedtest.net\"") || !geekJson.Contains("\"Inline-Speedtest\""))
                        return Fail(logPath, log, 81, "MISSING SPEEDTEST INLINE RULESET");
                    if (geekJson.Contains("store_rdrc"))
                        return Fail(logPath, log, 81, "DEPRECATED store_rdrc PRESENT");
                    // 解析 DNS 块验证 Inline-Speedtest 归属 DNS-Proxy（防止切代理时 fast.com 污染或测速绕路，且不走 DNS-FakeIP）
                    var geekDoc = JsonHelper.Parse(geekJson) as Dictionary<string, object>;
                    var geekDns = geekDoc["dns"] as Dictionary<string, object>;
                    var geekDnsRules = geekDns["rules"] as System.Collections.IList;
                    bool speedtestProxyRealIpOk = false, ntpLocalOk = false, localInlineOk = false, adsInvertDnsOk = false;
                    foreach (var drObj in geekDnsRules)
                    {
                        string drStr = JsonHelper.Format(drObj);
                        if (drStr.Contains("\"Inline-Speedtest\"") && drStr.Contains("\"server\": \"DNS-Proxy\"") && !drStr.Contains("DNS-FakeIP"))
                            speedtestProxyRealIpOk = true;
                        if (drStr.Contains("\"Inline-NTP\"") && drStr.Contains("\"server\": \"DNS-Local\"") && drStr.Contains("\"disable_cache\": true"))
                            ntpLocalOk = true;
                        if (drStr.Contains("\"Inline-Local-Private\"") && drStr.Contains("\"server\": \"DNS-Local\"") && drStr.Contains("\"disable_cache\": true") && !drStr.Contains("\"query_type\": \"AAAA\""))
                            localInlineOk = true;
                        if (drStr.Contains("\"GeoSite-Ads\"") && drStr.Contains("\"Inline-Guard-Direct\"") && drStr.Contains("\"invert\": true") && drStr.Contains("\"NXDOMAIN\""))
                            adsInvertDnsOk = true;
                    }
                    if (!speedtestProxyRealIpOk) return Fail(logPath, log, 82, "SPEEDTEST DNS MUST USE DNS-PROXY (REALIP)");
                    if (!ntpLocalOk) return Fail(logPath, log, 88, "S0-NTP-DOMAINS MUST USE DNS-LOCAL WITH DISABLE_CACHE");
                    if (!localInlineOk) return Fail(logPath, log, 89, "S0-PRIVATE-LOCAL-INLINE MUST USE DNS-LOCAL WITH DISABLE_CACHE");
                    if (!adsInvertDnsOk) return Fail(logPath, log, 97, "V5 DNS ADS MUST USE LOGICAL AND + INVERT ALLOWLIST");

                    // 3. 无孤儿 http_clients：Direct-HTTP 与 Proxy-HTTP 不会同时出现
                    if (geekJson.Contains("\"Direct-HTTP\"") && geekJson.Contains("\"Proxy-HTTP\""))
                        return Fail(logPath, log, 83, "ORPHAN HTTP_CLIENT DETECTED (MIRROR MODE)");
                    var ghOpts = new GeneratorOptions();
                    ghOpts.RuleSource = RuleSetSource.MetaCubeXGitHub;
                    ghOpts.MirrorPrefix = "";
                    string ghJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, ghOpts, out blInj, out blSkip);
                    if (ghJson.Contains("\"Direct-HTTP\"") || !ghJson.Contains("\"Proxy-HTTP\""))
                        return Fail(logPath, log, 84, "ORPHAN OR WRONG HTTP_CLIENT (GITHUB DIRECT MODE)");

                    // 4. 方案 A：Full 档开启 DustinWin 时替换 GeoSite-CN（不重复叠加）
                    var extraOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(extraOpts, PresetKind.GeekFine);
                    extraOpts.EnableExtraCnDirectRuleSet = true;
                    var extraPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, extraOpts);
                    bool hasCn = false, hasCnExtra = false;
                    foreach (var rs in extraPipe.RequiredRuleSets)
                    {
                        if (rs.Tag == "GeoSite-CN") hasCn = true;
                        if (rs.Tag == "GeoSite-CN-Extra") hasCnExtra = true;
                    }
                    if (!hasCnExtra || hasCn)
                        return Fail(logPath, log, 85, "OPTION A FAILED: GeoSite-CN-Extra MUST REPLACE GeoSite-CN");

                    // 5. Balanced 档 S2-block-quic 不再重复包含 youtube.com 内联后缀
                    var balPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, new GeneratorOptions());
                    RuleSpec quicRule = null;
                    foreach (var r in balPipe.Rules) { if (r.Id == "S2-block-quic") { quicRule = r; break; } }
                    if (quicRule == null || !quicRule.RuleSets.Contains("GeoSite-YouTube") || quicRule.DomainSuffixes.Contains("youtube.com") || !quicRule.DomainSuffixes.Contains("google.com"))
                        return Fail(logPath, log, 86, "S2-BLOCK-QUIC DEDUP FAILED");

                    // 6. Telegram IP 规则位于 S4（非 CN 之后、resolve 之前）
                    int idxNonCn = -1, idxTgIp6 = -1, idxRes6 = -1;
                    for (int i = 0; i < balPipe.Rules.Count; i++)
                    {
                        if (balPipe.Rules[i].Id == "S4-region-noncn-domain") idxNonCn = i;
                        if (balPipe.Rules[i].Id == "S4-region-tg-ip") idxTgIp6 = i;
                        if (balPipe.Rules[i].Id == "S4-region-resolve") idxRes6 = i;
                    }
                    if (idxTgIp6 < 0 || idxNonCn < 0 || idxRes6 < 0 || !(idxTgIp6 > idxNonCn && idxTgIp6 < idxRes6))
                        return Fail(logPath, log, 87, "S4-REGION-TG-IP ORDER FAILED");

                    log.AppendLine("v431_audit_fixes_ok: lite_resolve + speedtest_dns + http_client_hygiene + option_a_replace + quic_dedup + tg_ip_s4");

                    // (i) v4.3.2 三方复盘回归断言
                    if (!geekJson.Contains("\"secret\": \"") || geekJson.Contains("access_control_allow_private_network"))
                        return Fail(logPath, log, 90, "CLASH_API MUST SET SECRET AND OMIT PNA");
                    if (Array.IndexOf(RuleCatalog.GuardProxySuffixes, "sentry.io") >= 0)
                        return Fail(logPath, log, 91, "SENTRY.IO MUST BE REMOVED FROM GUARD PROXY");

                    var blOpts432 = new GeneratorOptions();
                    blOpts432.Routing = RoutingMode.BlacklistDirect;
                    var blPipe432 = RulePipeline.Build(PlatformTarget.Windows, false, true, blOpts432);
                    bool blHasCn = false, blHasNonCn = false;
                    foreach (var rs in blPipe432.RequiredRuleSets)
                    {
                        if (rs.Tag == "GeoSite-CN" || rs.Tag == "GeoSite-CN-Lite") blHasCn = true;
                        if (rs.Tag == "GeoSite-NonCN") blHasNonCn = true;
                    }
                    if (blHasCn || !blHasNonCn)
                        return Fail(logPath, log, 92, "BLACKLIST MUST DROP GEOSITE-CN AND KEEP GEOSITE-NONCN");

                    var regTestTags = new List<string> { "US-SE-01", "US-CN2GIA-01", "HK-01" };
                    var regPlan = GroupBuilder.BuildPlan(regTestTags, new GeneratorOptions(), balPipe, "Direct");
                    StrategyGroupSpec usaGrp = null, euGrp = null;
                    foreach (var g in regPlan.Groups)
                    {
                        if (g.Tag == "USA") usaGrp = g;
                        if (g.Tag == "Europe") euGrp = g;
                    }
                    if (usaGrp == null || !usaGrp.Members.Contains("US-SE-01") || euGrp != null || !regPlan.CleanTags.Contains("US-CN2GIA-01"))
                        return Fail(logPath, log, 93, "GROUPBUILDER REGION/CLEAN REGEX FIX FAILED");

                    if (!geekJson.Contains("\"172.16.0.0/15\"") || !geekJson.Contains("\"172.20.0.0/14\""))
                        return Fail(logPath, log, 94, "WINDOWS TUN MISSING WSL2/DOCKER ROUTE_EXCLUDE_ADDRESS");

                    log.AppendLine("v432_audit_fixes_ok: ntp_local + inline_local + clash_secret + drop_sentry + blacklist_drop_cn + regex_fix + wsl_exclude");

                    // (j) v4.3.6 Clash API secret 持久化回归断言
                    string secTestPath = Path.Combine(outDir, "v436-secret-settings.json");
                    var secSettings = new AppSettings { OutputDir = outDir, SingBoxPath = sbExe };
                    secSettings.Options.ClashApiSecret = "FixedTestSec1234";
                    PresetManager.SaveSettings(secTestPath, secSettings);
                    var secLoaded = PresetManager.LoadSettings(secTestPath, outDir, sbExe);
                    if (secLoaded.Options.ClashApiSecret != "FixedTestSec1234")
                        return Fail(logPath, log, 95, "CLASH_API_SECRET FAILED TO PERSIST IN SETTINGS.JSON");
                    int secInj, secSkip;
                    string sbSec1 = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, secLoaded.Options, out secInj, out secSkip);
                    string sbSec2 = SingBoxCompiler.Generate(PlatformTarget.Windows, false, nodes, secLoaded.Options, out secInj, out secSkip);
                    string mhSec = MihomoCompiler.Generate(true, nodes, secLoaded.Options, out secInj, out secSkip);
                    if (!sbSec1.Contains("\"secret\": \"FixedTestSec1234\"") ||
                        !sbSec2.Contains("\"secret\": \"FixedTestSec1234\"") ||
                        !mhSec.Contains("secret: FixedTestSec1234"))
                        return Fail(logPath, log, 96, "PERSISTED CLASH_API_SECRET NOT EMITTED CONSISTENTLY");
                    log.AppendLine("v436_secret_persist_ok: settings_roundtrip + singbox_mihomo_match");

                    // (k) v5.0.0 六大架构跃迁全面回归断言
                    // 1. 默认 IPv6 = LocalIpv4First & 企业 VPN 开关排除 10.0.0.0/8
                    var defOpts5 = new GeneratorOptions();
                    if (defOpts5.Ipv6 != Ipv6Mode.LocalIpv4First || !defOpts5.AutoFoldSingleNode)
                        return Fail(logPath, log, 98, "V5 DEFAULT OPTIONS MUST BE LocalIpv4First + AutoFoldSingleNode");
                    defOpts5.EnableEnterpriseVpnBypass = true;
                    string entWinJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, defOpts5, out secInj, out secSkip);
                    if (!entWinJson.Contains("\"10.0.0.0/8\""))
                        return Fail(logPath, log, 98, "ENTERPRISE VPN BYPASS MISSING 10.0.0.0/8");

                    // 2. Lite / iOS 使用 34KB GeoSite-CN-Lite，且 inline rule_set + DNS 聚合使 iOS 精简档体积大幅瘦身
                    string iosLitePath = Path.Combine(outDir, "Minimal-LocalIpv4First-iOS-TUN-Lite-Whitelist.json");
                    string iosLiteJson = File.ReadAllText(iosLitePath, Encoding.UTF8);
                    var iosDoc = JsonHelper.Parse(iosLiteJson) as Dictionary<string, object>;
                    var iosDnsRules = ((Dictionary<string, object>)iosDoc["dns"])["rules"] as System.Collections.IList;
                    if (!iosLiteJson.Contains("\"GeoSite-CN-Lite\"") || !iosLiteJson.Contains("cn-lite.srs") ||
                        !iosLiteJson.Contains("\"type\": \"inline\"") || iosDnsRules.Count > 24 || iosLiteJson.Length > 30000)
                        return Fail(logPath, log, 99, string.Format("V5 IOS LITE SHRINK/CN-LITE FAILED: dns_rules={0}, bytes={1}", iosDnsRules.Count, iosLiteJson.Length));

                    // 3. 单节点自动拓扑折叠（1 个节点 -> 极简策略组、省掉海外细分 .srs、sing-box check 0 警告）
                    var singleList = new List<ParsedNode> { nodes[0] };
                    var foldOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(foldOpts, PresetKind.BalancedAll);
                    string foldJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, singleList, foldOpts, out secInj, out secSkip);
                    string foldPath = Path.Combine(outDir, "V5-SingleNode-Folded-Windows-TUN.json");
                    File.WriteAllText(foldPath, foldJson, utf8NoBom);
                    string foldCheckOut;
                    bool foldOk = SingBoxCompiler.RunSingBoxCheck(sbExe, foldPath, out foldCheckOut);
                    bool foldWarn = !string.IsNullOrWhiteSpace(foldCheckOut) && foldCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!foldOk || foldWarn || secInj != 1)
                        return Fail(logPath, log, 100, "V5 SINGLE-NODE FOLD CHECK FAILED: " + foldCheckOut);
                    if (foldJson.Contains("\"Auto\"") || foldJson.Contains("\"Clean-Auto\"") ||
                        foldJson.Contains("\"GeoSite-AI\"") || foldJson.Contains("\"GeoSite-YouTube\"") ||
                        foldJson.Contains("\"GeoSite-NonCN\""))
                        return Fail(logPath, log, 101, "V5 SINGLE-NODE FOLD DID NOT REMOVE REDUNDANT GROUPS/RULESETS");
                    string foldYaml = MihomoCompiler.Generate(true, singleList, foldOpts, out secInj, out secSkip);
                    if (foldYaml.Contains("name: Auto") || foldYaml.Contains("GeoSite-AI:"))
                        return Fail(logPath, log, 102, "V5 MIHOMO SINGLE-NODE FOLD FAILED");

                    // 4. 外置 rules-catalog.json 导出与热加载闭环
                    string catDir = Path.Combine(outDir, "catalog-test");
                    Directory.CreateDirectory(catDir);
                    string catFile = Path.Combine(catDir, "rules-catalog.json");
                    RuleCatalog.ExportCatalogTemplate(catFile);
                    string catRaw = File.ReadAllText(catFile, Encoding.UTF8);
                    catRaw = catRaw.Replace("\"deepseek.com\"", "\"deepseek.com\", \"hot-reloaded-v5.test\"");
                    File.WriteAllText(catFile, catRaw, utf8NoBom);
                    string catStatus;
                    bool catLoaded = RuleCatalog.LoadExternalCatalogIfPresent(catDir, out catStatus);
                    bool hasHotDomain = Array.IndexOf(RuleCatalog.ServiceCnExceptions, "hot-reloaded-v5.test") >= 0;
                    RuleCatalog.ResetToBuiltInDefaults();
                    bool restoredDefault = Array.IndexOf(RuleCatalog.ServiceCnExceptions, "hot-reloaded-v5.test") < 0;
                    if (!catLoaded || !hasHotDomain || !restoredDefault)
                        return Fail(logPath, log, 103, "V5 EXTERNAL RULES-CATALOG.JSON HOT-LOAD FAILED: " + catStatus);

                    log.AppendLine(string.Format("v500_refactor_ok: inline_sets + logical_invert + ios_lite({0}B,{1}dns) + single_fold({2}B) + cn_lite + enterprise_vpn + catalog_hotload",
                        iosLiteJson.Length, iosDnsRules.Count, foldJson.Length));

                    // (l) v5.1.0 全部 10 项 sing-box 1.14+ 高级特性联调与 0 警告校验
                    var advOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(advOpts, PresetKind.BalancedAll);
                    advOpts.EnableFakeIp = true;
                    advOpts.DnsProtocol = DnsUpstreamProtocol.Http3;
                    advOpts.DnsClientSubnet = "1.1.1.0/24";
                    advOpts.CustomHosts = "nas.home.lan=192.168.1.10, vps.example.test=1.2.3.4";
                    advOpts.TrustedWifiSsids = "Home-WiFi, Office-5G";
                    advOpts.EnableExternalUi = true;
                    advOpts.UseDropForAds = true;
                    advOpts.EnableTlsFragment = true;
                    advOpts.EnableTcpFastOpen = true;
                    advOpts.EnableTcpMultiPath = true;
                    advOpts.EnableMultiplex = true;
                    advOpts.EnableTailscaleEndpoint = true;
                    advOpts.TailscaleHostname = "win-box";

                    string advJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, advOpts, out secInj, out secSkip);
                    string advPath = Path.Combine(outDir, "V51-AllAdvanced-Windows-TUN.json");
                    File.WriteAllText(advPath, advJson, utf8NoBom);
                    string advCheckOut;
                    bool advOk = SingBoxCompiler.RunSingBoxCheck(sbExe, advPath, out advCheckOut);
                    bool advWarn = !string.IsNullOrWhiteSpace(advCheckOut) && advCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!advOk || advWarn)
                        return Fail(logPath, log, 104, "V5.1 ALL-ADVANCED SING-BOX CHECK FAILED: " + advCheckOut);

                    if (!advJson.Contains("\"type\": \"h3\"") ||
                        !advJson.Contains("\"type\": \"hosts\"") ||
                        !advJson.Contains("\"client_subnet\": \"1.1.1.0/24\"") ||
                        !advJson.Contains("\"wifi_ssid\"") ||
                        !advJson.Contains("\"type\": \"tailscale\"") ||
                        !advJson.Contains("\"outbound\": \"ts-ep\"") ||
                        !advJson.Contains("\"method\": \"drop\"") ||
                        !advJson.Contains("\"tls_fragment\": true") ||
                        !advJson.Contains("\"external_ui\": \"ui-zashboard\"") ||
                        !advJson.Contains("\"connect_timeout\": \"5s\"") ||
                        !advJson.Contains("\"tcp_fast_open\": true") ||
                        !advJson.Contains("\"tcp_multi_path\": true") ||
                        !advJson.Contains("\"invert\": true"))
                        return Fail(logPath, log, 105, "V5.1 MISSING ONE OR MORE ADVANCED FEATURES");

                    // 校验 H2Mux 仅注入 SS / VLESS-WS，不注入 VLESS+vision / Hysteria2 / AnyTLS
                    var advDoc = JsonHelper.Parse(advJson) as Dictionary<string, object>;
                    var advOuts = advDoc["outbounds"] as System.Collections.IList;
                    bool ssMux = false, wsMux = false, badMux = false;
                    foreach (var obObj in advOuts)
                    {
                        var ob = obObj as Dictionary<string, object>;
                        if (ob == null) continue;
                        string tag = NodeParser.GetStr(ob, "tag");
                        bool hasMux = ob.ContainsKey("multiplex");
                        if (tag == "SG-SS") ssMux = hasMux;
                        else if (tag == "Clash-WS") wsMux = hasMux;
                        else if (tag == "HK-VLESS-v6" || tag == "US-Hy2-v6" || tag == "JP-AnyTLS")
                        {
                            if (hasMux) badMux = true;
                        }
                    }
                    if (!ssMux || !wsMux || badMux)
                        return Fail(logPath, log, 106, string.Format("V5.1 MULTIPLEX SAFETY CHECK FAILED: ss={0}, ws={1}, bad={2}", ssMux, wsMux, badMux));

                    // 校验 DoQ (type: quic) 也通过 sing-box 1.14.9 零警告检查
                    advOpts.DnsProtocol = DnsUpstreamProtocol.Quic;
                    string quicJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, advOpts, out secInj, out secSkip);
                    string quicPath = Path.Combine(outDir, "V51-DoQ-Windows-TUN.json");
                    File.WriteAllText(quicPath, quicJson, utf8NoBom);
                    string quicCheckOut;
                    bool quicOk = SingBoxCompiler.RunSingBoxCheck(sbExe, quicPath, out quicCheckOut);
                    bool quicWarn = !string.IsNullOrWhiteSpace(quicCheckOut) && quicCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!quicOk || quicWarn || !quicJson.Contains("\"type\": \"quic\""))
                        return Fail(logPath, log, 107, "V5.1 DOQ (QUIC) CHECK FAILED: " + quicCheckOut);

                    // 校验 settings.json 持久化
                    string advSetPath = Path.Combine(outDir, "v51-adv-settings.json");
                    var advSet = new AppSettings { OutputDir = outDir, SingBoxPath = sbExe, Options = advOpts };
                    PresetManager.SaveSettings(advSetPath, advSet);
                    var advLoaded = PresetManager.LoadSettings(advSetPath, outDir, sbExe);
                    if (advLoaded.Options.DnsProtocol != DnsUpstreamProtocol.Quic ||
                        !advLoaded.Options.EnableTailscaleEndpoint ||
                        !advLoaded.Options.EnableMultiplex ||
                        advLoaded.Options.CustomHosts != advOpts.CustomHosts ||
                        advLoaded.Options.TrustedWifiSsids != advOpts.TrustedWifiSsids)
                        return Fail(logPath, log, 108, "V5.1 SETTINGS PERSISTENCE FAILED");

                    log.AppendLine("v510_advanced_features_ok: hosts + sniff_skip + external_ui + tailscale_ep + wifi_ssid + ecs + h3/doq + tls_fragment + drop + tfo/mptcp/h2mux");

                    // (m) v5.2.0 最大化 sing-box 引擎能力重构断言
                    // 1. 静态 Hosts 自动绑定匹配节点的 domain_resolver: "DNS-Hosts"
                    var hostNode = NodeParser.WrapNode(new Dictionary<string, object>
                    {
                        { "type", "trojan" }, { "tag", "Self-VPS" }, { "server", "vps.example.test" },
                        { "server_port", 443 }, { "password", "pw" }
                    }, "test", false);
                    var v52Nodes = new List<ParsedNode> { hostNode };
                    var v52Opts = new GeneratorOptions();
                    PresetManager.ApplyPreset(v52Opts, PresetKind.BalancedAll);
                    v52Opts.CustomHosts = "vps.example.test=1.2.3.4, nas.home.lan=192.168.1.10";
                    v52Opts.EnableStunDirect = true;

                    string v52Json = SingBoxCompiler.Generate(PlatformTarget.Windows, true, v52Nodes, v52Opts, out secInj, out secSkip);
                    string v52Path = Path.Combine(outDir, "V52-MaxEngine-SingleNode-Windows-TUN.json");
                    File.WriteAllText(v52Path, v52Json, utf8NoBom);
                    string v52CheckOut;
                    bool v52Ok = SingBoxCompiler.RunSingBoxCheck(sbExe, v52Path, out v52CheckOut);
                    bool v52Warn = !string.IsNullOrWhiteSpace(v52CheckOut) && v52CheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!v52Ok || v52Warn)
                        return Fail(logPath, log, 109, "V5.2 SING-BOX CHECK FAILED: " + v52CheckOut);

                    var v52Doc = JsonHelper.Parse(v52Json) as Dictionary<string, object>;
                    var v52Dns = v52Doc["dns"] as Dictionary<string, object>;
                    var v52DnsRules = v52Dns["rules"] as System.Collections.IList;
                    var v52Route = v52Doc["route"] as Dictionary<string, object>;
                    var v52RouteRules = v52Route["rules"] as System.Collections.IList;
                    var v52Cache = ((Dictionary<string, object>)v52Doc["experimental"])["cache_file"] as Dictionary<string, object>;

                    // 检查：domain_resolver=DNS-Hosts、无 Inline-Win-CnApps 在 dns.rules、有 HTTPS/SVCB 过滤、有 sniffer 白名单、有 stun->Direct、有 cache_id、无重复 Inline-Ad-Allowlist
                    if (!v52Json.Contains("\"domain_resolver\": \"DNS-Hosts\"") ||
                        !v52Json.Contains("\"HTTPS\"") || !v52Json.Contains("\"SVCB\"") ||
                        !v52Json.Contains("\"stun\"") || !v52Json.Contains("\"bittorrent\"") ||
                        v52Json.Contains("\"Inline-Ad-Allowlist\"") ||
                        Convert.ToString(v52Cache["cache_id"]) != "win-tun-wl-realip")
                        return Fail(logPath, log, 110, "V5.2 ENGINE FEATURE ASSERTION FAILED");

                    foreach (var drObj in v52DnsRules)
                    {
                        string s = JsonHelper.Format(drObj);
                        if (s.Contains("Inline-Win-CnApps") || s.Contains("Inline-Win-BT"))
                            return Fail(logPath, log, 111, "V5.2 PROCESS RULES MUST NOT APPEAR IN DNS.RULES");
                    }

                    // 2. 验证 Balanced + RealIP + Whitelist (多节点) 下启用原生 MosDNS (GeoIP-CN -> DNS-Direct)
                    var mosOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(mosOpts, PresetKind.BalancedAll);
                    string mosJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, mosOpts, out secInj, out secSkip);
                    string mosPath = Path.Combine(outDir, "V52-MosDNS-Windows-TUN.json");
                    File.WriteAllText(mosPath, mosJson, utf8NoBom);
                    string mosCheckOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, mosPath, out mosCheckOut) ||
                        mosCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0)
                        return Fail(logPath, log, 112, "V5.2 MOSDNS CHECK FAILED: " + mosCheckOut);
                    var mosDoc = JsonHelper.Parse(mosJson) as Dictionary<string, object>;
                    var mosDnsRules = ((Dictionary<string, object>)mosDoc["dns"])["rules"] as System.Collections.IList;
                    bool hasMosEvaluate = false, hasMosRespond = false, hasBareAaaaBlock = false;
                    foreach (var drObj in mosDnsRules)
                    {
                        var drDict = drObj as Dictionary<string, object>;
                        string s = JsonHelper.Format(drObj);
                        if (s.Contains("\"action\": \"evaluate\"") && s.Contains("\"DNS-Direct\"")) hasMosEvaluate = true;
                        if (s.Contains("\"match_response\": true") && s.Contains("\"GeoIP-CN\"") && s.Contains("\"action\": \"respond\"")) hasMosRespond = true;
                        if (drDict != null && !drDict.ContainsKey("rule_set") && !drDict.ContainsKey("clash_mode") &&
                            !drDict.ContainsKey("match_response") &&
                            Convert.ToString(drDict.ContainsKey("query_type") ? drDict["query_type"] : "") == "AAAA")
                            hasBareAaaaBlock = true;
                    }
                    if (!hasMosEvaluate || !hasMosRespond)
                        return Fail(logPath, log, 113, "V5.2.12 MISSING 1.14 MOSDNS evaluate+match_response+respond RULES");
                    if (hasBareAaaaBlock)
                        return Fail(logPath, log, 114, "V5.2.1 MOSDNS MUST NOT HAVE BARE UNCONDITIONAL AAAA BLOCK");

                    // 2b. 验证 Mixed-In S4-region-resolve 在 MosDNS 下不硬编码 server（复用 evaluate+match_response）
                    var mosRouteObj = mosDoc["route"] as Dictionary<string, object>;
                    var mosRouteRules = mosRouteObj["rules"] as System.Collections.IList;
                    bool hasMosMixedResolve = false;
                    foreach (var rrObj in mosRouteRules)
                    {
                        var rrDict = rrObj as Dictionary<string, object>;
                        if (rrDict != null &&
                            Convert.ToString(rrDict.ContainsKey("action") ? rrDict["action"] : "") == "resolve" &&
                            Convert.ToString(rrDict.ContainsKey("inbound") ? rrDict["inbound"] : "") == "Mixed-In" &&
                            !rrDict.ContainsKey("rule_set"))
                        {
                            if (rrDict.ContainsKey("server"))
                                return Fail(logPath, log, 147, "V5.2.12 MOSDNS MIXED-IN RESOLVE MUST NOT HARDCODE SERVER");
                            hasMosMixedResolve = true;
                        }
                    }
                    if (!hasMosMixedResolve)
                        return Fail(logPath, log, 148, "V5.2.12 MISSING MOSDNS MIXED-IN RESOLVE RULE");

                    // 2c. 堵死离线 check 盲区：将远程 GeoIP-CN 替换为真实内联 ip_cidr 再执行 sing-box 1.14.9 check
                    var mosInlineDoc = JsonHelper.Parse(mosJson) as Dictionary<string, object>;
                    var mosInlineSets = ((Dictionary<string, object>)mosInlineDoc["route"])["rule_set"] as System.Collections.IList;
                    for (int si = 0; si < mosInlineSets.Count; si++)
                    {
                        var sd = mosInlineSets[si] as Dictionary<string, object>;
                        if (sd != null && Convert.ToString(sd["tag"]) == "GeoIP-CN")
                        {
                            mosInlineSets[si] = new Dictionary<string, object>
                            {
                                { "tag", "GeoIP-CN" },
                                { "type", "inline" },
                                { "rules", new List<object> { new Dictionary<string, object> { { "ip_cidr", new List<object> { "1.0.1.0/24", "240e::/18" } } } } }
                            };
                        }
                    }
                    string mosInlinePath = Path.Combine(outDir, "V5212-MosDNS-InlineGeoIpCheck.json");
                    File.WriteAllText(mosInlinePath, JsonHelper.Format(mosInlineDoc), utf8NoBom);
                    string mosInlineOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, mosInlinePath, out mosInlineOut) ||
                        mosInlineOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0)
                        return Fail(logPath, log, 149, "V5.2.12 INLINE GEOIP-CN MOSDNS CHECK FAILED: " + mosInlineOut);

                    // 3. 验证 Mixed-In Inline-Hosts resolve 位于 ip_is_private 之前，且单节点 route.rules 已精简至 <= 22 条
                    int idxHostsResolve = v52Json.IndexOf("\"server\": \"DNS-Hosts\"", StringComparison.Ordinal);
                    int idxHostsMixed = v52Json.IndexOf("\"rule_set\": \"Inline-Hosts\"", v52Json.IndexOf("\"rules\"", v52Json.IndexOf("\"route\"", StringComparison.Ordinal), StringComparison.Ordinal), StringComparison.Ordinal);
                    int idxPrivateIp = v52Json.IndexOf("\"ip_is_private\": true", StringComparison.Ordinal);
                    if (idxHostsResolve < 0 || idxHostsMixed < 0 || idxPrivateIp < 0 || idxHostsMixed > idxPrivateIp)
                        return Fail(logPath, log, 115, "V5.2.1 MIXED-IN INLINE-HOSTS RESOLVE MUST PRECEDE IP_IS_PRIVATE");
                    if (v52RouteRules.Count > 22)
                        return Fail(logPath, log, 116, "V5.2.1 ROUTE COALESCING TOO MANY RULES: " + v52RouteRules.Count);

                    log.AppendLine(string.Format("v520_max_engine_ok: hosts_resolver + mixed_hosts + no_proc_dns + lan_ipv6_ok + type65_block + mosdns(no_bare_aaaa) + zero_dup_allowlist + stun_toggle + cache_id + route_coalesce(single={0}rules)",
                        v52RouteRules.Count));
                }

                // 3b. Web 面板切换、原生 api 服务、外部独立面板与自定义 URL 测试
                {
                    string uMeta = RuleCatalog.GetExternalUiDownloadUrl(ExternalUiKind.Metacubexd, "");
                    string uYacd = RuleCatalog.GetExternalUiDownloadUrl(ExternalUiKind.YacdMeta, "");
                    string uZashFork = RuleCatalog.GetExternalUiDownloadUrl(ExternalUiKind.ZashboardFork, "");
                    if (uMeta != "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip" ||
                        uYacd != "https://github.com/MetaCubeX/Yacd-meta/archive/refs/heads/gh-pages.zip" ||
                        uZashFork != "https://github.com/Starfie1d1272/zashboard/releases/latest/download/dist.zip")
                        return Fail(logPath, log, 119, "EXTERNAL UI URL MISMATCH");

                    int uiInj, uiSkip;
                    var uiOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(uiOpts, PresetKind.BalancedAll);
                    uiOpts.Routing = RoutingMode.BlacklistDirect;
                    uiOpts.RuleSource = RuleSetSource.MetaCubeXGitHub;
                    uiOpts.MirrorPrefix = "";
                    uiOpts.ExternalUi = ExternalUiKind.SingBoxDashboard;
                    string sbDashJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (sbDashJson.Contains("\"clash_api\"") ||
                        !sbDashJson.Contains("\"type\": \"api\"") ||
                        !sbDashJson.Contains("\"path\": \"ui-singbox\"") ||
                        !sbDashJson.Contains("\"http_client\": \"Proxy-HTTP\""))
                        return Fail(logPath, log, 120, "SING-BOX-DASHBOARD MUST USE NATIVE API WITH Proxy-HTTP");

                    uiOpts.ExternalUi = ExternalUiKind.ZashboardFork;
                    string zashForkJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!zashForkJson.Contains("\"external_ui\": \"ui-zashboard-fork\"") ||
                        !zashForkJson.Contains("Starfie1d1272/zashboard/releases/latest/download/dist.zip"))
                        return Fail(logPath, log, 122, "ZASHBOARD FORK DIR OR URL MISMATCH");

                    uiOpts.ExternalUi = ExternalUiKind.ExternalApiOnly;
                    string extOnlyJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!extOnlyJson.Contains("\"clash_api\"") ||
                        !extOnlyJson.Contains("\"external_controller\"") ||
                        !extOnlyJson.Contains("\"secret\"") ||
                        extOnlyJson.Contains("\"external_ui\"") ||
                        extOnlyJson.Contains("\"external_ui_download_url\""))
                        return Fail(logPath, log, 124, "EXTERNAL API ONLY MUST OMIT STATIC UI FIELDS");

                    uiOpts.ExternalUi = ExternalUiKind.CustomUrl;
                    uiOpts.CustomExternalUiUrl = "https://example.com/my-panel.zip";
                    string customJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!customJson.Contains("\"external_ui\": \"ui-custom\"") ||
                        !customJson.Contains("https://example.com/my-panel.zip"))
                        return Fail(logPath, log, 125, "CUSTOM UI DIR OR URL MISMATCH");

                    uiOpts.CustomExternalUiUrl = "";
                    uiOpts.MirrorPrefix = "https://ghfast.top/";
                    uiOpts.ExternalUi = ExternalUiKind.Metacubexd;
                    string mirrorJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!mirrorJson.Contains("\"clash_api\"") ||
                        !mirrorJson.Contains("\"external_ui\": \"ui-metacubexd\"") ||
                        !mirrorJson.Contains("\"external_ui_download_detour\": \"Direct\"") ||
                        !mirrorJson.Contains("https://ghfast.top/https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip"))
                        return Fail(logPath, log, 121, "MIRROR METACUBEXD DIR/DETOUR/PREFIX MISMATCH");

                    uiOpts.MirrorPrefix = "";
                    uiOpts.ExternalUi = ExternalUiKind.YacdMeta;
                    string yacdJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!yacdJson.Contains("\"clash_api\"") ||
                        !yacdJson.Contains("\"external_ui\": \"ui-yacd\"") ||
                        !yacdJson.Contains("\"external_ui_download_detour\": \"Proxy\""))
                        return Fail(logPath, log, 123, "YACD-META DIR/DETOUR MISMATCH");

                    uiOpts.MirrorPrefix = "";
                    uiOpts.ExternalUi = ExternalUiKind.SingDeck;
                    string singDeckJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (singDeckJson.Contains("\"clash_api\"") ||
                        !singDeckJson.Contains("\"type\": \"api\"") ||
                        !singDeckJson.Contains("\"path\": \"ui-singdeck\"") ||
                        !singDeckJson.Contains("KnowSky404/SingDeck/releases/latest/download/singdeck.zip") ||
                        !singDeckJson.Contains("\"http_client\": \"Proxy-HTTP\""))
                        return Fail(logPath, log, 126, "SINGDECK NATIVE API/DIR/URL/HTTP_CLIENT MISMATCH");
                    string sdPath = Path.Combine(outDir, "V525-SingDeck.json");
                    File.WriteAllText(sdPath, singDeckJson, utf8NoBom);
                    string sdCheckOut;
                    bool sdOk = SingBoxCompiler.RunSingBoxCheck(sbExe, sdPath, out sdCheckOut);
                    bool sdHasWarn = !string.IsNullOrWhiteSpace(sdCheckOut) &&
                                     sdCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!sdOk || sdHasWarn)
                        return Fail(logPath, log, 127, "SINGDECK CHECK FAILED OR WARNED: " + sdCheckOut);

                    // 回归测试：JsDelivr 规则源 + 手动填写 MirrorPrefix 时，面板下载必须走 Direct / Direct-HTTP
                    uiOpts.RuleSource = RuleSetSource.MetaCubeXJsDelivr;
                    uiOpts.MirrorPrefix = "https://ghfast.top/";
                    uiOpts.ExternalUi = ExternalUiKind.Zashboard;
                    string jsdZashJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!jsdZashJson.Contains("\"external_ui_download_detour\": \"Direct\"") ||
                        !jsdZashJson.Contains("https://ghfast.top/https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip"))
                        return Fail(logPath, log, 136, "JSDELIVR+MIRROR ZASHBOARD DETOUR MUST BE Direct");

                    uiOpts.ExternalUi = ExternalUiKind.SingDeck;
                    string jsdSdJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, uiOpts, out uiInj, out uiSkip);
                    if (!jsdSdJson.Contains("\"http_client\": \"Direct-HTTP\"") ||
                        !jsdSdJson.Contains("\"tag\": \"Direct-HTTP\"") ||
                        !jsdSdJson.Contains("\"tag\": \"Proxy-HTTP\""))
                        return Fail(logPath, log, 137, "JSDELIVR+MIRROR SINGDECK MUST EMIT BOTH HTTP CLIENTS AND USE Direct-HTTP");
                    string jsdSdPath = Path.Combine(outDir, "V527-JsDelivr-Mirror-SingDeck.json");
                    File.WriteAllText(jsdSdPath, jsdSdJson, utf8NoBom);
                    string jsdSdCheckOut;
                    bool jsdSdOk = SingBoxCompiler.RunSingBoxCheck(sbExe, jsdSdPath, out jsdSdCheckOut);
                    bool jsdSdHasWarn = !string.IsNullOrWhiteSpace(jsdSdCheckOut) &&
                                        jsdSdCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!jsdSdOk || jsdSdHasWarn)
                        return Fail(logPath, log, 138, "V527 JSDELIVR+MIRROR SINGDECK CHECK FAILED OR WARNED: " + jsdSdCheckOut);

                    log.AppendLine("external_ui_ok: default=zashboard + fork + native_api + singdeck(check=OK) + jsdelivr_mirror(check=OK) + external_api_only + custom_url + metacubexd(Direct) + yacd(Proxy)");
                }

                // 3c. v5.2.6 TUN route_exclude_address_set / endpoint_independent_nat / dns.reverse_mapping 测试
                {
                    int exInj, exSkip;
                    var exOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(exOpts, PresetKind.BalancedAll);
                    exOpts.EnableFakeIp = false;
                    exOpts.EnableTunExcludeCnIp = true;

                    string winRealEx = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, exOpts, out exInj, out exSkip);
                    if (!winRealEx.Contains("\"route_exclude_address_set\"") ||
                        !winRealEx.Contains("\"GeoIP-CN\"") ||
                        winRealEx.Contains("\"endpoint_independent_nat\"") ||
                        !winRealEx.Contains("\"reverse_mapping\": true"))
                        return Fail(logPath, log, 132, "WIN REALIP TUN EXCLUDE CN / REVERSE_MAPPING / NO-NAT CHECK FAILED");

                    string exPath = Path.Combine(outDir, "V526-TunExcludeCn.json");
                    File.WriteAllText(exPath, winRealEx, utf8NoBom);
                    string exCheckOut;
                    bool exOk = SingBoxCompiler.RunSingBoxCheck(sbExe, exPath, out exCheckOut);
                    bool exHasWarn = !string.IsNullOrWhiteSpace(exCheckOut) &&
                                     exCheckOut.IndexOf("WARN", StringComparison.OrdinalIgnoreCase) >= 0;
                    if (!exOk || exHasWarn)
                        return Fail(logPath, log, 133, "V526 TUN EXCLUDE CN CHECK FAILED OR WARNED: " + exCheckOut);

                    string iosRealEx = SingBoxCompiler.Generate(PlatformTarget.iOS, true, nodes, exOpts, out exInj, out exSkip);
                    if (iosRealEx.Contains("\"route_exclude_address_set\""))
                        return Fail(logPath, log, 134, "IOS MUST SKIP route_exclude_address_set");

                    exOpts.EnableFakeIp = true;
                    string winFakeEx = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, exOpts, out exInj, out exSkip);
                    if (winFakeEx.Contains("\"route_exclude_address_set\""))
                        return Fail(logPath, log, 135, "FAKEIP MUST SKIP route_exclude_address_set");

                    log.AppendLine("v526_tun_dns_ok: route_exclude_address_set(win_realip=check_OK, ios=skip, fakeip=skip) + reverse_mapping + no_deprecated_nat");
                }

                // 4. Mihomo YAML 生成与双内核一致性测试（含 NativeDualStack & LocalIpv4First）
                {
                    var mOpts = new GeneratorOptions();
                    PresetManager.ApplyPreset(mOpts, PresetKind.GeekFine);
                    mOpts.Ipv6 = Ipv6Mode.NativeDualStack;
                    mOpts.EnableExtraCnDirectRuleSet = true;
                    mOpts.RuleSource = RuleSetSource.MetaCubeXJsDelivr;
                    mOpts.CustomDirectDomains = "nas.home.cn";
                    mOpts.CustomProxyDomains = "my-custom.org";
                    mOpts.CustomBlockDomains = "ad.bad.test";
                    mOpts.CustomHosts = "nas.home.lan=192.168.1.10";

                    int mInj, mSkip;
                    string mTun = MihomoCompiler.Generate(true, nodes, mOpts, out mInj, out mSkip);
                    string mNoTun = MihomoCompiler.Generate(false, nodes, mOpts, out mInj, out mSkip);
                    mOpts.Ipv6 = Ipv6Mode.LocalIpv4First;
                    string mIpv4 = MihomoCompiler.Generate(true, nodes, mOpts, out mInj, out mSkip);

                    int qlogoCount = 0;
                    int qIdx = 0;
                    while ((qIdx = mTun.IndexOf("DOMAIN-SUFFIX,qlogo.cn,DIRECT", qIdx, StringComparison.Ordinal)) >= 0)
                    {
                        qlogoCount++;
                        qIdx += "DOMAIN-SUFFIX,qlogo.cn,DIRECT".Length;
                    }
                    int idxFakeFilter = mTun.IndexOf("fake-ip-filter:", StringComparison.Ordinal);
                    int idxNasFilter = idxFakeFilter >= 0 ? mTun.IndexOf("nas.home.lan", idxFakeFilter, StringComparison.Ordinal) : -1;
                    int idxGuardProxy = mTun.IndexOf("DOMAIN-SUFFIX,recaptcha.google.cn,Proxy", StringComparison.Ordinal);
                    int idxAdsRule = mTun.IndexOf("RULE-SET,GeoSite-Ads,REJECT", StringComparison.Ordinal);

                    if (mInj != 7 || mSkip != 0)
                        return Fail(logPath, log, 28, "MIHOMO NODE COUNT MISMATCH");
                    if (qlogoCount != 1 || idxNasFilter < 0 || idxGuardProxy < 0 || idxAdsRule < 0 || idxGuardProxy > idxAdsRule)
                        return Fail(logPath, log, 150, string.Format("MIHOMO V5.2.12 DEDUP/HOSTS/GUARD CHECK FAILED: qlogo={0}, nasFilter={1}, guard={2}, ads={3}", qlogoCount, idxNasFilter, idxGuardProxy, idxAdsRule));
                    if (!mTun.Contains("ipv6: true") || !mTun.Contains("respect-rules: true") ||
                        !mTun.Contains("#DIRECT") || !mTun.Contains("DustinWin/ruleset_geodata@mihomo-ruleset/cn.mrs") ||
                        mTun.Contains("MetaCubeX/meta-rules-dat@meta/geo/geosite/cn.mrs") ||
                        !mTun.Contains("DST-PORT,853,REJECT") ||
                        !mTun.Contains("DOMAIN-SUFFIX,ad.bad.test,REJECT") ||
                        !mTun.Contains("DOMAIN-SUFFIX,paypal.com,Finance") ||
                        !mTun.Contains("find-process-mode: strict") ||
                        !mTun.Contains("PROCESS-NAME,WeChat.exe,DIRECT") ||
                        !mTun.Contains("secret:") ||
                        !mTun.Contains("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve") ||
                        !mTun.Contains("IP-CIDR6,::1/128,DIRECT,no-resolve") ||
                        !mTun.Contains("type: anytls") || !mTun.Contains("type: vless") ||
                        !mTun.Contains("reality-opts:") || !mTun.Contains("type: wireguard") ||
                        !mTun.Contains("format: mrs") || !mTun.Contains("enhanced-mode: fake-ip") ||
                        !mTun.Contains("fake-ip-range6: \"2001:2::/48\"") || mTun.Contains("fc00::/18") ||
                        !mTun.Contains("MATCH,Proxy") ||
                        !mTun.Contains("external-ui: ui-zashboard") ||
                        !mTun.Contains("Zephyruso/zashboard/releases/latest/download/dist.zip") ||
                        !mTun.Contains("route-exclude-address:") ||
                        !mTun.Contains("name: Clean-Auto") || !mTun.Contains("type: fallback") ||
                        mNoTun.Contains("tun:\r\n") || !mNoTun.Contains("enhanced-mode: redir-host") ||
                        !mIpv4.Contains("ipv6: false"))
                    {
                        return Fail(logPath, log, 29, "MIHOMO ASSERTION FAILED");
                    }
                    log.AppendLine(string.Format("mihomo_ok: injected={0}, tun_bytes={1}, notun_bytes={2}, ipv4first_ok=True",
                        mInj, mTun.Length, mNoTun.Length));
                }

                // 5. v3 settings.json 向下兼容迁移测试
                {
                    string v3SettingsPath = Path.Combine(outDir, "v3-legacy-settings.json");
                    File.WriteAllText(v3SettingsPath, "{\"win\":true,\"iosLightMem\":true,\"extraCnDirect\":true,\"customDirect\":\"old.home.cn\"}", utf8NoBom);
                    var migrated = PresetManager.LoadSettings(v3SettingsPath, outDir, sbExe);
                    if (migrated.Options.IosProfile != RuleProfileTier.Lite ||
                        migrated.Options.DefaultProfile != RuleProfileTier.Full ||
                        migrated.Options.CustomDirectDomains != "old.home.cn" ||
                        migrated.Options.Ipv6 != Ipv6Mode.NativeDualStack ||
                        migrated.OutputTargets == null || migrated.OutputTargets.Count == 0)
                    {
                        return Fail(logPath, log, 51, "V3 SETTINGS MIGRATION FAILED");
                    }

                    // v5.3 输出配置矩阵持久化回环（同时选中 iOS Lite + iOS Balanced + Windows Balanced）
                    string matrixPath = Path.Combine(outDir, "v53-matrix-settings.json");
                    var ms = new AppSettings
                    {
                        OutputTargets = new List<string> { "ios-tun-lite", "ios-tun-balanced", "win-tun-balanced" }
                    };
                    PresetManager.SaveSettings(matrixPath, ms);
                    var mLoaded = PresetManager.LoadSettings(matrixPath, outDir, sbExe);
                    if (mLoaded.OutputTargets.Count != 3 ||
                        !mLoaded.OutputTargets.Contains("ios-tun-lite") ||
                        !mLoaded.OutputTargets.Contains("ios-tun-balanced") ||
                        !mLoaded.OutputTargets.Contains("win-tun-balanced"))
                    {
                        return Fail(logPath, log, 153, "V5.3 OUTPUT TARGETS MATRIX PERSISTENCE FAILED");
                    }
                    log.AppendLine("v3_settings_migration_ok: Full + iOS=Lite + NativeDualStack + v53_matrix_roundtrip=OK");
                }

                // 6. QRS 动态二维码全链路（默认 500B 与高分片 1500B 逐帧矩阵 + 还原校验 + QR Version 40 极限测试）+ 局域网 HTTP 分享回环
                string testServedFile = Path.Combine(outDir, "Balanced-DualStack-Android-TUN-Balanced-Whitelist.json");
                string origJson = File.ReadAllText(testServedFile, Encoding.UTF8);
                int qrsBlocks, qrsCompBytes;
                var qrsFrames = QrsEncoder.EncodeProfileToQrsFrames("Android-TUN-Whitelist", origJson, QrsEncoder.DefaultSliceSize, out qrsBlocks, out qrsCompBytes);
                if (qrsFrames.Count < qrsBlocks) return Fail(logPath, log, 14, "QRS FRAMES SHORT");
                foreach (var qf in qrsFrames)
                {
                    bool[,] fm = QrCodeEncoder.Encode(qf.Content);
                    if (fm == null || fm.GetLength(0) < 21) return Fail(logPath, log, 15, "QRS QR MATRIX FAIL (500B)");
                }
                string decodedName;
                string decodedJson = QrsEncoder.VerifyDecodeFrames(qrsFrames, out decodedName);
                if (decodedName != "Android-TUN-Whitelist" || decodedJson != origJson) return Fail(logPath, log, 16, "QRS ROUNDTRIP MISMATCH (500B)");

                int qrs1500Blocks, qrs1500CompBytes;
                var qrs1500Frames = QrsEncoder.EncodeProfileToQrsFrames("Android-TUN-Whitelist", origJson, 1500, out qrs1500Blocks, out qrs1500CompBytes);
                if (qrs1500Frames.Count < qrs1500Blocks) return Fail(logPath, log, 139, "QRS 1500B FRAMES SHORT");
                foreach (var qf in qrs1500Frames)
                {
                    bool[,] fm = QrCodeEncoder.Encode(qf.Content);
                    if (fm == null || fm.GetLength(0) < 21) return Fail(logPath, log, 140, "QRS QR MATRIX FAIL (1500B)");
                }
                string dec1500Name;
                string dec1500Json = QrsEncoder.VerifyDecodeFrames(qrs1500Frames, out dec1500Name);
                if (dec1500Name != "Android-TUN-Whitelist" || dec1500Json != origJson) return Fail(logPath, log, 141, "QRS ROUNDTRIP MISMATCH (1500B)");

                bool[,] v40Mat = QrCodeEncoder.Encode(new string('A', 2953));
                if (v40Mat == null || v40Mat.GetLength(0) != 177 || v40Mat.GetLength(1) != 177)
                    return Fail(logPath, log, 142, "QR VERSION 40 (2953B -> 177x177) FAILED");
                int rv1, rv2, rv3;
                int rec310 = QrCodeEncoder.GetRecommendedQrsSliceSize(310, out rv1);
                int rec420 = QrCodeEncoder.GetRecommendedQrsSliceSize(420, out rv2);
                int rec560 = QrCodeEncoder.GetRecommendedQrsSliceSize(560, out rv3);
                if (rec310 < 350 || rec310 > 500 || rec420 < 750 || rec560 != 1500 || !(rec310 <= rec420 && rec420 <= rec560))
                    return Fail(logPath, log, 143, string.Format("QR RECOMMEND SLICE UNEXPECTED: 310={0}(V{1}), 420={2}(V{3}), 560={4}(V{5})", rec310, rv1, rec420, rv2, rec560, rv3));
                log.AppendLine(string.Format("qrs_ok: slice500(frames={0},blocks={1},comp={2}B) + slice1500(frames={3},blocks={4}) + qr_v40(177x177) + rec({5}/{6}/{7}B), roundtrip=EXACT_MATCH",
                    qrsFrames.Count, qrsBlocks, qrsCompBytes, qrs1500Frames.Count, qrs1500Blocks, rec310, rec420, rec560));

                using (var srv = new LanShareServer())
                {
                    srv.SetServedFile(testServedFile);
                    srv.Start();
                    string httpUrl = string.Format("http://127.0.0.1:{0}/{1}/Android-TUN-Whitelist.json", srv.Port, srv.Token);
                    string downloaded = NodeParser.FetchSubscriptionText(httpUrl);
                    if (string.IsNullOrWhiteSpace(downloaded) || !downloaded.Contains("com.autonavi.minimap"))
                        return Fail(logPath, log, 13, "LAN SHARE ROUNDTRIP FAIL");
                    log.AppendLine("lan_share_ok: bytes=" + downloaded.Length);
                }

                var themeDict = UiTheme.BuildThemeDictionary();
                if (themeDict == null || themeDict.Count < 15)
                    return Fail(logPath, log, 155, "UI THEME XAML DICTIONARY EMPTY OR INCOMPLETE");
                log.AppendLine("ui_theme_xaml_ok: styles=" + themeDict.Count);

                var testApp = new System.Windows.Application();
                UiTheme.ApplyGlobalTheme(testApp);
                var testWin = new MainWindow(true);
                var origTheme = UiTheme.CurrentTheme;
                foreach (SwissThemeKind tk in Enum.GetValues(typeof(SwissThemeKind)))
                {
                    UiTheme.ApplyTheme(tk);
                    if (UiTheme.CurrentTheme != tk)
                        return Fail(logPath, log, 156, "SWISS THEME SWITCH FAILED: " + tk);
                }
                UiTheme.ApplyTheme(origTheme);
                testWin.Close();

                string themeSettingsPath = Path.Combine(appDir, "self-test-theme-settings.json");
                var ts = new AppSettings { Theme = SwissThemeKind.GraphiteDark };
                PresetManager.SaveSettings(themeSettingsPath, ts);
                var tsLoaded = PresetManager.LoadSettings(themeSettingsPath, "", "");
                try { File.Delete(themeSettingsPath); } catch { }
                if (tsLoaded.Theme != SwissThemeKind.GraphiteDark)
                    return Fail(logPath, log, 157, "SWISS THEME PERSISTENCE ROUNDTRIP FAILED: " + tsLoaded.Theme);
                log.AppendLine("swiss_themes_5_ok: count=5 + live_app_mainwindow=OK + persist_roundtrip=OK");

                int v5rc = RunV54PlusSuite(appDir, outDir, sbExe, logPath, utf8NoBom, nodes, origJson, qrsFrames, log);
                if (v5rc != 0) return v5rc;
                try { if (Directory.Exists(outDir)) Directory.Delete(outDir, true); } catch { }

                File.WriteAllText(logPath, log.ToString(), Encoding.UTF8);
                return 0;
            }
            catch (Exception ex)
            {
                return Fail(logPath, log, 99, "UNHANDLED EXCEPTION: " + ex.ToString());
            }
        }

        private static bool AssertSim(CompiledPipeline pipe, string query, RuleLayer expectedLayer, string expectedTarget, StringBuilder log)
        {
            var res = RuleSimulator.Simulate(query, pipe, null, null);
            bool ok = res.Layer == expectedLayer && string.Equals(res.Target, expectedTarget, StringComparison.OrdinalIgnoreCase);
            if (!ok)
                log.AppendLine(string.Format("SIM MISMATCH {0}: expected ({1}, {2}), got ({3}, {4})",
                    query, expectedLayer, expectedTarget, res.Layer, res.Target));
            return ok;
        }

        private static int Fail(string logPath, StringBuilder log, int code, string reason)
        {
            log.AppendLine("FAILED [" + code + "]: " + reason);
            File.WriteAllText(logPath, log.ToString(), Encoding.UTF8);
            return code;
        }
    }
}
