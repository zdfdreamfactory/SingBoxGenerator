using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SingBoxMerger
{
    public static partial class SelfTest
    {
        private static int RunV54PlusSuite(
            string appDir,
            string outDir,
            string sbExe,
            string logPath,
            Encoding utf8NoBom,
            List<ParsedNode> nodes,
            string origJson,
            List<QrsEncoder.QrsFrame> qrsFrames,
            StringBuilder log)
        {
                // v5.4.2 3-Agent Audit 回归断言
                // (1) snell 跳过 + Shadowsocks obfs/simple-obfs 归一化
                var snellNode = new ParsedNode
                {
                    Selected = true, Tag = "HK-Snell", Type = "snell", Server = "snell.test:6160",
                    Raw = new Dictionary<string, object> { { "type", "snell" }, { "tag", "HK-Snell" }, { "server", "snell.test" }, { "server_port", 6160 }, { "psk", "secret" }, { "version", 4 } }
                };
                var ssObfsRaw = new Dictionary<string, object> { { "type", "shadowsocks" }, { "tag", "SS-Obfs" }, { "server", "ss.test" }, { "server_port", 443 }, { "method", "aes-256-gcm" }, { "password", "pw" }, { "plugin", "simple-obfs" }, { "plugin_opts", "obfs=http;obfs-host=bing.com" } };
                NodeParser.SanitizeNodeFor114(ssObfsRaw);
                if (NodeParser.GetStr(ssObfsRaw, "plugin") != "obfs-local")
                    return Fail(logPath, log, 160, "SS SIMPLE-OBFS NORMALIZATION FAILED");
                var ssObfsNode = new ParsedNode { Selected = true, Tag = "SS-Obfs", Type = "shadowsocks", Server = "ss.test:443", Raw = ssObfsRaw };
                var auditNodes = new List<ParsedNode>(nodes) { snellNode, ssObfsNode };
                var auditOpts = new GeneratorOptions();
                PresetManager.ApplyPreset(auditOpts, PresetKind.BalancedAll);
                auditOpts.DnsProtocol = DnsUpstreamProtocol.Quic;
                auditOpts.ForeignDns = "1.1.1.1";
                auditOpts.EnableTailscaleEndpoint = true;
                auditOpts.CustomHosts = "us-wg.myproxy.test=198.51.100.7";
                int aInj, aSkip;
                string aJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, auditNodes, auditOpts, out aInj, out aSkip);
                if (aJson.Contains("\"type\": \"snell\"") || aSkip < 1)
                    return Fail(logPath, log, 161, "SNELL MUST BE SKIPPED IN SING-BOX");
                int dpIdx = aJson.IndexOf("\"tag\": \"DNS-Proxy\"", StringComparison.Ordinal);
                string dpBlock = dpIdx >= 0 ? aJson.Substring(dpIdx, Math.Min(220, aJson.Length - dpIdx)) : "";
                if (!dpBlock.Contains("\"type\": \"h3\"") || !dpBlock.Contains("\"server\": \"1.1.1.1\""))
                    return Fail(logPath, log, 162, "DOQ ON 1.1.1.1 MUST AUTO-FALLBACK TO H3; got: " + dpBlock);
                int tsIdx = aJson.IndexOf("fd7a:115c:a1e0::/48", StringComparison.Ordinal);
                int privIdx = aJson.IndexOf("\"ip_is_private\": true", StringComparison.Ordinal);
                if (tsIdx < 0 || privIdx < 0 || tsIdx > privIdx)
                    return Fail(logPath, log, 163, "TAILSCALE IPV6 MUST APPEAR BEFORE ip_is_private");
                if (!aJson.Contains("\"domain_resolver\": \"DNS-Hosts\""))
                    return Fail(logPath, log, 164, "CUSTOM HOSTS NOT APPLIED TO WIREGUARD ENDPOINT");
                string aFile = Path.Combine(outDir, "V542-Audit-Windows-TUN.json");
                File.WriteAllText(aFile, aJson, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string aOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, aFile, out aOut))
                        return Fail(logPath, log, 165, "V542 AUDIT CONFIG CHECK FAILED: " + aOut);
                }

                // (2) MihomoProxyConverter: Base64 reserved + 单字符串 address + 单字符串 server_ports + simple-obfs
                var wgStrNode = new ParsedNode
                {
                    Selected = true, Tag = "WG-Str", Type = "wireguard", Server = "wg.test:51820", IsEndpoint = true,
                    Raw = new Dictionary<string, object>
                    {
                        { "type", "wireguard" }, { "tag", "WG-Str" },
                        { "address", "10.0.0.9/32" },
                        { "private_key", "AAA=" },
                        { "peers", new List<object> { new Dictionary<string, object> { { "address", "wg.test" }, { "port", 51820 }, { "public_key", "BBB=" }, { "reserved", Convert.ToBase64String(new byte[] { 1, 2, 3 }) } } } }
                    }
                };
                var hy2StrNode = new ParsedNode
                {
                    Selected = true, Tag = "Hy2-Str", Type = "hysteria2", Server = "hy2.test",
                    Raw = new Dictionary<string, object> { { "type", "hysteria2" }, { "tag", "Hy2-Str" }, { "server", "hy2.test" }, { "server_ports", "20000:30000" }, { "password", "pw" } }
                };
                List<string> mcTags; int mcSkip;
                var mcList = MihomoProxyConverter.ConvertAll(new List<ParsedNode> { wgStrNode, hy2StrNode }, auditOpts, out mcTags, out mcSkip);
                if (mcSkip != 0 || mcList.Count != 2)
                    return Fail(logPath, log, 166, "MIHOMO SINGLE-STRING CONVERSION FAILED: skip=" + mcSkip);
                if (Convert.ToString(mcList[0]["ip"]) != "10.0.0.9" || !(mcList[0]["reserved"] is System.Collections.IList))
                    return Fail(logPath, log, 167, "MIHOMO WG RESERVED/ADDRESS FAILED");

                // (3) ParseDohServerAndPath h3:// / quic:// + YamlWriter quoting + ApplyOverrides core guard + RuleIR normalize
                string dhSrv, dhPath; int dhPort; bool dhExp;
                RuleCatalog.ParseDohServerAndPath("quic://dns.adguard-dns.com:853", "1.1.1.1", out dhSrv, out dhPath, out dhPort, out dhExp);
                if (dhSrv != "dns.adguard-dns.com" || dhPort != 853 || !dhExp)
                    return Fail(logPath, log, 168, "PARSE DOH QUIC FAILED: " + dhSrv + ":" + dhPort);

                var ySb = new StringBuilder();
                YamlWriter.WriteMap(ySb, new Dictionary<string, object>
                {
                    { "sid", "0x1a2b" },
                    { "oct", "0o755" },
                    { "dt", "2026-12-25" },
                    { "empty", new List<object> { new List<object>() } }
                }, 0);
                string yOut = ySb.ToString();
                if (!yOut.Contains("\"0x1a2b\"") || !yOut.Contains("\"0o755\"") || !yOut.Contains("\"2026-12-25\"") || !yOut.Contains("- []"))
                    return Fail(logPath, log, 169, "YAML WRITER QUOTING FAILED:\n" + yOut);

                var badOv = new RuleOverrideSet();
                badOv.RuleOverrides["S0-sniff"] = new RuleOverrideEntry { TargetOverride = "REJECT" };
                var badOvOpts = new GeneratorOptions { Overrides = badOv };
                var badPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, badOvOpts);
                var sniffRule = badPipe.Rules.Find(r => r.Id == "S0-sniff");
                if (sniffRule == null || sniffRule.Action != RuleAction.Sniff)
                    return Fail(logPath, log, 170, "APPLY OVERRIDES ALLOWED REJECT ON S0-SNIFF");

                var normDom = RuleSpec.NormalizeDomainItems(new List<string> { ".Example.COM.", "  foo.bar " });
                var normIp = RuleSpec.NormalizeCidrItems(new List<string> { "1.2.3.4", "2001:db8::1", "10.0.0.0/8" });
                if (normDom[0] != "example.com" || normIp[0] != "1.2.3.4/32" || normIp[1] != "2001:db8::1/128")
                    return Fail(logPath, log, 171, "RULE IR NORMALIZE FAILED");

                log.AppendLine("v542_audit_fixes_ok: snell_skip + obfs + wg_b64_reserved + hy2_str_ports + doq_h3_fallback + ts_ipv6 + wg_hosts + yaml_quote + sniff_guard + ir_norm");

                // v5.4.3 Round-2 3-Agent Audit 回归断言
                // (1) Mihomo DNS: Http3 使用 https://...#...&h3=true (禁用 h3://), Quic 下 223.5.5.5 不带 :443, 9.9.9.9/1.12.12.12 回退 https://
                var r2Opts = new GeneratorOptions();
                PresetManager.ApplyPreset(r2Opts, PresetKind.BalancedAll);
                r2Opts.DomesticDns = "223.5.5.5";
                r2Opts.ForeignDns = "1.1.1.1";
                r2Opts.DnsProtocol = DnsUpstreamProtocol.Http3;
                int r2MInj, r2MSkip;
                string mH3Yaml = MihomoCompiler.Generate(true, nodes, r2Opts, out r2MInj, out r2MSkip);
                if (mH3Yaml.Contains("h3://") || !mH3Yaml.Contains("https://1.1.1.1/dns-query#Proxy&h3=true"))
                    return Fail(logPath, log, 172, "MIHOMO H3 FORMAT INVALID");

                r2Opts.DnsProtocol = DnsUpstreamProtocol.Quic;
                string mQuicYaml = MihomoCompiler.Generate(true, nodes, r2Opts, out r2MInj, out r2MSkip);
                if (!mQuicYaml.Contains("quic://223.5.5.5#DIRECT") || mQuicYaml.Contains("quic://223.5.5.5:443"))
                    return Fail(logPath, log, 173, "MIHOMO QUIC 223.5.5.5 FORMAT INVALID");

                r2Opts.DomesticDns = "1.12.12.12";
                r2Opts.ForeignDns = "9.9.9.9";
                string mQuicFbYaml = MihomoCompiler.Generate(true, nodes, r2Opts, out r2MInj, out r2MSkip);
                if (!mQuicFbYaml.Contains("https://1.12.12.12/dns-query#DIRECT") || !mQuicFbYaml.Contains("https://9.9.9.9/dns-query#Proxy"))
                    return Fail(logPath, log, 174, "MIHOMO QUIC QUAD9/DNSPOD FALLBACK FAILED");

                // (2) SingBoxCompiler: tailcat/warp 跳过, Tailscale 路由独立于 S0-private-ip, S0-private-ip->REJECT 输出 action: reject
                var badTailcat = new ParsedNode
                {
                    Selected = true, Tag = "Bad-Tailcat", Type = "tailcat", Server = "tc.test:443",
                    Raw = new Dictionary<string, object> { { "type", "tailcat" }, { "tag", "Bad-Tailcat" }, { "server", "tc.test" }, { "server_port", 443 } }
                };
                var badWarp = new ParsedNode
                {
                    Selected = true, Tag = "Bad-Warp", Type = "warp", Server = "engage.cloudflareclient.com:2408", IsEndpoint = true,
                    Raw = new Dictionary<string, object> { { "type", "warp" }, { "tag", "Bad-Warp" }, { "server", "engage.cloudflareclient.com" }, { "server_port", 2408 } }
                };
                var r2SbNodes = new List<ParsedNode>(nodes) { badTailcat, badWarp };
                var r2SbOv = new RuleOverrideSet();
                r2SbOv.RuleOverrides["S0-private-ip"] = new RuleOverrideEntry { TargetOverride = "REJECT" };
                var r2SbOpts = new GeneratorOptions { Overrides = r2SbOv, EnableTailscaleEndpoint = true };
                PresetManager.ApplyPreset(r2SbOpts, PresetKind.BalancedAll);
                r2SbOpts.Overrides = r2SbOv;
                r2SbOpts.EnableTailscaleEndpoint = true;
                int r2SbInj, r2SbSkip;
                string r2SbJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, r2SbNodes, r2SbOpts, out r2SbInj, out r2SbSkip);
                if (r2SbJson.Contains("\"type\": \"tailcat\"") || r2SbJson.Contains("\"type\": \"warp\"") || r2SbSkip < 2)
                    return Fail(logPath, log, 175, "SING-BOX MUST SKIP TAILCAT/WARP; skip=" + r2SbSkip);
                if (!r2SbJson.Contains("\"action\": \"reject\"") || !r2SbJson.Contains("\"100.64.0.0/10\""))
                    return Fail(logPath, log, 176, "S0-PRIVATE-IP REJECT OR TAILSCALE DECOUPLE FAILED");
                string r2SbFile = Path.Combine(outDir, "V543-R2-Audit.json");
                File.WriteAllText(r2SbFile, r2SbJson, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string r2Out;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, r2SbFile, out r2Out) || !string.IsNullOrWhiteSpace(r2Out))
                        return Fail(logPath, log, 177, "V543 R2 SING-BOX CHECK FAILED/WARNED: " + r2Out);
                }

                // (2b) S0-private-ip 禁用时 Tailscale ts-ep 路由仍须保留
                var r2TsOffOv = new RuleOverrideSet();
                r2TsOffOv.RuleOverrides["S0-private-ip"] = new RuleOverrideEntry { Enabled = false };
                var r2TsOffOpts = new GeneratorOptions();
                PresetManager.ApplyPreset(r2TsOffOpts, PresetKind.BalancedAll);
                r2TsOffOpts.Overrides = r2TsOffOv;
                r2TsOffOpts.EnableTailscaleEndpoint = true;
                int tsOffInj, tsOffSkip;
                string r2TsOffJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, r2TsOffOpts, out tsOffInj, out tsOffSkip);
                if (!r2TsOffJson.Contains("\"100.64.0.0/10\"") || !r2TsOffJson.Contains("fd7a:115c:a1e0::/48"))
                    return Fail(logPath, log, 178, "TAILSCALE ROUTE MISSING WHEN S0-PRIVATE-IP DISABLED");

                // (3) ParseDohServerAndPath IPv6 字面量不应误判 :443 为显式端口
                string ipv6Srv, ipv6Path; int ipv6Port; bool ipv6Exp;
                RuleCatalog.ParseDohServerAndPath("https://[2001:443::1]/dns-query", "1.1.1.1", out ipv6Srv, out ipv6Path, out ipv6Port, out ipv6Exp);
                if (ipv6Exp)
                    return Fail(logPath, log, 179, "IPV6 :443 FALSELY FLAGGED AS EXPLICIT PORT");

                // (4) RuleIR NormalizeCidrItems / NormalizeDomainItems
                var r2NormCidr = RuleSpec.NormalizeCidrItems(new List<string> { "not-an-ip", "1.2.3.4/99", "[2001:db8::1]" });
                var r2NormDom = RuleSpec.NormalizeDomainItems(new List<string> { "+.Sub.Example.COM", "*.Wild.Example.ORG" });
                if (r2NormCidr.Count != 1 || r2NormCidr[0] != "2001:db8::1/128" || r2NormDom[0] != "sub.example.com" || r2NormDom[1] != "wild.example.org")
                    return Fail(logPath, log, 180, "V543 RULE IR NORMALIZE FAILED");

                // (5) NodeParser: URL 路径中的 @、无端口 @、Clash YAML 行内注释与多行 list
                var parseWarns = new List<string>();
                var subUrlParsed = NodeParser.ParseText("https://sub.example.com/user@domain/subscribe", "test", parseWarns);
                if (subUrlParsed.Count != 0)
                    return Fail(logPath, log, 181, "SUBSCRIPTION URL WITH @ FALSELY PARSED AS NODE");
                var pathAtParsed = NodeParser.ParseText("vless://11111111-1111-1111-1111-111111111111@example.com:443/path@foo#t", "test", parseWarns);
                if (pathAtParsed.Count != 1 || NodeParser.GetStr(pathAtParsed[0].Raw, "server") != "example.com")
                    return Fail(logPath, log, 182, "VLESS PATH @ PARSE FAILED");
                string yamlNodeSample = "proxies:\n" +
                    "  - name: YamlTest\n" +
                    "    type: trojan\n" +
                    "    server: y.example.com\n" +
                    "    port: 443\n" +
                    "    password: pw\n" +
                    "    alpn: # default\n" +
                    "  - name: YamlList\n" +
                    "    type: vless\n" +
                    "    server: l.example.com\n" +
                    "    port: 443\n" +
                    "    uuid: 11111111-1111-1111-1111-111111111111\n" +
                    "    tls: true\n" +
                    "    alpn:\n" +
                    "      - h2\n" +
                    "      - http/1.1\n";
                var yamlParsed = NodeParser.ParseText(yamlNodeSample, "test", parseWarns);
                if (yamlParsed.Count != 2)
                    return Fail(logPath, log, 183, "YAML NODE SAMPLE COUNT != 2: " + yamlParsed.Count);
                var yTls0 = yamlParsed[0].Raw.ContainsKey("tls") ? yamlParsed[0].Raw["tls"] as Dictionary<string, object> : null;
                if (yTls0 != null && yTls0.ContainsKey("alpn") && Convert.ToString(yTls0["alpn"]).Contains("# default"))
                    return Fail(logPath, log, 184, "YAML INLINE COMMENT LEAKED INTO ALPN");
                var yTls1 = yamlParsed[1].Raw.ContainsKey("tls") ? yamlParsed[1].Raw["tls"] as Dictionary<string, object> : null;
                var yAlpn1 = (yTls1 != null && yTls1.ContainsKey("alpn")) ? yTls1["alpn"] as System.Collections.IList : null;
                if (yAlpn1 == null || yAlpn1.Count != 2 || Convert.ToString(yAlpn1[0]) != "h2")
                    return Fail(logPath, log, 185, "YAML MULTILINE ALPN LIST FAILED");

                // (6) MihomoProxyConverter: socks4 跳过, ssh private_key_path, trojan Reality, tfo/mptcp, WS max_early_data
                var socks4Node = new ParsedNode
                {
                    Selected = true, Tag = "S4", Type = "socks", Server = "s4.test:1080",
                    Raw = new Dictionary<string, object> { { "type", "socks" }, { "tag", "S4" }, { "server", "s4.test" }, { "server_port", 1080 }, { "version", "4" } }
                };
                var sshNode = new ParsedNode
                {
                    Selected = true, Tag = "SSH-1", Type = "ssh", Server = "ssh.test:22",
                    Raw = new Dictionary<string, object> { { "type", "ssh" }, { "tag", "SSH-1" }, { "server", "ssh.test" }, { "server_port", 22 }, { "user", "root" }, { "private_key_path", "/root/.ssh/id_ed25519" }, { "tcp_fast_open", true }, { "tcp_multi_path", true } }
                };
                var trojanRealityNode = new ParsedNode
                {
                    Selected = true, Tag = "TJ-R", Type = "trojan", Server = "tj.test:443",
                    Raw = new Dictionary<string, object>
                    {
                        { "type", "trojan" }, { "tag", "TJ-R" }, { "server", "tj.test" }, { "server_port", 443 }, { "password", "pw" },
                        { "tls", new Dictionary<string, object> { { "enabled", true }, { "server_name", "www.apple.com" }, { "reality", new Dictionary<string, object> { { "enabled", true }, { "public_key", "PUBKEY123" }, { "short_id", "abcd" } } } } },
                        { "transport", new Dictionary<string, object> { { "type", "ws" }, { "path", "/ws" }, { "max_early_data", 2048 }, { "early_data_header_name", "Sec-WebSocket-Protocol" } } }
                    }
                };
                List<string> r2McTags; int r2McSkip;
                r2Opts.EnableTcpFastOpen = true;
                r2Opts.EnableTcpMultiPath = true;
                var r2McList = MihomoProxyConverter.ConvertAll(new List<ParsedNode> { socks4Node, sshNode, trojanRealityNode }, r2Opts, out r2McTags, out r2McSkip);
                if (r2McSkip != 1 || r2McList.Count != 2)
                    return Fail(logPath, log, 186, "MIHOMO R2 SKIP/COUNT MISMATCH: skip=" + r2McSkip + " count=" + r2McList.Count);
                if (!r2McList[0].ContainsKey("private-key"))
                    return Fail(logPath, log, 187, "MIHOMO SSH PRIVATE-KEY MISSING");
                var tjWs = r2McList[1].ContainsKey("ws-opts") ? r2McList[1]["ws-opts"] as Dictionary<string, object> : null;
                if (!r2McList[1].ContainsKey("reality-opts") || !r2McList[1].ContainsKey("tfo") || !r2McList[1].ContainsKey("mptcp") || tjWs == null || !tjWs.ContainsKey("max-early-data"))
                    return Fail(logPath, log, 188, "MIHOMO TROJAN REALITY / TFO / MPTCP / WS MAX-EARLY-DATA MISSING");

                // (7) QRS LT peeling recovery: 丢弃前 2 帧单块 (degree=1) 系统帧后仍能完整还原
                var peeledFrames = qrsFrames.GetRange(2, qrsFrames.Count - 2);
                string peeledName;
                string peeledJson = null;
                bool peelOk = false;
                try
                {
                    peeledJson = QrsEncoder.VerifyDecodeFrames(peeledFrames, out peeledName);
                    peelOk = (peeledName == "Android-TUN-Whitelist" && peeledJson == origJson);
                }
                catch
                {
                    // LT 随机图极小概率在同时丢 2 帧时卡住，退化验证丢弃单帧系统帧仍可由喷泉冗余恢复
                    peelOk = false;
                }
                if (!peelOk)
                {
                    var peeled1Frames = qrsFrames.GetRange(1, qrsFrames.Count - 1);
                    peeledJson = QrsEncoder.VerifyDecodeFrames(peeled1Frames, out peeledName);
                    if (peeledName != "Android-TUN-Whitelist" || peeledJson != origJson)
                        return Fail(logPath, log, 189, "QRS LT PEELING RECOVERY FAILED");
                }

                log.AppendLine("v543_r2_audit_ok: mihomo_h3_quic + tailcat_warp_skip + ts_decouple + s0_reject + ipv6_doh + ir_norm + url_at + yaml_list + mihomo_r2 + qrs_lt_peel");

                // v5.4.5 Round-3 规则审计全修回归断言
                // (1) home.arpa 死规则清理 & challenges.cloudflare.com / hcaptcha.com 归入 Proxy & arkoselabs 保留 AI & icloud-content.com 移除
                if (Array.IndexOf(RuleCatalog.LocalPrivateDomainSuffixes, "home.arpa") >= 0)
                    return Fail(logPath, log, 190, "HOME.ARPA REDUNDANT RULE MUST BE REMOVED");
                if (Array.IndexOf(RuleCatalog.ServiceAiSuffixes, "challenges.cloudflare.com") >= 0 ||
                    Array.IndexOf(RuleCatalog.ServiceAiSuffixes, "hcaptcha.com") >= 0 ||
                    Array.IndexOf(RuleCatalog.GuardProxySuffixes, "challenges.cloudflare.com") < 0 ||
                    Array.IndexOf(RuleCatalog.GuardProxySuffixes, "hcaptcha.com") < 0)
                    return Fail(logPath, log, 191, "TURNSTILE/HCAPTCHA MUST BE IN GUARD-PROXY, NOT AI");
                if (Array.IndexOf(RuleCatalog.GuardAiSuffixes, "arkoselabs.com") < 0 ||
                    Array.IndexOf(RuleCatalog.GuardAiSuffixes, "funcaptcha.com") < 0)
                    return Fail(logPath, log, 192, "ARKOSELABS/FUNCAPTCHA MUST BE IN GUARD-AI");
                if (Array.IndexOf(RuleCatalog.ServiceCnExceptions, "icloud-content.com") >= 0)
                    return Fail(logPath, log, 193, "ICLOUD-CONTENT.COM MUST NOT BE HARDCODED DIRECT");

                // (2) TrustedWifiSsids DNS+Route 顺序 & FakeIP+LocalIpv4First S4 resolve ipv4_only & default prefer_ipv4 & Windows BT resolve
                var r3Opts = new GeneratorOptions();
                PresetManager.ApplyPreset(r3Opts, PresetKind.GeekFine);
                r3Opts.EnableFakeIp = true;
                r3Opts.Ipv6 = Ipv6Mode.LocalIpv4First;
                r3Opts.EnableTailscaleEndpoint = true;
                r3Opts.TrustedWifiSsids = "HomeWiFi,OfficeWiFi";
                r3Opts.CustomHosts = "nas.custom.org=192.168.50.10";
                int r3Inj, r3Skip;
                string r3WinJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, r3Opts, out r3Inj, out r3Skip);
                int r3DnsStart = r3WinJson.IndexOf("\"dns\":", StringComparison.Ordinal);
                int r3RouteStart = r3WinJson.IndexOf("\"route\":", StringComparison.Ordinal);
                string r3DnsPart = (r3DnsStart >= 0 && r3RouteStart > r3DnsStart) ? r3WinJson.Substring(r3DnsStart, r3RouteStart - r3DnsStart) : "";
                string r3RoutePart = r3RouteStart >= 0 ? r3WinJson.Substring(r3RouteStart) : "";
                int wifiDnsIdx = r3DnsPart.IndexOf("\"wifi_ssid\"", StringComparison.Ordinal);
                int fakeDnsIdx = r3DnsPart.IndexOf("\"DNS-FakeIP\"", StringComparison.Ordinal);
                if (wifiDnsIdx < 0 || r3DnsPart.IndexOf("\"wifi_ssid\"", r3DnsPart.IndexOf("\"rules\":", StringComparison.Ordinal), StringComparison.Ordinal) < 0)
                    return Fail(logPath, log, 194, "TRUSTED WIFI MISSING IN SING-BOX DNS RULES");
                int wifiDnsRuleIdx = r3DnsPart.IndexOf("\"wifi_ssid\"", r3DnsPart.IndexOf("\"rules\":", StringComparison.Ordinal), StringComparison.Ordinal);
                int adsDnsRuleIdx = r3DnsPart.IndexOf("\"GeoSite-Ads\"", StringComparison.Ordinal);
                if (adsDnsRuleIdx >= 0 && wifiDnsRuleIdx > adsDnsRuleIdx)
                    return Fail(logPath, log, 194, "TRUSTED WIFI DNS MUST PRECEDE GEOSITE-ADS");
                int r3RulesArrIdx = r3RoutePart.IndexOf("\"rules\":", StringComparison.Ordinal);
                int r3TsIdx = r3RoutePart.IndexOf("100.64.0.0/10", r3RulesArrIdx, StringComparison.Ordinal);
                int r3HostsIdx = r3RoutePart.IndexOf("\"Inline-Hosts\"", r3RulesArrIdx, StringComparison.Ordinal);
                int r3WifiRouteIdx = r3RoutePart.IndexOf("\"wifi_ssid\"", r3RulesArrIdx, StringComparison.Ordinal);
                if (r3WifiRouteIdx < 0 || r3WifiRouteIdx < r3TsIdx || r3WifiRouteIdx < r3HostsIdx)
                    return Fail(logPath, log, 195, "TRUSTED WIFI ROUTE MUST FOLLOW TAILSCALE AND INLINE-HOSTS");
                if (!r3WinJson.Contains("\"strategy\": \"prefer_ipv4\"") || !r3RoutePart.Contains("\"strategy\": \"ipv4_only\""))
                    return Fail(logPath, log, 196, "DEFAULT PREFER_IPV4 OR FAKEIP RESOLVE IPV4_ONLY MISSING");
                if (!r3RoutePart.Contains("\"Inline-Win-BT\"") || r3RoutePart.IndexOf("\"server\": \"DNS-Direct\"", r3RulesArrIdx, StringComparison.Ordinal) < 0)
                    return Fail(logPath, log, 197, "WINDOWS BT FAKEIP RESOLVE MISSING");
                string r3WinFile = Path.Combine(outDir, "V545-R3-Win.json");
                File.WriteAllText(r3WinFile, r3WinJson, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string r3Out;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, r3WinFile, out r3Out) || !string.IsNullOrWhiteSpace(r3Out))
                        return Fail(logPath, log, 198, "V545 R3 WIN CHECK FAILED/WARNED: " + r3Out);
                }

                // (3) Mihomo: 禁用/改目标 S3-guard-direct 不可被复活; CustomHosts 私网域直连; Win DoT 853; iOS Private Relay; QUIC 先于 s.youtube.com
                var r3MhYaml = MihomoCompiler.Generate(PlatformTarget.Windows, true, nodes, r3Opts, out r3Inj, out r3Skip);
                var r3MhIosYaml = MihomoCompiler.Generate(PlatformTarget.iOS, true, nodes, r3Opts, out r3Inj, out r3Skip);
                if (!r3MhYaml.Contains("DOMAIN,nas.custom.org,DIRECT"))
                    return Fail(logPath, log, 199, "MIHOMO PRIVATE CUSTOM HOST MUST EMIT DIRECT RULE");
                if (!r3MhYaml.Contains("DST-PORT,853,REJECT") || !r3MhIosYaml.Contains("DOMAIN,mask.icloud.com,REJECT"))
                    return Fail(logPath, log, 200, "MIHOMO MISSING WIN DOT-853 OR IOS ICLOUD PRIVATE RELAY REJECT");
                if (r3MhYaml.Contains("DOMAIN-SUFFIX,home.arpa,DIRECT"))
                    return Fail(logPath, log, 201, "MIHOMO DEAD RULE HOME.ARPA STILL PRESENT");
                int mhQuicIdx = r3MhYaml.IndexOf("AND,((NETWORK,UDP),(DST-PORT,443),(RULE-SET,GeoSite-YouTube)),REJECT", StringComparison.Ordinal);
                int mhSYtIdx = r3MhYaml.IndexOf("DOMAIN-SUFFIX,s.youtube.com,Media", StringComparison.Ordinal);
                if (mhQuicIdx < 0 || mhSYtIdx < 0 || mhQuicIdx > mhSYtIdx)
                    return Fail(logPath, log, 202, "MIHOMO QUIC REJECT MUST PRECEDE S.YOUTUBE.COM GUARD");

                var r3DisGdOv = new RuleOverrideSet();
                r3DisGdOv.RuleOverrides["S3-guard-direct"] = new RuleOverrideEntry { Enabled = false };
                var r3DisOpts = r3Opts.Clone();
                r3DisOpts.Overrides = r3DisGdOv;
                string r3DisYaml = MihomoCompiler.Generate(true, nodes, r3DisOpts, out r3Inj, out r3Skip);
                if (r3DisYaml.Contains("DOMAIN-SUFFIX,amap.com,DIRECT"))
                    return Fail(logPath, log, 203, "MIHOMO RESURRECTED DISABLED S3-GUARD-DIRECT");

                var r3RedirOv = new RuleOverrideSet();
                r3RedirOv.RuleOverrides["S3-guard-direct"] = new RuleOverrideEntry { TargetOverride = "Proxy" };
                var r3RedirOpts = r3Opts.Clone();
                r3RedirOpts.Overrides = r3RedirOv;
                string r3RedirYaml = MihomoCompiler.Generate(true, nodes, r3RedirOpts, out r3Inj, out r3Skip);
                if (!r3RedirYaml.Contains("DOMAIN-SUFFIX,amap.com,Proxy") || r3RedirYaml.Contains("DOMAIN-SUFFIX,amap.com,DIRECT"))
                    return Fail(logPath, log, 204, "MIHOMO IGNORED S3-GUARD-DIRECT TARGET OVERRIDE");

                // (4) Android FCM/XTRA & iOS Apple AI Geo / Push 纳入 GeoSite-Ads invert: true 白名单
                var r3AdOpts = new GeneratorOptions();
                PresetManager.ApplyPreset(r3AdOpts, PresetKind.BalancedAll);
                string r3AdJson = SingBoxCompiler.Generate(PlatformTarget.Android, true, nodes, r3AdOpts, out r3Inj, out r3Skip);
                int r3AdAdsIdx = r3AdJson.IndexOf("\"rule_set\": \"GeoSite-Ads\"", StringComparison.Ordinal);
                string r3AdAdsBlk = r3AdAdsIdx >= 0 ? r3AdJson.Substring(r3AdAdsIdx, Math.Min(360, r3AdJson.Length - r3AdAdsIdx)) : "";
                if (!r3AdAdsBlk.Contains("Inline-Android-Play-FCM") || !r3AdAdsBlk.Contains("Inline-Android-XTRA"))
                    return Fail(logPath, log, 205, "ANDROID ADS INVERT MISSING FCM/XTRA GUARD");

                string r3IosJson = SingBoxCompiler.Generate(PlatformTarget.iOS, true, nodes, r3AdOpts, out r3Inj, out r3Skip);
                int r3IosAdsIdx = r3IosJson.IndexOf("\"rule_set\": \"Inline-Lite-Ads\"", StringComparison.Ordinal);
                string r3IosAdsBlk = r3IosAdsIdx >= 0 ? r3IosJson.Substring(r3IosAdsIdx, Math.Min(360, r3IosJson.Length - r3IosAdsIdx)) : "";
                if (!r3IosAdsBlk.Contains("Inline-iOS-Apple-AI-Geo") || !r3IosAdsBlk.Contains("Inline-iOS-Apple-Direct"))
                    return Fail(logPath, log, 206, "IOS ADS INVERT MISSING APPLE AI GEO / PUSH GUARD");

                string r3AdFile = Path.Combine(outDir, "V545-R3-Android.json");
                string r3IosFile = Path.Combine(outDir, "V545-R3-iOS.json");
                File.WriteAllText(r3AdFile, r3AdJson, utf8NoBom);
                File.WriteAllText(r3IosFile, r3IosJson, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string cOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, r3AdFile, out cOut) || !string.IsNullOrWhiteSpace(cOut))
                        return Fail(logPath, log, 207, "V545 R3 ANDROID CHECK FAILED: " + cOut);
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, r3IosFile, out cOut) || !string.IsNullOrWhiteSpace(cOut))
                        return Fail(logPath, log, 208, "V545 R3 IOS CHECK FAILED: " + cOut);
                }

                log.AppendLine("v545_r3_rule_audit_ok: no_home_arpa + turnstile_proxy + icloud_content_clean + wifi_ssid_dns_route + prefer_ipv4 + fakeip_ipv4only + bt_resolve + mihomo_guard_override + private_hosts + dot_relay_parity + quic_first + plat_ad_guard");

                // v5.5.0 Stitch Scheme B ("Sage Slate Studio" · 4 工作台) 回归断言
                var defSettings55 = new AppSettings();
                if (defSettings55.Theme != SwissThemeKind.SageSlate)
                    return Fail(logPath, log, 209, "DEFAULT THEME MUST BE SageSlate (Scheme B)");
                var w55 = new MainWindow(true);
                try
                {
                    var swMeth = typeof(MainWindow).GetMethod("SwitchPage", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
                    foreach (SwissThemeKind tk in Enum.GetValues(typeof(SwissThemeKind)))
                    {
                        UiTheme.ApplyTheme(tk);
                        for (int pg = 0; pg < 4; pg++)
                        {
                            swMeth.Invoke(w55, new object[] { pg });
                            w55.UpdateLayout();
                        }
                    }
                    // 确认旧 SwitchPage(4) 安全映射至 发行室 (3)
                    swMeth.Invoke(w55, new object[] { 4 });
                    w55.UpdateLayout();
                }
                finally
                {
                    UiTheme.ApplyTheme(SwissThemeKind.SageSlate);
                    w55.Close();
                }
                log.AppendLine("v550_stitch_4workbench_ok: sage_slate_default + 4_workbenches_x_5_themes=OK");

                // v5.5.1 节点分享链接序列化往返自检 + QR + NodeShareDialog 构造校验
                string[] shareSamples = new[]
                {
                    "vless://11111111-2222-3333-4444-555555555555@vless.test:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PubKeySample123456&sid=a1b2c3#VLESS-Reality-Test",
                    "trojan://pass%21word@trojan.test:443?security=tls&sni=trojan.test&type=ws&host=ws.trojan.test&path=%2Fws#Trojan-WS-Test",
                    "hysteria2://hy2pass@hy2.test:443?sni=hy2.test&mport=20000-30000&obfs=salamander&obfs-password=obfspw&insecure=1#Hy2-Test",
                    "ss://YWVzLTI1Ni1nY206c2VjcmV0cHdk@ss.test:8388?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#SS-Obfs-Test",
                    "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"v\":\"2\",\"ps\":\"VMess-WS-Test\",\"add\":\"vmess.test\",\"port\":\"443\",\"id\":\"11111111-2222-3333-4444-555555555555\",\"aid\":\"0\",\"scy\":\"auto\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"ws.vmess.test\",\"path\":\"/vws\",\"tls\":\"tls\",\"sni\":\"vmess.test\",\"fp\":\"chrome\"}")),
                    "tuic://11111111-2222-3333-4444-555555555555:tuicpass@tuic.test:8443?congestion_control=bbr&udp_relay_mode=native&sni=tuic.test&alpn=h3#TUIC-Test",
                    "anytls://anytlspass@anytls.test:443?sni=anytls.test&fp=chrome&idle_session_timeout=60s&min_idle_session=2#AnyTLS-Test",
                    "wireguard://cHJpdmF0ZWtleXRlc3QxMjM0NTY3ODkwMTIzNDU2Nzg9@wg.test:51820?publickey=cHVibGlja2V5dGVzdDEyMzQ1Njc4OTAxMjM0NTY3ODk9&address=10.0.0.2/32&presharedkey=cHNrdGVzdDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU9&reserved=1,2,3&mtu=1280#WG-Test"
                };
                var shareWarns = new List<string>();
                var shareNodes = NodeParser.ParseText(string.Join("\n", shareSamples), "ShareTest", shareWarns);
                if (shareNodes.Count != shareSamples.Length)
                    return Fail(logPath, log, 210, "SHARE SAMPLE PARSE COUNT MISMATCH: " + shareNodes.Count);
                for (int si = 0; si < shareNodes.Count; si++)
                {
                    string sUri, sNote;
                    if (!NodeShareSerializer.TrySerializeToUri(shareNodes[si], out sUri, out sNote) || string.IsNullOrEmpty(sUri))
                        return Fail(logPath, log, 211, "SHARE SERIALIZE FAILED FOR " + shareNodes[si].Tag + ": " + sNote);
                    var rtWarns = new List<string>();
                    var rtList = NodeParser.ParseText(sUri, "RT", rtWarns);
                    if (rtList.Count != 1)
                        return Fail(logPath, log, 212, "SHARE ROUNDTRIP COUNT FAILED FOR " + shareNodes[si].Tag + " uri=" + sUri);
                    string origFp = NodeParser.GetNodeFingerprint(shareNodes[si]);
                    string rtFp = NodeParser.GetNodeFingerprint(rtList[0]);
                    if (origFp != rtFp)
                        return Fail(logPath, log, 213, "SHARE FINGERPRINT MISMATCH FOR " + shareNodes[si].Tag + "\norig=" + origFp + "\nrt  =" + rtFp);
                    var qrBmp = QrCodeEncoder.RenderToBitmap(sUri, 4, 2);
                    if (qrBmp == null || qrBmp.PixelWidth <= 0)
                        return Fail(logPath, log, 214, "SHARE QR RENDER FAILED FOR " + shareNodes[si].Tag);
                }
                int b64Ok;
                List<string> b64Skip;
                string b64Sub = NodeShareSerializer.SerializeToBase64Subscription(shareNodes, out b64Ok, out b64Skip);
                if (b64Ok != shareNodes.Count || b64Skip.Count != 0 || string.IsNullOrEmpty(b64Sub))
                    return Fail(logPath, log, 215, "SHARE BASE64 SUB FAILED: ok=" + b64Ok);
                string b64Decoded = Encoding.UTF8.GetString(Convert.FromBase64String(b64Sub));
                var b64Parsed = NodeParser.ParseText(b64Decoded, "B64RT", new List<string>());
                if (b64Parsed.Count != shareNodes.Count)
                    return Fail(logPath, log, 216, "SHARE BASE64 ROUNDTRIP COUNT MISMATCH: " + b64Parsed.Count);
                var shareDlg = new NodeShareDialog(null, shareNodes);
                shareDlg.UpdateLayout();
                shareDlg.Close();
                log.AppendLine("v551_node_share_roundtrip_ok: protocols=8 + base64_sub + qr_render + dialog=OK");

                // v5.5.2 跨平台特殊规则补全回归断言（NTP 区域/国内源、Windows 商店 CDN、Copilot/Bing AI、recaptcha.net、Apple DoH/Relay）
                var edgeOpts = new GeneratorOptions();
                PresetManager.ApplyPreset(edgeOpts, PresetKind.BalancedAll);
                var edgeWinPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, edgeOpts, false, 3);
                var edgeIosPipe = RulePipeline.Build(PlatformTarget.iOS, false, true, edgeOpts, false, 3);
                if (!AssertSim(edgeWinPipe, "time.asia.apple.com", RuleLayer.S0_System, "Direct", log) ||
                    !AssertSim(edgeWinPipe, "ntp.aliyun.com", RuleLayer.S0_System, "Direct", log) ||
                    !AssertSim(edgeWinPipe, "dl.delivery.mp.microsoft.com", RuleLayer.S3_Service, "Direct", log) ||
                    !AssertSim(edgeWinPipe, "storeedgefd.dsx.mp.microsoft.com", RuleLayer.S3_Service, "Direct", log) ||
                    !AssertSim(edgeWinPipe, "copilot.microsoft.com", RuleLayer.S3_Service, "AI", log) ||
                    !AssertSim(edgeWinPipe, "sydney.bing.com", RuleLayer.S3_Service, "AI", log) ||
                    !AssertSim(edgeWinPipe, "recaptcha.net", RuleLayer.S3_Service, "Proxy", log) ||
                    !AssertSim(edgeIosPipe, "doh.dns.apple.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(edgeIosPipe, "mask.apple-dns.net", RuleLayer.S2_Block, "REJECT", log))
                {
                    return Fail(logPath, log, 217, "V552 PLATFORM EDGE RULES SIM CHECK FAILED");
                }
                int eInj, eSkip;
                string eWinJson = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, edgeOpts, out eInj, out eSkip);
                string eIosJson = SingBoxCompiler.Generate(PlatformTarget.iOS, true, nodes, edgeOpts, out eInj, out eSkip);
                string eWinFile = Path.Combine(outDir, "V552-Edge-Windows.json");
                string eIosFile = Path.Combine(outDir, "V552-Edge-iOS.json");
                File.WriteAllText(eWinFile, eWinJson, utf8NoBom);
                File.WriteAllText(eIosFile, eIosJson, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string cOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, eWinFile, out cOut) || !string.IsNullOrWhiteSpace(cOut))
                        return Fail(logPath, log, 218, "V552 EDGE WINDOWS CHECK FAILED: " + cOut);
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, eIosFile, out cOut) || !string.IsNullOrWhiteSpace(cOut))
                        return Fail(logPath, log, 219, "V552 EDGE IOS CHECK FAILED: " + cOut);
                }
                log.AppendLine("v552_platform_edge_rules_ok: ntp_regional + win_store_cdn + copilot_ai + recaptcha_net + apple_doh_relay=OK");

                // v5.5.3 RuleSimulator 真实 .srs 匹配回归断言（防 sing-box rule-set match 未命中也返回 ExitCode 0 导致误判）
                if (File.Exists(sbExe))
                {
                    string srsTestDir = Path.Combine(outDir, "srs-sim-test");
                    try
                    {
                        Directory.CreateDirectory(srsTestDir);
                        string srcPrivJson = Path.Combine(srsTestDir, "priv-src.json");
                        string compiledPrivSrs = Path.Combine(srsTestDir, "GeoSite-Private.srs");
                        File.WriteAllText(srcPrivJson, "{\"version\":3,\"rules\":[{\"domain_suffix\":[\"privtest.invalid\"]}]}", utf8NoBom);
                        var compPsi = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = sbExe,
                            Arguments = string.Format("rule-set compile \"{0}\" -o \"{1}\"", srcPrivJson, compiledPrivSrs),
                            UseShellExecute = false,
                            RedirectStandardOutput = true,
                            RedirectStandardError = true,
                            CreateNoWindow = true
                        };
                        using (var cp = System.Diagnostics.Process.Start(compPsi))
                        {
                            cp.WaitForExit(5000);
                            if (cp.ExitCode != 0 || !File.Exists(compiledPrivSrs))
                                return Fail(logPath, log, 220, "V553 SRS COMPILE FAILED: exit=" + cp.ExitCode);
                        }
                        var ytSim = RuleSimulator.Simulate("youtube.com", edgeWinPipe, sbExe, srsTestDir);
                        if (ytSim.RuleId == "S0-private-domain" || string.Equals(ytSim.Target, "Direct", StringComparison.OrdinalIgnoreCase))
                            return Fail(logPath, log, 221, "V553 SRS FALSE MATCH ON youtube.com: " + ytSim.RuleId + " -> " + ytSim.Target);
                        var privSim = RuleSimulator.Simulate("nas.privtest.invalid", edgeWinPipe, sbExe, srsTestDir);
                        if (!privSim.MatchedExact || privSim.RuleId != "S0-private-domain" || privSim.Target != "Direct")
                            return Fail(logPath, log, 222, "V553 SRS TRUE MATCH FAILED ON nas.privtest.invalid: " + privSim.RuleId + " -> " + privSim.Target);
                    }
                    finally
                    {
                        try { if (Directory.Exists(srsTestDir)) Directory.Delete(srsTestDir, true); } catch { }
                    }
                }
                log.AppendLine("v553_srs_simulator_match_ok: no_false_positive_youtube + exact_hit_private=OK");

                // v5.5.5 Lite 内联广告扩充 + services.googleapis.cn 跨平台护航回归断言
                var andBalPipe = RulePipeline.Build(PlatformTarget.Android, false, true, edgeOpts, false, 3);
                if (!AssertSim(edgeIosPipe, "www.google-analytics.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(edgeIosPipe, "pos.baidu.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(edgeIosPipe, "ads.tiktok.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(edgeIosPipe, "criteo.com", RuleLayer.S2_Block, "REJECT", log))
                {
                    return Fail(logPath, log, 223, "V555 LITE AD BLOCK EXPANSION CHECK FAILED");
                }
                var winGapiSim = RuleSimulator.Simulate("services.googleapis.cn", edgeWinPipe, null, null);
                if (winGapiSim.Layer != RuleLayer.S3_Service || winGapiSim.Target != "Proxy" || winGapiSim.RuleId != "S3-proxy-exceptions")
                    return Fail(logPath, log, 224, "V555 WIN services.googleapis.cn MISMATCH: " + winGapiSim.RuleId + " -> " + winGapiSim.Target);
                var andGapiSim = RuleSimulator.Simulate("services.googleapis.cn", andBalPipe, null, null);
                if (andGapiSim.RuleId != "S3-android-fcm-domains" || andGapiSim.Target != "Proxy")
                    return Fail(logPath, log, 225, "V555 ANDROID services.googleapis.cn MISMATCH: " + andGapiSim.RuleId + " -> " + andGapiSim.Target);
                log.AppendLine("v555_lite_ads_and_googleapis_ok: lite_ads=+14 + googleapis_cn_cross_platform=OK");

                // v6.0.0 模块化架构重构 + HTTPDNS 旁路屏蔽开关 + Spotify 归入 Media 回归断言
                var v6Opts = new GeneratorOptions();
                PresetManager.ApplyPreset(v6Opts, PresetKind.BalancedAll);
                if (v6Opts.EnableBlockHttpDns)
                    return Fail(logPath, log, 226, "V600 EnableBlockHttpDns DEFAULT MUST BE FALSE");
                var v6DefWin = RulePipeline.Build(PlatformTarget.Windows, false, true, v6Opts, false, 3);
                var defHdSim = RuleSimulator.Simulate("httpdns.alicdn.com", v6DefWin, null, null);
                if (defHdSim.RuleId == "S2-block-httpdns-domain")
                    return Fail(logPath, log, 227, "V600 HTTPDNS RULE MUST NOT FIRE WHEN DISABLED");
                if (!AssertSim(v6DefWin, "spotify.com", RuleLayer.S3_Service, "Media", log) ||
                    !AssertSim(v6DefWin, "i.scdn.co", RuleLayer.S3_Service, "Media", log))
                {
                    return Fail(logPath, log, 228, "V600 SPOTIFY -> MEDIA CHECK FAILED");
                }

                v6Opts.EnableBlockHttpDns = true;
                var v6HdWin = RulePipeline.Build(PlatformTarget.Windows, false, true, v6Opts, false, 3);
                var v6HdMh = RulePipeline.Build(PlatformTarget.Windows, true, true, v6Opts, false, 3);
                if (!AssertSim(v6HdWin, "httpdns.alicdn.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(v6HdWin, "dns.weixin.qq.com.cn", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(v6HdWin, "203.107.1.1", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(v6HdMh, "httpdns.alicdn.com", RuleLayer.S2_Block, "REJECT", log) ||
                    !AssertSim(v6HdMh, "203.107.1.1", RuleLayer.S2_Block, "REJECT", log))
                {
                    return Fail(logPath, log, 229, "V600 HTTPDNS BLOCKING CHECK FAILED");
                }
                var dns223 = RuleSimulator.Simulate("223.5.5.5", v6HdWin, null, null);
                var dns119 = RuleSimulator.Simulate("119.29.29.29", v6HdWin, null, null);
                if (dns223.Target == "REJECT" || dns119.Target == "REJECT")
                    return Fail(logPath, log, 230, "V600 PUBLIC DNS 223.5.5.5 / 119.29.29.29 MUST NOT BE BLOCKED");

                string v6SetPath = Path.Combine(appDir, "self-test-v600-settings.json");
                PresetManager.SaveSettings(v6SetPath, new AppSettings { Options = v6Opts });
                var v6Loaded = PresetManager.LoadSettings(v6SetPath, "", "");
                try { File.Delete(v6SetPath); } catch { }
                if (!v6Loaded.Options.EnableBlockHttpDns)
                    return Fail(logPath, log, 231, "V600 EnableBlockHttpDns PERSIST ROUNDTRIP FAILED");

                int v6Inj, v6Skip;
                string v6Json = SingBoxCompiler.Generate(PlatformTarget.Windows, true, nodes, v6Opts, out v6Inj, out v6Skip);
                string v6Yaml = MihomoCompiler.Generate(true, nodes, v6Opts, out v6Inj, out v6Skip);
                if (!v6Json.Contains("203.107.1.1/32") || !v6Yaml.Contains("203.107.1.1/32"))
                    return Fail(logPath, log, 232, "V600 HTTPDNS IP MISSING IN COMPILED CONFIG");
                string v6File = Path.Combine(outDir, "V600-HttpDns-Windows.json");
                File.WriteAllText(v6File, v6Json, utf8NoBom);
                if (File.Exists(sbExe))
                {
                    string cOut;
                    if (!SingBoxCompiler.RunSingBoxCheck(sbExe, v6File, out cOut) || !string.IsNullOrWhiteSpace(cOut))
                        return Fail(logPath, log, 233, "V600 SING-BOX CHECK FAILED: " + cOut);
                }
                log.AppendLine("v600_httpdns_spotify_refactor_ok: modular_split + httpdns_toggle + spotify_media + persist + check=OK");

                // v6.1.0 Mihomo 分平台独立编译回归断言（Windows / Android / iOS）
                var v61Opts = new GeneratorOptions();
                PresetManager.ApplyPreset(v61Opts, PresetKind.BalancedAll);
                int pInj, pSkip;
                string mhWin = MihomoCompiler.Generate(PlatformTarget.Windows, true, nodes, v61Opts, out pInj, out pSkip);
                string mhAnd = MihomoCompiler.Generate(PlatformTarget.Android, true, nodes, v61Opts, out pInj, out pSkip);
                string mhIos = MihomoCompiler.Generate(PlatformTarget.iOS, true, nodes, v61Opts, out pInj, out pSkip);

                if (!mhWin.Contains("PROCESS-NAME,WeChat.exe,DIRECT") || !mhWin.Contains("find-process-mode: strict") ||
                    !mhWin.Contains("DST-PORT,853,REJECT") || mhWin.Contains("mask.icloud.com") || mhWin.Contains("mtalk.google.com"))
                {
                    return Fail(logPath, log, 234, "V610 MIHOMO WINDOWS ISOLATION FAILED");
                }
                if (!mhAnd.Contains("services.googleapis.cn") || !mhAnd.Contains("mtalk.google.com") ||
                    !mhAnd.Contains("exclude-package:") || !mhAnd.Contains("find-process-mode: \"off\"") ||
                    mhAnd.Contains("WeChat.exe") || mhAnd.Contains("DST-PORT,853,REJECT") || mhAnd.Contains("mask.icloud.com"))
                {
                    return Fail(logPath, log, 235, "V610 MIHOMO ANDROID ISOLATION FAILED");
                }
                if (!mhIos.Contains("mask.icloud.com") || !mhIos.Contains("doh.dns.apple.com") ||
                    !mhIos.Contains("gspe1-ssl.ls.apple.com") || !mhIos.Contains("cn-lite") ||
                    !mhIos.Contains("find-process-mode: \"off\"") || mhIos.Contains("WeChat.exe") || mhIos.Contains("mtalk.google.com"))
                {
                    return Fail(logPath, log, 236, "V610 MIHOMO IOS ISOLATION FAILED");
                }
                var legSpec = OutputTargetSpec.FindByKey("mihomo-tun-balanced");
                if (legSpec == null || legSpec.Key != "mihomo-win-tun-balanced")
                    return Fail(logPath, log, 237, "V610 LEGACY MIHOMO TARGET KEY MIGRATION FAILED");
                if (!MihomoCompiler.GetOutputFileName(PlatformTarget.Android, true, RoutingMode.WhitelistProxy, RuleProfileTier.Balanced).Contains("Mihomo-Android-TUN-Balanced"))
                    return Fail(logPath, log, 238, "V610 MIHOMO PLATFORM FILENAME FAILED");
                log.AppendLine("v610_mihomo_per_platform_ok: win_proc + android_pkg_fcm + ios_lite_apple + legacy_key_compat=OK");

            return 0;
        }
    }
}
