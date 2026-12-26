using System;
using System.Collections.Generic;
using System.Linq;

namespace SingBoxMerger
{
    public class CompiledPipeline
    {
        public PlatformTarget Platform { get; set; }
        public bool IsMihomo { get; set; }
        public bool EnableTun { get; set; }
        public bool UseFakeIp { get; set; }
        public bool SingleNodeFolded { get; set; }
        public RuleProfileTier EffectiveTier { get; set; }
        public string FinalTarget { get; set; }
        public List<RuleSpec> Rules { get; set; }
        public List<RuleSetDef> RequiredRuleSets { get; set; }
        public HashSet<string> ReferencedTargets { get; set; }
        public Dictionary<RuleLayer, int> LayerRuleCounts { get; set; }

        public CompiledPipeline()
        {
            FinalTarget = "Proxy";
            Rules = new List<RuleSpec>();
            RequiredRuleSets = new List<RuleSetDef>();
            ReferencedTargets = new HashSet<string>(StringComparer.Ordinal);
            LayerRuleCounts = new Dictionary<RuleLayer, int>();
        }
    }

    /// <summary>
    /// v5.0 单一真相源（Single Source of Truth）：
    /// 5 层正交声明式流水线（S0 系统底盘 -> S1 用户主权 -> S2 自洽拦截 -> S3 精细业务 -> S4 地域兜底 -> Final），
    /// 支持单节点自动折叠、iOS/Lite 34KB cn-lite 与 4 条顺序铁律断言。
    /// </summary>
    public static partial class RulePipeline
    {
        public static CompiledPipeline Build(PlatformTarget platform, bool isMihomo, bool enableTun, GeneratorOptions opts)
        {
            return Build(platform, isMihomo, enableTun, opts, false, -1);
        }

        public static CompiledPipeline Build(PlatformTarget platform, bool isMihomo, bool enableTun, GeneratorOptions opts, bool includeDisabledForUi)
        {
            return Build(platform, isMihomo, enableTun, opts, includeDisabledForUi, -1);
        }

        public static CompiledPipeline BuildBaseline(PlatformTarget platform, bool isMihomo, bool enableTun, GeneratorOptions opts)
        {
            return BuildBaseline(platform, isMihomo, enableTun, opts, -1);
        }

        public static CompiledPipeline BuildBaseline(PlatformTarget platform, bool isMihomo, bool enableTun, GeneratorOptions opts, int effectiveNodeCount)
        {
            var baseOpts = opts != null ? opts.Clone() : new GeneratorOptions();
            baseOpts.Overrides = new RuleOverrideSet();
            return Build(platform, isMihomo, enableTun, baseOpts, true, effectiveNodeCount);
        }

        public static CompiledPipeline Build(
            PlatformTarget platform,
            bool isMihomo,
            bool enableTun,
            GeneratorOptions opts,
            bool includeDisabledForUi,
            int effectiveNodeCount)
        {
            if (opts == null) opts = new GeneratorOptions();
            RuleProfileTier tier = opts.GetEffectiveProfile(platform, isMihomo);
            bool useFakeIp = enableTun && opts.EnableFakeIp;
            bool isSagerNetOfficial = !isMihomo && RuleCatalog.IsSagerNetOfficial(opts.RuleSource);
            bool singleNodeFold = opts.AutoFoldSingleNode && effectiveNodeCount == 1;

            bool useRemoteAds;
            bool useLiteAds;
            switch (opts.AdBlock)
            {
                case AdBlockMode.Off:
                    useRemoteAds = false;
                    useLiteAds = false;
                    break;
                case AdBlockMode.LiteInline:
                    useRemoteAds = false;
                    useLiteAds = true;
                    break;
                case AdBlockMode.FullRuleSet:
                    useRemoteAds = true;
                    useLiteAds = false;
                    break;
                case AdBlockMode.AutoByTier:
                default:
                    useRemoteAds = tier >= RuleProfileTier.Balanced;
                    useLiteAds = tier == RuleProfileTier.Lite;
                    break;
            }

            bool useMediaAndTg = opts.EnableMediaAndTelegram && tier >= RuleProfileTier.Balanced;
            bool useGameAndSteam = opts.EnableGameAndSteam && tier >= RuleProfileTier.Full;
            bool useExtraCnDirect = opts.EnableExtraCnDirectRuleSet && tier >= RuleProfileTier.Full && platform != PlatformTarget.iOS;
            bool isBlacklist = opts.Routing == RoutingMode.BlacklistDirect;
            string finalTarget = isBlacklist ? "Direct" : "Proxy";
            // 单节点折叠 + 白名单 + 非 FakeIP 时无需加载庞大的 GeoSite-NonCN（直接走 Final=Proxy）
            bool useNonCn = isBlacklist || (tier >= RuleProfileTier.Balanced && (!singleNodeFold || useFakeIp));

            var customDirect = RuleCatalog.ParseDomainList(opts.CustomDirectDomains);
            var customProxy = RuleCatalog.ParseDomainList(opts.CustomProxyDomains);
            var customBlock = RuleCatalog.ParseDomainList(opts.CustomBlockDomains);

            var rules = new List<RuleSpec>();

            // ==================== S0 系统底盘（预处理 / 私有网段 / 本地 DNS / 模式开关） ====================
            if (!isMihomo)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S0-sniff",
                    Layer = RuleLayer.S0_System,
                    Summary = "协议嗅探 (Sniff)",
                    Scope = RuleScope.AllSingBox,
                    Action = RuleAction.Sniff,
                    DnsPolicy = DnsPolicy.Skip
                });
                rules.Add(new RuleSpec
                {
                    Id = "S0-hijack-dns",
                    Layer = RuleLayer.S0_System,
                    Summary = "劫持 53 端口 DNS 请求",
                    Scope = RuleScope.AllSingBox,
                    Action = RuleAction.HijackDns,
                    DnsPolicy = DnsPolicy.Skip
                });
            }

            rules.Add(new RuleSpec
            {
                Id = "S0-private-ip",
                Layer = RuleLayer.S0_System,
                Summary = "局域网私有 IP 与 CGNAT (100.64.0.0/10) 直连",
                Action = RuleAction.Route,
                Target = "Direct",
                IpIsPrivate = true,
                IpCidrs = new List<string> { "100.64.0.0/10" },
                IsIpRule = true,
                MihomoNoResolve = true,
                DnsPolicy = DnsPolicy.Skip
            });
            rules.Add(new RuleSpec
            {
                Id = "S0-ntp",
                Layer = RuleLayer.S0_System,
                Summary = "NTP 时间同步 (123 端口) 直连",
                Action = RuleAction.Route,
                Target = "Direct",
                Ports = new List<int> { 123 },
                DnsPolicy = DnsPolicy.Skip
            });
            rules.Add(new RuleSpec
            {
                Id = "S0-private-local-inline",
                Layer = RuleLayer.S0_System,
                Summary = "冷启动内联局域网域名 (.local / .lan / .arpa) 走本地 DNS 直连",
                InlineSetTag = "Inline-Local-Private",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.LocalPrivateDomainSuffixes),
                RequiresMixedLocalResolve = true,
                DnsPolicy = DnsPolicy.LocalNoCache
            });
            rules.Add(new RuleSpec
            {
                Id = "S0-private-domain",
                Layer = RuleLayer.S0_System,
                Summary = "局域网私有域名 (GeoSite-Private) 走本地 DNS 直连",
                Action = RuleAction.Route,
                Target = "Direct",
                RuleSets = new List<string> { "GeoSite-Private" },
                RequiresMixedLocalResolve = true,
                DnsPolicy = DnsPolicy.LocalNoCache
            });
            rules.Add(new RuleSpec
            {
                Id = "S0-ntp-domains",
                Layer = RuleLayer.S0_System,
                Summary = "常见 NTP 域名走本地 DNS 直连（避免时间偏移导致 DoH TLS 死锁）",
                InlineSetTag = "Inline-NTP",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.NtpDomainSuffixes),
                RequiresMixedLocalResolve = true,
                DnsPolicy = DnsPolicy.LocalNoCache
            });
            rules.Add(new RuleSpec
            {
                Id = "S0-captive-portal",
                Layer = RuleLayer.S0_System,
                Summary = "Wi-Fi 联网认证与 Captive Portal 走本地 DNS 直连",
                InlineSetTag = "Inline-Captive",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.CaptivePortalSuffixes),
                RequiresMixedLocalResolve = true,
                DnsPolicy = DnsPolicy.LocalNoCache
            });

            if (!isMihomo)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S0-mode-direct",
                    Layer = RuleLayer.S0_System,
                    Summary = "Clash 直连模式开关 (clash_mode: direct)",
                    Scope = RuleScope.AllSingBox,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    ClashMode = "direct",
                    DnsPolicy = DnsPolicy.Auto
                });
                rules.Add(new RuleSpec
                {
                    Id = "S0-mode-global",
                    Layer = RuleLayer.S0_System,
                    Summary = "Clash 全局模式开关 (clash_mode: global)",
                    Scope = RuleScope.AllSingBox,
                    Action = RuleAction.Route,
                    Target = "Proxy",
                    ClashMode = "global",
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            // ==================== S1 用户主权（规则模式下永远最高，可覆盖广告拦截与一切业务规则） ====================
            if (customDirect.Count > 0)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S1-user-direct",
                    Layer = RuleLayer.S1_User,
                    Summary = string.Format("用户自定义直连域名 ({0} 条)", customDirect.Count),
                    InlineSetTag = "Inline-User-Direct",
                    Action = RuleAction.Route,
                    Target = "Direct",
                    DomainSuffixes = customDirect,
                    DnsPolicy = DnsPolicy.Auto
                });
            }
            if (customProxy.Count > 0)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S1-user-proxy",
                    Layer = RuleLayer.S1_User,
                    Summary = string.Format("用户自定义代理域名 ({0} 条)", customProxy.Count),
                    InlineSetTag = "Inline-User-Proxy",
                    Action = RuleAction.Route,
                    Target = "Proxy",
                    DomainSuffixes = customProxy,
                    DnsPolicy = DnsPolicy.Auto
                });
            }
            if (customBlock.Count > 0)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S1-user-block",
                    Layer = RuleLayer.S1_User,
                    Summary = string.Format("用户自定义拦截域名 ({0} 条)", customBlock.Count),
                    InlineSetTag = "Inline-User-Block",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    DomainSuffixes = customBlock,
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            // ==================== S2 自洽拦截（DoT / Private Relay / QUIC 降级 / 广告拦截内置 logical invert 白名单） ====================
            if (opts.EnableAntiQuicAndDot && platform != PlatformTarget.Android)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-dot-853",
                    Layer = RuleLayer.S2_Block,
                    Summary = "封锁 DoT (853 端口) 防绕过分流 DNS",
                    Scope = RuleScope.Windows | RuleScope.iOS | RuleScope.Mihomo,
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    Ports = new List<int> { 853 },
                    DnsPolicy = DnsPolicy.Skip
                });
            }

            if (opts.EnableIosEnhancements && platform == PlatformTarget.iOS)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-icloud-relay",
                    Layer = RuleLayer.S2_Block,
                    Summary = "屏蔽 iCloud 专用代理与 Apple DoH 旁路 (mask*.icloud.com / doh.dns.apple.com → NXDOMAIN)",
                    InlineSetTag = "Inline-iCloud-Relay",
                    Scope = RuleScope.iOS | RuleScope.Mihomo,
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    Domains = new List<string>(RuleCatalog.IosPrivateRelayDomains),
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            if (opts.EnableBlockHttpDns)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-httpdns-domain",
                    Layer = RuleLayer.S2_Block,
                    Summary = "屏蔽国内 App HTTPDNS 域名旁路（回退系统 DNS，提升去广告与分流）",
                    InlineSetTag = "Inline-HTTPDNS-Domain",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    DomainSuffixes = new List<string>(RuleCatalog.HttpDnsSuffixes),
                    DnsPolicy = DnsPolicy.Auto
                });
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-httpdns-ip",
                    Layer = RuleLayer.S2_Block,
                    Summary = "屏蔽国内 App HTTPDNS 专用 IP（不影响 223.5.5.5/119.29.29.29）",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    IpCidrs = new List<string>(RuleCatalog.HttpDnsIps),
                    IsIpRule = true,
                    MihomoNoResolve = true,
                    DnsPolicy = DnsPolicy.Skip
                });
            }

            // QUIC 降级置于去广告及其前置白名单之前，确保 s.youtube.com 等保护域名同样触发 UDP/443 降级
            if (opts.EnableAntiQuicAndDot)
            {
                bool attachYtSet = !singleNodeFold && useMediaAndTg;
                var quicRuleSets = new List<string>();
                if (attachYtSet) quicRuleSets.Add("GeoSite-YouTube");
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-quic",
                    Layer = RuleLayer.S2_Block,
                    Summary = "YouTube / Google QUIC 降级为 TCP 防断流",
                    InlineSetTag = "Inline-Quic-Downgrade",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    Protocol = "quic",
                    IsQuicReject = true,
                    RuleSets = quicRuleSets,
                    DomainSuffixes = new List<string>(attachYtSet ? RuleCatalog.QuicGoogleOnlySuffixes : RuleCatalog.QuicDowngradeSuffixes),
                    DnsPolicy = DnsPolicy.Skip
                });
            }

            if (useRemoteAds)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-ads-remote",
                    Layer = RuleLayer.S2_Block,
                    Summary = "去广告拦截 (GeoSite-Ads + 逻辑取反防误杀白名单 → NXDOMAIN / REJECT)",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    RuleSets = new List<string> { "GeoSite-Ads" },
                    ExcludeDomainSuffixes = RuleCatalog.GetAllAdAllowlistSuffixes(),
                    DnsPolicy = DnsPolicy.Auto
                });
            }
            else if (useLiteAds)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S2-block-ads-lite",
                    Layer = RuleLayer.S2_Block,
                    Summary = "精简档零内存内联广告拦截（内置防误杀白名单）",
                    InlineSetTag = "Inline-Lite-Ads",
                    Action = RuleAction.Reject,
                    Target = "REJECT",
                    DomainSuffixes = new List<string>(RuleCatalog.LiteAdSuffixes),
                    ExcludeDomainSuffixes = RuleCatalog.GetAllAdAllowlistSuffixes(),
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            // ==================== S3 精细业务（平台特例 -> 国区大流量例外 -> 海外核心组 -> 厂商国区 -> 游戏 -> 测速） ====================

            // 3.1 平台特例（按 platform 严格隔离，sing-box 与 Mihomo 共享同一套分平台规则）
            if (opts.EnableWindowsEnhancements && platform == PlatformTarget.Windows)
            {
                if (!isMihomo)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-win-bittorrent",
                        Layer = RuleLayer.S3_Service,
                        Summary = "BitTorrent 协议直连防封",
                        Scope = RuleScope.Windows,
                        Action = RuleAction.Route,
                        Target = "Direct",
                        Protocol = "bittorrent",
                        DnsPolicy = DnsPolicy.Skip
                    });
                }
                rules.Add(new RuleSpec
                {
                    Id = "S3-win-processes",
                    Layer = RuleLayer.S3_Service,
                    Summary = "Windows BT/PT 下载器与国内网盘进程直连",
                    InlineSetTag = "Inline-Win-BT",
                    Scope = RuleScope.Windows,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    ProcessNames = new List<string>(RuleCatalog.WindowsDirectProcesses),
                    DnsPolicy = DnsPolicy.Auto
                });
                rules.Add(new RuleSpec
                {
                    Id = "S3-win-cn-apps",
                    Layer = RuleLayer.S3_Service,
                    Summary = "Windows 国内常用软件进程直连（微信/QQ/阿里/字节/B站/WPS/网易/小红书/Kimi等）",
                    InlineSetTag = "Inline-Win-CnApps",
                    Scope = RuleScope.Windows,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    ProcessNames = new List<string>(RuleCatalog.WindowsCnAppProcesses),
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            if (opts.EnableIosEnhancements && platform == PlatformTarget.iOS)
            {
                if (opts.EnableAiGroup || singleNodeFold)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-ios-apple-ai-geo",
                        Layer = RuleLayer.S3_Service,
                        Summary = singleNodeFold
                            ? "Apple Intelligence 归属地检测 (gspe1-ssl.ls.apple.com) → Proxy"
                            : "Apple Intelligence 归属地检测 (gspe1-ssl.ls.apple.com) → AI",
                        InlineSetTag = "Inline-iOS-Apple-AI-Geo",
                        Scope = RuleScope.iOS | RuleScope.Mihomo,
                        Action = RuleAction.Route,
                        Target = (singleNodeFold || !opts.EnableAiGroup) ? "Proxy" : "AI",
                        Domains = new List<string>(RuleCatalog.IosAppleIntelligenceGeoDomains),
                        DnsPolicy = DnsPolicy.Auto
                    });
                }
                rules.Add(new RuleSpec
                {
                    Id = "S3-ios-apple-push-loc",
                    Layer = RuleLayer.S3_Service,
                    Summary = "苹果推送与定位 (push.apple.com / ls.apple.com) 直连",
                    InlineSetTag = "Inline-iOS-Apple-Direct",
                    Scope = RuleScope.iOS | RuleScope.Mihomo,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    DomainSuffixes = new List<string>(RuleCatalog.IosAppleDirectSuffixes),
                    DnsPolicy = DnsPolicy.Auto
                });
                if (!isMihomo)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-ios-apns-ip",
                        Layer = RuleLayer.S3_Service,
                        Summary = "iOS APNs 推送端口 (17.0.0.0/8: 5223/2197) 直连",
                        Scope = RuleScope.iOS,
                        Action = RuleAction.Route,
                        Target = "Direct",
                        IpCidrs = new List<string>(RuleCatalog.IosApnsCidrs),
                        Ports = new List<int>(RuleCatalog.IosApnsPorts),
                        IsIpRule = true,
                        DnsPolicy = DnsPolicy.Skip
                    });
                }
            }

            if (opts.EnableAndroidEnhancements && platform == PlatformTarget.Android)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S3-android-fcm-domains",
                    Layer = RuleLayer.S3_Service,
                    Summary = "Android Google Play / FCM / A-GPS / 联网检测（强制 RealIP）",
                    InlineSetTag = "Inline-Android-Play-FCM",
                    Scope = RuleScope.Android | RuleScope.Mihomo,
                    Action = RuleAction.Route,
                    Target = "Proxy",
                    Domains = new List<string>(RuleCatalog.AndroidGoogleRealIpDomains),
                    DnsPolicy = DnsPolicy.ProxyForceRealIp
                });
                rules.Add(new RuleSpec
                {
                    Id = "S3-android-xtra",
                    Layer = RuleLayer.S3_Service,
                    Summary = "高通 XTRA 星历定位 (izatcloud/xtracloud 强制 RealIP)",
                    InlineSetTag = "Inline-Android-XTRA",
                    Scope = RuleScope.Android | RuleScope.Mihomo,
                    Action = RuleAction.Route,
                    Target = "Proxy",
                    DomainSuffixes = new List<string>(RuleCatalog.AndroidXtraSuffixes),
                    DnsPolicy = DnsPolicy.ProxyForceRealIp
                });
                if (!isMihomo)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-android-fcm-ports",
                        Layer = RuleLayer.S3_Service,
                        Summary = "Android FCM 长连接端口 (TCP 5228-5230) → Proxy",
                        Scope = RuleScope.Android,
                        Action = RuleAction.Route,
                        Target = "Proxy",
                        Network = "tcp",
                        Ports = new List<int>(RuleCatalog.AndroidFcmPorts),
                        DnsPolicy = DnsPolicy.Skip
                    });
                }
            }

            // 3.2 高频国内与防误杀关键直连（拆为 Guard-Direct 与 CN-Exceptions，供 S2 去广告 invert: true 零重复复用）
            if (opts.EnableStunDirect && !isMihomo)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S3-stun-direct",
                    Layer = RuleLayer.S3_Service,
                    Summary = "全局 STUN 强制直连（含海外 WebRTC；关闭即按国内外自动分流，仅 sing-box）",
                    Scope = RuleScope.AllSingBox,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    Protocol = "stun",
                    DnsPolicy = DnsPolicy.Skip
                });
            }
            rules.Add(new RuleSpec
            {
                Id = "S3-guard-direct",
                Layer = RuleLayer.S3_Service,
                Summary = "国内关键业务防误杀直连（定位/微信/支付宝/银联/12306/运营商/创作者后台）",
                InlineSetTag = "Inline-Guard-Direct",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.GuardDirectSuffixes),
                DnsPolicy = DnsPolicy.Auto
            });
            rules.Add(new RuleSpec
            {
                Id = "S3-cn-exceptions",
                Layer = RuleLayer.S3_Service,
                Summary = "国区大流量与国产 AI 例外直连（国产 AI / 阿里卖家 / 抖快B站 / Apple Music / 微软商店 CDN）",
                InlineSetTag = "Inline-CN-Exceptions",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.ServiceCnExceptions),
                DnsPolicy = DnsPolicy.Auto
            });

            // 3.3 海外登录 / reCAPTCHA.cn 例外（覆盖 .cn 直连，保持与主站一致）
            rules.Add(new RuleSpec
            {
                Id = "S3-proxy-exceptions",
                Layer = RuleLayer.S3_Service,
                Summary = "海外登录 / Firebase / 人机验证 (reCAPTCHA / Turnstile / hCaptcha) → Proxy",
                InlineSetTag = "Inline-Proxy-Exceptions",
                Action = RuleAction.Route,
                Target = "Proxy",
                DomainSuffixes = new List<string>(RuleCatalog.GuardProxySuffixes),
                DnsPolicy = DnsPolicy.Auto
            });

            // 3.4 多节点海外核心服务组（单节点模式下自动折叠跳过，直接走 Final=Proxy / NonCN，省掉 6+ 个远程规则集）
            if (!singleNodeFold)
            {
                if (opts.EnableAiGroup)
                {
                    var aiSets = new List<string> { "GeoSite-AI" };
                    if (platform == PlatformTarget.iOS && opts.EnableIosEnhancements)
                        aiSets.Add("GeoSite-Apple-Intelligence");

                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-ai-set",
                        Layer = RuleLayer.S3_Service,
                        Summary = "海外 AI 服务规则集 (GeoSite-AI) → AI",
                        Action = RuleAction.Route,
                        Target = "AI",
                        RuleSets = aiSets,
                        DnsPolicy = DnsPolicy.Auto
                    });
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-ai-inline",
                        Layer = RuleLayer.S3_Service,
                        Summary = "AI / AI 编程与人机验证内联域名 (ChatGPT / Claude / Gemini / Copilot / FunCaptcha 等) → AI",
                        InlineSetTag = "Inline-AI",
                        Action = RuleAction.Route,
                        Target = "AI",
                        DomainSuffixes = new List<string>(RuleCatalog.ServiceAiSuffixes),
                        DnsPolicy = DnsPolicy.Auto
                    });
                }

                if (opts.EnableFinanceGroup)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-finance",
                        Layer = RuleLayer.S3_Service,
                        Summary = "海外金融与支付 (PayPal/Stripe/Wise/券商等) → Finance",
                        InlineSetTag = "Inline-Finance",
                        Action = RuleAction.Route,
                        Target = "Finance",
                        DomainSuffixes = new List<string>(RuleCatalog.ServiceFinanceSuffixes),
                        DnsPolicy = DnsPolicy.Auto
                    });
                }

                if (useMediaAndTg)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-tg-domain",
                        Layer = RuleLayer.S3_Service,
                        Summary = "Telegram 域名 (GeoSite-Telegram) → Telegram",
                        Action = RuleAction.Route,
                        Target = "Telegram",
                        RuleSets = new List<string> { "GeoSite-Telegram" },
                        DnsPolicy = DnsPolicy.Auto
                    });
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-media",
                        Layer = RuleLayer.S3_Service,
                        Summary = "海外流媒体 (YouTube/Netflix/Disney+/TikTok) → Media",
                        Action = RuleAction.Route,
                        Target = "Media",
                        RuleSets = new List<string> { "GeoSite-YouTube", "GeoSite-Netflix", "GeoSite-Disney", "GeoSite-TikTok" },
                        DnsPolicy = DnsPolicy.Auto
                    });
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-spotify",
                        Layer = RuleLayer.S3_Service,
                        Summary = "Spotify 音乐流媒体 (spotify.com / scdn.co) → Media",
                        InlineSetTag = "Inline-Spotify",
                        Action = RuleAction.Route,
                        Target = "Media",
                        DomainSuffixes = new List<string>(RuleCatalog.ServiceSpotifySuffixes),
                        DnsPolicy = DnsPolicy.Auto
                    });
                }
            }

            // 3.5 厂商国区 CDN 与 Steam 下载直连（全档位常驻，单节点也保留以省代理流量）
            var cnSpecialSets = new List<string> { "GeoSite-Apple-CN", "GeoSite-Microsoft-CN" };
            if (!singleNodeFold && useGameAndSteam)
                cnSpecialSets.Add("GeoSite-Games-CN");

            rules.Add(new RuleSpec
            {
                Id = "S3-cn-vendor-sets",
                Layer = RuleLayer.S3_Service,
                Summary = (!singleNodeFold && useGameAndSteam)
                    ? "苹果中国 / 微软中国 / 游戏国区 (GeoSite-*-CN) 直连"
                    : "苹果中国 / 微软中国 (GeoSite-*-CN) 直连",
                Action = RuleAction.Route,
                Target = "Direct",
                RuleSets = cnSpecialSets,
                DnsPolicy = DnsPolicy.Auto
            });

            rules.Add(new RuleSpec
            {
                Id = "S3-steam-cn-cdn",
                Layer = RuleLayer.S3_Service,
                Summary = "Steam 国区下载 CDN 直连（全档位生效）",
                InlineSetTag = "Inline-Steam-CN",
                Action = RuleAction.Route,
                Target = "Direct",
                DomainSuffixes = new List<string>(RuleCatalog.ServiceSteamCnSuffixes),
                DnsPolicy = DnsPolicy.Auto
            });

            // 3.6 游戏国际区 & 测速
            if (useGameAndSteam)
            {
                if (!singleNodeFold)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S3-service-game-set",
                        Layer = RuleLayer.S3_Service,
                        Summary = "游戏国际区 (GeoSite-Games，强制 RealIP) → Game",
                        Action = RuleAction.Route,
                        Target = "Game",
                        RuleSets = new List<string> { "GeoSite-Games" },
                        DnsPolicy = DnsPolicy.ProxyForceRealIp
                    });
                }
                rules.Add(new RuleSpec
                {
                    Id = "S3-service-steam-global",
                    Layer = RuleLayer.S3_Service,
                    Summary = singleNodeFold
                        ? "Steam 国际站（强制 RealIP）→ Proxy"
                        : "Steam 国际站补充域名（强制 RealIP）→ Game",
                    InlineSetTag = "Inline-Steam-Global",
                    Action = RuleAction.Route,
                    Target = singleNodeFold ? "Proxy" : "Game",
                    DomainSuffixes = new List<string>(RuleCatalog.ServiceSteamGlobalSuffixes),
                    DnsPolicy = DnsPolicy.ProxyForceRealIp
                });
            }

            if (opts.EnableSpeedtestGroup)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S3-service-speedtest",
                    Layer = RuleLayer.S3_Service,
                    Summary = "测速服务 (Speedtest/Fast/Cloudflare) → Speedtest（强制 RealIP，避免切代理时 DNS 污染或绕路）",
                    InlineSetTag = "Inline-Speedtest",
                    Action = RuleAction.Route,
                    Target = "Speedtest",
                    DomainSuffixes = new List<string>(RuleCatalog.ServiceSpeedtestSuffixes),
                    DnsPolicy = DnsPolicy.ProxyForceRealIp
                });
            }

            // ==================== S4 地域兜底（先域名、再纯 IP、最后 GeoIP-CN） ====================
            if (!isBlacklist)
            {
                string cnTag;
                string cnSummary;
                if (tier == RuleProfileTier.Lite)
                {
                    cnTag = "GeoSite-CN-Lite";
                    cnSummary = "精简国内域名库 (DustinWin 34KB cn-lite) → Direct";
                }
                else if (useExtraCnDirect)
                {
                    cnTag = "GeoSite-CN-Extra";
                    cnSummary = "国内域名库 (DustinWin 完整 cn 替代模式) → Direct";
                }
                else
                {
                    cnTag = "GeoSite-CN";
                    cnSummary = "国内域名库 (GeoSite-CN) → Direct";
                }

                rules.Add(new RuleSpec
                {
                    Id = "S4-region-cn-domain",
                    Layer = RuleLayer.S4_Region,
                    Summary = cnSummary,
                    Action = RuleAction.Route,
                    Target = "Direct",
                    RuleSets = new List<string> { cnTag },
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            if (useNonCn)
            {
                rules.Add(new RuleSpec
                {
                    Id = "S4-region-noncn-domain",
                    Layer = RuleLayer.S4_Region,
                    Summary = "海外域名库 (GeoSite-NonCN) → Proxy",
                    Action = RuleAction.Route,
                    Target = "Proxy",
                    RuleSets = new List<string> { "GeoSite-NonCN" },
                    DnsPolicy = DnsPolicy.Auto
                });
            }

            if (!singleNodeFold && useMediaAndTg)
            {
                if (!isSagerNetOfficial)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S4-region-tg-ip",
                        Layer = RuleLayer.S4_Region,
                        Summary = "Telegram IP 段 (GeoIP-Telegram) → Telegram",
                        Action = RuleAction.Route,
                        Target = "Telegram",
                        RuleSets = new List<string> { "GeoIP-Telegram" },
                        IsIpRule = true,
                        MihomoNoResolve = true,
                        DnsPolicy = DnsPolicy.Skip
                    });
                }
                else
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S4-region-tg-ip-fallback",
                        Layer = RuleLayer.S4_Region,
                        Summary = "Telegram IP 段 (SagerNet 内联兜底) → Telegram",
                        Action = RuleAction.Route,
                        Target = "Telegram",
                        IpCidrs = new List<string>(RuleCatalog.TelegramFallbackCidrs),
                        IsIpRule = true,
                        MihomoNoResolve = true,
                        DnsPolicy = DnsPolicy.Skip
                    });
                }
            }

            if (!isBlacklist)
            {
                if (!isMihomo)
                {
                    rules.Add(new RuleSpec
                    {
                        Id = "S4-region-resolve",
                        Layer = RuleLayer.S4_Region,
                        Summary = "对未命中 GeoSite 的域名执行海外 DNS 解析后再匹配 GeoIP-CN",
                        Scope = RuleScope.AllSingBox,
                        Action = RuleAction.Resolve,
                        ResolveServer = "DNS-Proxy",
                        Inbound = (useFakeIp && useNonCn) ? null : "Mixed-In",
                        DnsPolicy = DnsPolicy.Skip
                    });
                }

                rules.Add(new RuleSpec
                {
                    Id = "S4-region-cn-ip",
                    Layer = RuleLayer.S4_Region,
                    Summary = "国内 IP 段 (GeoIP-CN) → Direct",
                    Action = RuleAction.Route,
                    Target = "Direct",
                    RuleSets = new List<string> { "GeoIP-CN" },
                    IsIpRule = true,
                    MihomoNoResolve = false,
                    DnsPolicy = DnsPolicy.Skip
                });
            }

            // 应用用户手动规则覆盖与新增规则
            if (opts.Overrides != null)
            {
                ApplyOverrides(rules, opts.Overrides, opts.RuleSource, includeDisabledForUi);
            }
            else if (!includeDisabledForUi)
            {
                rules.RemoveAll(r => r.IsDisabled);
            }

            // 统一从当前生效的 S3-guard-direct + S3-proxy-exceptions + 平台关键保护规则 + 海外保护表重算广告白名单，消除三端撕裂
            var guardDirectRule = rules.FirstOrDefault(x => x.Id == "S3-guard-direct" && !x.IsDisabled);
            var proxyExRule = rules.FirstOrDefault(x => x.Id == "S3-proxy-exceptions" && !x.IsDisabled);
            var platFcmRule = rules.FirstOrDefault(x => x.Id == "S3-android-fcm-domains" && !x.IsDisabled);
            var platXtraRule = rules.FirstOrDefault(x => x.Id == "S3-android-xtra" && !x.IsDisabled);
            var platIosAiRule = rules.FirstOrDefault(x => x.Id == "S3-ios-apple-ai-geo" && !x.IsDisabled);
            var platIosPushRule = rules.FirstOrDefault(x => x.Id == "S3-ios-apple-push-loc" && !x.IsDisabled);
            var dynamicAllow = new List<string>();
            var seenAllow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<IEnumerable<string>> addAllow = seq =>
            {
                if (seq == null) return;
                foreach (var d in seq)
                {
                    if (!string.IsNullOrEmpty(d) && seenAllow.Add(d)) dynamicAllow.Add(d);
                }
            };
            if (guardDirectRule != null) addAllow(guardDirectRule.DomainSuffixes);
            if (proxyExRule != null) addAllow(proxyExRule.DomainSuffixes);
            if (platFcmRule != null) addAllow(platFcmRule.Domains);
            if (platXtraRule != null) addAllow(platXtraRule.DomainSuffixes);
            if (platIosAiRule != null) addAllow(platIosAiRule.Domains);
            if (platIosPushRule != null) addAllow(platIosPushRule.DomainSuffixes);
            addAllow(RuleCatalog.GetOverseasAdAllowlistSuffixes());
            foreach (var r in rules)
            {
                if (r.IsDisabled || r.ExcludeDomainSuffixes == null || r.ExcludeDomainSuffixes.Count == 0) continue;
                r.ExcludeDomainSuffixes = new List<string>(dynamicAllow);
            }

            // 收集所有实际用到的远程规则集与策略组目标
            var reqSets = new List<RuleSetDef>();
            var addedSetTags = new HashSet<string>(StringComparer.Ordinal);
            var referencedTargets = new HashSet<string>(StringComparer.Ordinal);
            var layerCounts = new Dictionary<RuleLayer, int>();

            foreach (var r in rules)
            {
                if (r.IsDisabled) continue;

                int cnt;
                layerCounts.TryGetValue(r.Layer, out cnt);
                layerCounts[r.Layer] = cnt + 1;

                if (!string.IsNullOrEmpty(r.Target))
                    referencedTargets.Add(r.Target);

                foreach (var rsTag in r.RuleSets)
                {
                    if (addedSetTags.Add(rsTag))
                    {
                        RuleSetDef def;
                        if (RuleCatalog.RemoteSets.TryGetValue(rsTag, out def))
                            reqSets.Add(def);
                        else
                            throw new InvalidOperationException("Unregistered rule_set referenced in RulePipeline: " + rsTag);
                    }
                }
            }

            var pipeline = new CompiledPipeline
            {
                Platform = platform,
                IsMihomo = isMihomo,
                EnableTun = enableTun,
                UseFakeIp = useFakeIp,
                SingleNodeFolded = singleNodeFold,
                EffectiveTier = tier,
                FinalTarget = finalTarget,
                Rules = rules,
                RequiredRuleSets = reqSets,
                ReferencedTargets = referencedTargets,
                LayerRuleCounts = layerCounts
            };

            ValidateInvariants(pipeline);
            return pipeline;
        }

    }
}
