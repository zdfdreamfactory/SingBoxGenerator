using System;

namespace SingBoxMerger
{
    public enum PlatformTarget
    {
        Windows,
        Android,
        iOS
    }

    public enum RuleSetSource
    {
        MetaCubeXGitHub,
        MetaCubeXJsDelivr,
        SagerNetGitHub,
        SagerNetJsDelivr
    }

    /// <summary>
    /// 规则集档位：用档位取代散落的平台特判开关
    /// </summary>
    public enum RuleProfileTier
    {
        /// <summary>精简档（7 个核心规则集 + 内联 Top 广告拦截，iOS 默认，防 50MB OOM）</summary>
        Lite = 0,
        /// <summary>均衡档（约 15~17 个规则集，Win / Android 默认，兼顾精度与内存）</summary>
        Balanced = 1,
        /// <summary>全能档（含游戏国际/国区与 DustinWin 国内增强库，非 iOS 可用）</summary>
        Full = 2
    }

    /// <summary>
    /// IPv6 网络模式
    /// </summary>
    public enum Ipv6Mode
    {
        /// <summary>原生双栈（默认）：不添加 prefer_ipv4，直连与代理均原生双栈</summary>
        NativeDualStack = 0,
        /// <summary>本地 IPv4 优先：仅直连与 TUN 侧采用 IPv4 避开僵尸 IPv6，代理仍支持海外 IPv6</summary>
        LocalIpv4First = 1
    }

    /// <summary>
    /// 分流模式（白名单 vs 黑名单省流）
    /// </summary>
    public enum RoutingMode
    {
        /// <summary>白名单模式（默认）：国内直连，其余未知流量走 Proxy</summary>
        WhitelistProxy = 0,
        /// <summary>黑名单省流模式：海外服务与 NonCN 走代理，其余未知流量走 Direct</summary>
        BlacklistDirect = 1
    }

    /// <summary>
    /// 去广告模式（独立 3 档 + 按档位自动）
    /// </summary>
    public enum AdBlockMode
    {
        /// <summary>关闭去广告</summary>
        Off = 0,
        /// <summary>轻量内联（Top 广告 SDK，零远程内存开销）</summary>
        LiteInline = 1,
        /// <summary>全量规则集（GeoSite-Ads）</summary>
        FullRuleSet = 2,
        /// <summary>按档位自动（精简档用内联，均衡/全能档用全量库）</summary>
        AutoByTier = 3
    }

    /// <summary>
    /// DNS 上游传输协议（sing-box 1.14+ 支持 https / h3 / quic）
    /// </summary>
    public enum DnsUpstreamProtocol
    {
        Https = 0,
        Http3 = 1,
        Quic = 2
    }

    /// <summary>
    /// 内置 Web 控制面板（支持经典/社区版 Zashboard、官方原生 API、外部独立面板与自定义 ZIP URL）
    /// </summary>
    public enum ExternalUiKind
    {
        SingBoxDashboard = 0,
        Metacubexd = 1,
        YacdMeta = 2,
        Zashboard = 3,
        ZashboardFork = 4,
        ExternalApiOnly = 5,
        CustomUrl = 6,
        SingDeck = 7
    }

    /// <summary>
    /// 一键预设方案
    /// </summary>
    public enum PresetKind
    {
        MinimalSafe = 0,
        BalancedAll = 1,
        GeekFine = 2,
        Custom = 3
    }

    public class GeneratorOptions
    {
        public PresetKind Preset { get; set; }
        public RuleProfileTier DefaultProfile { get; set; }
        public RuleProfileTier IosProfile { get; set; }
        public Ipv6Mode Ipv6 { get; set; }
        public RoutingMode Routing { get; set; }
        public AdBlockMode AdBlock { get; set; }

        public RuleSetSource RuleSource { get; set; }
        public string MirrorPrefix { get; set; }
        public string DomesticDns { get; set; }
        public string ForeignDns { get; set; }

        public string CustomAndroidExcludePackages { get; set; }
        public string CustomDirectDomains { get; set; }
        public string CustomProxyDomains { get; set; }
        public string CustomBlockDomains { get; set; }
        public RuleOverrideSet Overrides { get; set; }

        // 分流与服务模块（EnableAdBlock 为兼容旧代码别名）
        public bool EnableAdBlock
        {
            get { return AdBlock != AdBlockMode.Off; }
            set { AdBlock = value ? AdBlockMode.AutoByTier : AdBlockMode.Off; }
        }
        public bool EnableExtraCnDirectRuleSet { get; set; }
        public bool EnableAntiQuicAndDot { get; set; }
        public bool EnableAiGroup { get; set; }
        public bool ExcludeHkForAiAndFinance { get; set; }
        public bool EnableFinanceGroup { get; set; }
        public bool EnableMediaAndTelegram { get; set; }
        public bool EnableGameAndSteam { get; set; }
        public bool EnableSpeedtestGroup { get; set; }

        // 平台与网络增强
        public bool EnableWindowsEnhancements { get; set; }
        public bool EnableWinSystemProxyForNoTun { get; set; }
        public bool EnableAndroidEnhancements { get; set; }
        public bool EnableIosEnhancements { get; set; }
        public bool SkipNaiveOnWindows { get; set; }
        public bool EnableRegionGroups { get; set; }
        public bool EnableFakeIp { get; set; }
        public bool AllowLan { get; set; }
        public int MixedPort { get; set; }
        public int ClashApiPort { get; set; }
        public string ClashApiSecret { get; set; }
        public bool StripTemplateNodes { get; set; }
        /// <summary>v5.0 单节点拓扑自动折叠（仅有 1 个有效节点时自动省去多余策略组与细分海外规则集）</summary>
        public bool AutoFoldSingleNode { get; set; }
        /// <summary>v5.0 企业办公 / 公司 VPN 兼容（TUN 额外排除 10.0.0.0/8）</summary>
        public bool EnableEnterpriseVpnBypass { get; set; }

        // v5.1 sing-box 1.14+ 高级特性
        public DnsUpstreamProtocol DnsProtocol { get; set; }
        public string DnsClientSubnet { get; set; }
        public string CustomHosts { get; set; }
        public string TrustedWifiSsids { get; set; }
        public bool EnableExternalUi { get; set; }
        public ExternalUiKind ExternalUi { get; set; }
        public string CustomExternalUiUrl { get; set; }
        public bool UseDropForAds { get; set; }
        public bool EnableTlsFragment { get; set; }
        public bool EnableTcpFastOpen { get; set; }
        public bool EnableTcpMultiPath { get; set; }
        public bool EnableMultiplex { get; set; }
        public bool EnableTailscaleEndpoint { get; set; }
        public string TailscaleAuthKey { get; set; }
        public string TailscaleHostname { get; set; }
        /// <summary>v5.2 全局 STUN 强制直连（含海外 WebRTC，可能暴露真实国内公网 IP；关闭即按国内外自动分流，推荐关闭）</summary>
        public bool EnableStunDirect { get; set; }
        /// <summary>v5.2.6 TUN 内核级绕过国内 IP 段（route_exclude_address_set: ["GeoIP-CN"]，仅 Win/Android RealIP 生效）</summary>
        public bool EnableTunExcludeCnIp { get; set; }
        /// <summary>v6.0 屏蔽国内 App HTTPDNS 旁路（迫使 App 回退系统 DNS，默认关闭）</summary>
        public bool EnableBlockHttpDns { get; set; }

        public static string GenerateDefaultSecret()
        {
            return Guid.NewGuid().ToString("N").Substring(0, 16);
        }

        /// <summary>
        /// 兼容旧版代码的别名属性（映射到 IosProfile == Lite）
        /// </summary>
        public bool EnableIosLightMemory
        {
            get { return IosProfile == RuleProfileTier.Lite; }
            set { IosProfile = value ? RuleProfileTier.Lite : DefaultProfile; }
        }

        public GeneratorOptions()
        {
            Preset = PresetKind.BalancedAll;
            DefaultProfile = RuleProfileTier.Balanced;
            IosProfile = RuleProfileTier.Lite;
            Ipv6 = Ipv6Mode.LocalIpv4First;
            Routing = RoutingMode.WhitelistProxy;
            AdBlock = AdBlockMode.AutoByTier;

            RuleSource = RuleSetSource.MetaCubeXGitHub;
            MirrorPrefix = "";
            DomesticDns = "223.5.5.5";
            ForeignDns = "1.1.1.1";

            CustomAndroidExcludePackages = "";
            CustomDirectDomains = "";
            CustomProxyDomains = "";
            CustomBlockDomains = "";
            Overrides = new RuleOverrideSet();

            EnableExtraCnDirectRuleSet = false;
            EnableAntiQuicAndDot = true;
            EnableAiGroup = true;
            ExcludeHkForAiAndFinance = true;
            EnableFinanceGroup = true;
            EnableMediaAndTelegram = true;
            EnableGameAndSteam = false;
            EnableSpeedtestGroup = false;

            EnableWindowsEnhancements = true;
            EnableWinSystemProxyForNoTun = true;
            EnableAndroidEnhancements = true;
            EnableIosEnhancements = true;
            SkipNaiveOnWindows = true;
            EnableRegionGroups = true;
            EnableFakeIp = false;
            AllowLan = false;
            MixedPort = 7890;
            ClashApiPort = 9090;
            ClashApiSecret = GenerateDefaultSecret();
            StripTemplateNodes = true;
            AutoFoldSingleNode = true;
            EnableEnterpriseVpnBypass = false;

            DnsProtocol = DnsUpstreamProtocol.Https;
            DnsClientSubnet = "";
            CustomHosts = "";
            TrustedWifiSsids = "";
            EnableExternalUi = true;
            ExternalUi = ExternalUiKind.Zashboard;
            CustomExternalUiUrl = "";
            UseDropForAds = false;
            EnableTlsFragment = false;
            EnableTcpFastOpen = false;
            EnableTcpMultiPath = false;
            EnableMultiplex = false;
            EnableTailscaleEndpoint = false;
            TailscaleAuthKey = "";
            TailscaleHostname = "sing-box";
            EnableStunDirect = false;
            EnableTunExcludeCnIp = false;
            EnableBlockHttpDns = false;
        }

        /// <summary>
        /// 计算当前目标平台实际生效的规则档位
        /// </summary>
        public RuleProfileTier GetEffectiveProfile(PlatformTarget platform, bool isMihomo)
        {
            if (isMihomo) return DefaultProfile;
            if (platform == PlatformTarget.iOS) return IosProfile;
            return DefaultProfile;
        }

        public GeneratorOptions Clone()
        {
            var copy = (GeneratorOptions)MemberwiseClone();
            copy.Overrides = Overrides != null ? Overrides.Clone() : new RuleOverrideSet();
            return copy;
        }
    }
}
