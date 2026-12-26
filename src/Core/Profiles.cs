using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SingBoxMerger
{
    public class OutputTargetSpec
    {
        public string Key { get; set; }
        public string Label { get; set; }
        public string ToolTip { get; set; }
        public PlatformTarget Platform { get; set; }
        public bool IsMihomo { get; set; }
        public bool EnableTun { get; set; }
        public RuleProfileTier Tier { get; set; }

        public static readonly OutputTargetSpec[] Catalog = new[]
        {
            // Windows
            new OutputTargetSpec { Key = "win-tun-balanced", Label = "TUN · Balanced", ToolTip = "Windows TUN 均衡档（推荐日常）", Platform = PlatformTarget.Windows, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "win-notun-balanced", Label = "NoTUN · Balanced", ToolTip = "Windows 系统代理均衡档", Platform = PlatformTarget.Windows, IsMihomo = false, EnableTun = false, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "win-tun-lite", Label = "TUN · Lite", ToolTip = "Windows TUN 精简档（34KB cn-lite）", Platform = PlatformTarget.Windows, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Lite },
            new OutputTargetSpec { Key = "win-tun-full", Label = "TUN · Full", ToolTip = "Windows TUN 全能档（含游戏/测速）", Platform = PlatformTarget.Windows, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Full },
            new OutputTargetSpec { Key = "win-notun-full", Label = "NoTUN · Full", ToolTip = "Windows 系统代理全能档", Platform = PlatformTarget.Windows, IsMihomo = false, EnableTun = false, Tier = RuleProfileTier.Full },
            // Android
            new OutputTargetSpec { Key = "android-tun-balanced", Label = "TUN · Balanced", ToolTip = "Android VPN/TUN 均衡档（推荐）", Platform = PlatformTarget.Android, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "android-tun-lite", Label = "TUN · Lite", ToolTip = "Android VPN/TUN 精简档（省内存）", Platform = PlatformTarget.Android, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Lite },
            new OutputTargetSpec { Key = "android-tun-full", Label = "TUN · Full", ToolTip = "Android VPN/TUN 全能档", Platform = PlatformTarget.Android, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Full },
            new OutputTargetSpec { Key = "android-notun-balanced", Label = "NoTUN · Balanced", ToolTip = "Android 仅本地 SOCKS5/HTTP（少数 Root/特殊场景用）", Platform = PlatformTarget.Android, IsMihomo = false, EnableTun = false, Tier = RuleProfileTier.Balanced },
            // iOS
            new OutputTargetSpec { Key = "ios-tun-lite", Label = "TUN · Lite (推荐防 OOM)", ToolTip = "iOS 推荐默认：34KB cn-lite，安全避开 50MB 内存上限", Platform = PlatformTarget.iOS, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Lite },
            new OutputTargetSpec { Key = "ios-tun-balanced", Label = "TUN · Balanced", ToolTip = "iOS 均衡档（单节点自动折叠约 32~40MB 可用；多节点慎用防 OOM）", Platform = PlatformTarget.iOS, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "ios-tun-full", Label = "TUN · Full", ToolTip = "iOS 全能档（高内存占用，仅建议测试）", Platform = PlatformTarget.iOS, IsMihomo = false, EnableTun = true, Tier = RuleProfileTier.Full },
            // Mihomo (按平台独立分流，与 sing-box 一一对应)
            new OutputTargetSpec { Key = "mihomo-win-tun-balanced", Label = "Win · TUN · Balanced", ToolTip = "Mihomo Windows TUN 均衡档（含国内软件进程直连）", Platform = PlatformTarget.Windows, IsMihomo = true, EnableTun = true, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "mihomo-win-notun-balanced", Label = "Win · NoTUN · Balanced", ToolTip = "Mihomo Windows 混合代理均衡档（YAML）", Platform = PlatformTarget.Windows, IsMihomo = true, EnableTun = false, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "mihomo-win-tun-full", Label = "Win · TUN · Full", ToolTip = "Mihomo Windows TUN 全能档（含游戏/测速）", Platform = PlatformTarget.Windows, IsMihomo = true, EnableTun = true, Tier = RuleProfileTier.Full },
            new OutputTargetSpec { Key = "mihomo-android-tun-balanced", Label = "Android · TUN · Balanced", ToolTip = "Mihomo Android TUN 均衡档（含 exclude-package / FCM RealIP）", Platform = PlatformTarget.Android, IsMihomo = true, EnableTun = true, Tier = RuleProfileTier.Balanced },
            new OutputTargetSpec { Key = "mihomo-android-tun-lite", Label = "Android · TUN · Lite", ToolTip = "Mihomo Android TUN 精简档（省内存）", Platform = PlatformTarget.Android, IsMihomo = true, EnableTun = true, Tier = RuleProfileTier.Lite },
            new OutputTargetSpec { Key = "mihomo-ios-tun-lite", Label = "iOS · TUN · Lite", ToolTip = "Mihomo iOS TUN 精简档（cn-lite 防 OOM / Apple Intelligence）", Platform = PlatformTarget.iOS, IsMihomo = true, EnableTun = true, Tier = RuleProfileTier.Lite }
        };

        public static OutputTargetSpec FindByKey(string key)
        {
            if (string.IsNullOrEmpty(key)) return null;
            // 兼容旧版未分平台的 Mihomo 目标键
            string norm = key.Trim();
            if (string.Equals(norm, "mihomo-tun-balanced", StringComparison.OrdinalIgnoreCase)) norm = "mihomo-win-tun-balanced";
            else if (string.Equals(norm, "mihomo-notun-balanced", StringComparison.OrdinalIgnoreCase)) norm = "mihomo-win-notun-balanced";
            else if (string.Equals(norm, "mihomo-tun-full", StringComparison.OrdinalIgnoreCase)) norm = "mihomo-win-tun-full";

            for (int i = 0; i < Catalog.Length; i++)
            {
                if (string.Equals(Catalog[i].Key, norm, StringComparison.OrdinalIgnoreCase))
                    return Catalog[i];
            }
            return null;
        }
    }

    public enum SwissThemeKind
    {
        SageSlate = 0,
        SwissRed = 1,
        BauhausBlue = 2,
        BraunStone = 3,
        GraphiteDark = 4
    }

    public class AppSettings
    {
        public bool GenWindows { get; set; }
        public bool GenAndroid { get; set; }
        public bool GenIos { get; set; }
        public bool GenMihomo { get; set; }
        public bool GenTun { get; set; }
        public bool GenNoTun { get; set; }
        public SwissThemeKind Theme { get; set; }
        public List<string> OutputTargets { get; set; }
        public string OutputDir { get; set; }
        public string SingBoxPath { get; set; }
        public string LastSubUrl { get; set; }
        public GeneratorOptions Options { get; set; }

        public AppSettings()
        {
            GenWindows = true;
            GenAndroid = true;
            GenIos = true;
            GenMihomo = true;
            GenTun = true;
            GenNoTun = true;
            Theme = SwissThemeKind.SageSlate;
            OutputTargets = GetRecommendedTargets();
            OutputDir = "";
            SingBoxPath = "";
            LastSubUrl = "";
            Options = new GeneratorOptions();
        }

        public static List<string> GetRecommendedTargets()
        {
            return new List<string>
            {
                "win-tun-balanced",
                "win-notun-balanced",
                "android-tun-balanced",
                "ios-tun-lite",
                "mihomo-win-tun-balanced"
            };
        }

        public static List<string> BuildLegacyTargets(AppSettings s)
        {
            var list = new List<string>();
            if (s == null) return GetRecommendedTargets();
            var o = s.Options ?? new GeneratorOptions();
            string defTier = o.DefaultProfile == RuleProfileTier.Lite ? "lite" : (o.DefaultProfile == RuleProfileTier.Full ? "full" : "balanced");
            string iosTier = o.IosProfile == RuleProfileTier.Lite ? "lite" : (o.IosProfile == RuleProfileTier.Full ? "full" : "balanced");

            Action<string> addIfValid = key =>
            {
                if (OutputTargetSpec.FindByKey(key) != null && !list.Contains(key))
                    list.Add(key);
            };

            if (s.GenWindows)
            {
                if (s.GenTun) addIfValid("win-tun-" + defTier);
                if (s.GenNoTun) addIfValid(defTier == "lite" ? "win-notun-balanced" : ("win-notun-" + defTier));
            }
            if (s.GenAndroid)
            {
                if (s.GenTun) addIfValid("android-tun-" + defTier);
                if (s.GenNoTun && !s.GenTun) addIfValid("android-notun-balanced");
            }
            if (s.GenIos && s.GenTun)
            {
                addIfValid("ios-tun-" + iosTier);
            }
            if (s.GenMihomo)
            {
                if (s.GenTun) addIfValid(defTier == "lite" ? "mihomo-win-tun-balanced" : ("mihomo-win-tun-" + defTier));
                if (s.GenNoTun) addIfValid("mihomo-win-notun-balanced");
            }
            if (list.Count == 0) return GetRecommendedTargets();
            return list;
        }
    }

    /// <summary>
    /// 3 个一键预设方案与 settings.json 向下兼容读写
    /// </summary>
    public static class PresetManager
    {
        public static void ApplyPreset(GeneratorOptions opts, PresetKind preset)
        {
            if (opts == null) return;
            opts.Preset = preset;

            switch (preset)
            {
                case PresetKind.MinimalSafe:
                    // 极简稳妥：精简档、仅核心直连+代理+AI，不开多余分组与 FakeIP
                    opts.DefaultProfile = RuleProfileTier.Lite;
                    opts.IosProfile = RuleProfileTier.Lite;
                    opts.Ipv6 = Ipv6Mode.LocalIpv4First;
                    opts.AdBlock = AdBlockMode.LiteInline;
                    opts.AutoFoldSingleNode = true;
                    opts.EnableExtraCnDirectRuleSet = false;
                    opts.EnableAntiQuicAndDot = true;
                    opts.EnableRegionGroups = false;
                    opts.EnableAiGroup = true;
                    opts.ExcludeHkForAiAndFinance = true;
                    opts.EnableFinanceGroup = false;
                    opts.EnableMediaAndTelegram = false;
                    opts.EnableGameAndSteam = false;
                    opts.EnableSpeedtestGroup = false;
                    opts.EnableFakeIp = false;
                    break;

                case PresetKind.GeekFine:
                    // 极客精细：全能档 + 全部业务组 + 地区测速组 + FakeIP（国内库默认用 GeoSite-CN）
                    opts.DefaultProfile = RuleProfileTier.Full;
                    opts.IosProfile = RuleProfileTier.Lite;
                    opts.Ipv6 = Ipv6Mode.LocalIpv4First;
                    opts.AdBlock = AdBlockMode.AutoByTier;
                    opts.AutoFoldSingleNode = true;
                    opts.EnableExtraCnDirectRuleSet = false;
                    opts.EnableAntiQuicAndDot = true;
                    opts.EnableRegionGroups = true;
                    opts.EnableAiGroup = true;
                    opts.ExcludeHkForAiAndFinance = true;
                    opts.EnableFinanceGroup = true;
                    opts.EnableMediaAndTelegram = true;
                    opts.EnableGameAndSteam = true;
                    opts.EnableSpeedtestGroup = true;
                    opts.EnableFakeIp = true;
                    break;

                case PresetKind.BalancedAll:
                default:
                    // 全能均衡（默认）：均衡档 + AI/Finance/Media/Telegram + 地区组，iOS 自动精简防 OOM
                    opts.DefaultProfile = RuleProfileTier.Balanced;
                    opts.IosProfile = RuleProfileTier.Lite;
                    opts.Ipv6 = Ipv6Mode.LocalIpv4First;
                    opts.AdBlock = AdBlockMode.AutoByTier;
                    opts.AutoFoldSingleNode = true;
                    opts.EnableExtraCnDirectRuleSet = false;
                    opts.EnableAntiQuicAndDot = true;
                    opts.EnableRegionGroups = true;
                    opts.EnableAiGroup = true;
                    opts.ExcludeHkForAiAndFinance = true;
                    opts.EnableFinanceGroup = true;
                    opts.EnableMediaAndTelegram = true;
                    opts.EnableGameAndSteam = false;
                    opts.EnableSpeedtestGroup = false;
                    opts.EnableFakeIp = false;
                    break;
            }
        }

        public static string GetPresetTitle(PresetKind preset)
        {
            switch (preset)
            {
                case PresetKind.MinimalSafe: return "极简稳妥";
                case PresetKind.BalancedAll: return "全能均衡";
                case PresetKind.GeekFine: return "极客精细";
                default: return "自定义";
            }
        }

        public static string GetPresetDescription(PresetKind preset)
        {
            switch (preset)
            {
                case PresetKind.MinimalSafe:
                    return "精简档（34KB cn-lite 轻量库），仅保留国内直连 / AI / 轻量去广告，内存极低、最省心";
                case PresetKind.BalancedAll:
                    return "推荐默认：本地 IPv4 优先防裂图，单节点自动折叠，iOS 自动精简 cn-lite 防 OOM";
                case PresetKind.GeekFine:
                    return "全能档：含游戏国区/国际区、测速组、地区测速组与 FakeIP，完整分流能力";
                default:
                    return "已手动微调高级参数";
            }
        }

        public static string GetTierDisplayName(RuleProfileTier tier)
        {
            switch (tier)
            {
                case RuleProfileTier.Lite: return "精简档 (Lite · 34KB cn-lite)";
                case RuleProfileTier.Balanced: return "均衡档 (Balanced · 完整 CN)";
                case RuleProfileTier.Full: return "全能档 (Full · 含游戏/测速)";
                default: return tier.ToString();
            }
        }

        public static void SaveSettings(string path, AppSettings s)
        {
            if (string.IsNullOrEmpty(path) || s == null || s.Options == null) return;
            var o = s.Options;
            var d = new Dictionary<string, object>
            {
                { "schemaVersion", 6 },
                { "win", s.GenWindows },
                { "android", s.GenAndroid },
                { "ios", s.GenIos },
                { "mihomo", s.GenMihomo },
                { "genTun", s.GenTun },
                { "genNoTun", s.GenNoTun },
                { "outputTargets", (s.OutputTargets ?? new List<string>()).ConvertAll<object>(k => k) },
                { "uiTheme", (int)s.Theme },

                { "preset", (int)o.Preset },
                { "defaultProfile", (int)o.DefaultProfile },
                { "iosProfile", (int)o.IosProfile },
                { "ipv6Mode", (int)o.Ipv6 },
                { "routingMode", (int)o.Routing },
                { "adBlockMode", (int)o.AdBlock },

                { "ruleSource", (int)o.RuleSource },
                { "mirrorPrefix", o.MirrorPrefix ?? "" },
                { "domesticDns", o.DomesticDns ?? "223.5.5.5" },
                { "foreignDns", o.ForeignDns ?? "1.1.1.1" },

                { "customAndroidPkgs", o.CustomAndroidExcludePackages ?? "" },
                { "customDirect", o.CustomDirectDomains ?? "" },
                { "customProxy", o.CustomProxyDomains ?? "" },
                { "customBlock", o.CustomBlockDomains ?? "" },

                { "adBlock", o.EnableAdBlock },
                { "extraCnDirect", o.EnableExtraCnDirectRuleSet },
                { "antiQuicDot", o.EnableAntiQuicAndDot },
                { "ai", o.EnableAiGroup },
                { "finance", o.EnableFinanceGroup },
                { "excludeHk", o.ExcludeHkForAiAndFinance },
                { "mediaTg", o.EnableMediaAndTelegram },
                { "gameSteam", o.EnableGameAndSteam },
                { "speedtest", o.EnableSpeedtestGroup },
                { "stripDummy", o.StripTemplateNodes },
                { "autoFoldSingleNode", o.AutoFoldSingleNode },
                { "enterpriseVpn", o.EnableEnterpriseVpnBypass },
                { "dnsProtocol", (int)o.DnsProtocol },
                { "dnsClientSubnet", o.DnsClientSubnet ?? "" },
                { "customHosts", o.CustomHosts ?? "" },
                { "trustedWifiSsids", o.TrustedWifiSsids ?? "" },
                { "externalUi", o.EnableExternalUi },
                { "externalUiKind", (int)o.ExternalUi },
                { "customExternalUiUrl", o.CustomExternalUiUrl ?? "" },
                { "dropAds", o.UseDropForAds },
                { "tlsFragment", o.EnableTlsFragment },
                { "tfo", o.EnableTcpFastOpen },
                { "mptcp", o.EnableTcpMultiPath },
                { "multiplex", o.EnableMultiplex },
                { "tailscaleEp", o.EnableTailscaleEndpoint },
                { "tailscaleAuthKey", o.TailscaleAuthKey ?? "" },
                { "tailscaleHost", o.TailscaleHostname ?? "sing-box" },
                { "stunDirect", o.EnableStunDirect },
                { "tunExcludeCnIp", o.EnableTunExcludeCnIp },
                { "blockHttpDns", o.EnableBlockHttpDns },

                { "winEnh", o.EnableWindowsEnhancements },
                { "winSysProxy", o.EnableWinSystemProxyForNoTun },
                { "skipNaiveWin", o.SkipNaiveOnWindows },
                { "androidEnh", o.EnableAndroidEnhancements },
                { "iosEnh", o.EnableIosEnhancements },
                { "iosLightMem", o.IosProfile == RuleProfileTier.Lite },
                { "regionGroups", o.EnableRegionGroups },
                { "fakeIp", o.EnableFakeIp },
                { "allowLan", o.AllowLan },
                { "mixedPort", o.MixedPort.ToString() },
                { "clashPort", o.ClashApiPort.ToString() },
                { "clashSecret", string.IsNullOrWhiteSpace(o.ClashApiSecret) ? GeneratorOptions.GenerateDefaultSecret() : o.ClashApiSecret.Trim() },

                { "outputDir", s.OutputDir ?? "" },
                { "singBoxPath", s.SingBoxPath ?? "" },
                { "lastSubUrl", s.LastSubUrl ?? "" }
            };
            NodeParser.WriteTextAtomic(path, JsonHelper.Format(d));
        }

        public static AppSettings LoadSettings(string path, string defaultOutputDir, string defaultSingBoxPath)
        {
            var s = new AppSettings
            {
                OutputDir = defaultOutputDir ?? "",
                SingBoxPath = defaultSingBoxPath ?? ""
            };
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return s;

            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8).TrimStart('\uFEFF');
                var d = JsonHelper.Parse(raw) as Dictionary<string, object>;
                if (d == null) return s;

                var o = s.Options;
                s.GenWindows = ReadBool(d, "win", s.GenWindows);
                s.GenAndroid = ReadBool(d, "android", s.GenAndroid);
                s.GenIos = ReadBool(d, "ios", s.GenIos);
                s.GenMihomo = ReadBool(d, "mihomo", s.GenMihomo);
                s.GenTun = ReadBool(d, "genTun", s.GenTun);
                s.GenNoTun = ReadBool(d, "genNoTun", s.GenNoTun);
                s.Theme = (SwissThemeKind)ClampInt(ReadInt(d, "uiTheme", (int)SwissThemeKind.SageSlate), 0, 4);

                int schemaVer = ReadInt(d, "schemaVersion", 3);
                if (schemaVer >= 4)
                {
                    o.Preset = (PresetKind)ClampInt(ReadInt(d, "preset", (int)PresetKind.BalancedAll), 0, 3);
                    o.DefaultProfile = (RuleProfileTier)ClampInt(ReadInt(d, "defaultProfile", (int)RuleProfileTier.Balanced), 0, 2);
                    o.IosProfile = (RuleProfileTier)ClampInt(ReadInt(d, "iosProfile", (int)RuleProfileTier.Lite), 0, 2);
                    o.Ipv6 = (Ipv6Mode)ClampInt(ReadInt(d, "ipv6Mode", (int)Ipv6Mode.LocalIpv4First), 0, 1);
                    o.Routing = (RoutingMode)ClampInt(ReadInt(d, "routingMode", (int)RoutingMode.WhitelistProxy), 0, 1);
                    if (d.ContainsKey("adBlockMode") && d["adBlockMode"] != null)
                        o.AdBlock = (AdBlockMode)ClampInt(ReadInt(d, "adBlockMode", (int)AdBlockMode.AutoByTier), 0, 3);
                    else
                        o.AdBlock = ReadBool(d, "adBlock", true) ? AdBlockMode.AutoByTier : AdBlockMode.Off;
                }
                else
                {
                    // 向下兼容 v3 settings.json 自动迁移
                    bool oldExtraCn = ReadBool(d, "extraCnDirect", false);
                    bool oldGame = ReadBool(d, "gameSteam", false);
                    bool oldIosLight = ReadBool(d, "iosLightMem", true);
                    o.DefaultProfile = (oldExtraCn || oldGame) ? RuleProfileTier.Full : RuleProfileTier.Balanced;
                    o.IosProfile = oldIosLight ? RuleProfileTier.Lite : o.DefaultProfile;
                    o.Ipv6 = Ipv6Mode.NativeDualStack;
                    o.Preset = PresetKind.Custom;
                }

                o.RuleSource = (RuleSetSource)ClampInt(ReadInt(d, "ruleSource", 0), 0, 3);
                if (d.ContainsKey("mirrorPrefix")) o.MirrorPrefix = NodeParser.GetStr(d, "mirrorPrefix");
                string domDns = NodeParser.GetStr(d, "domesticDns");
                if (!string.IsNullOrWhiteSpace(domDns)) o.DomesticDns = domDns;
                string forDns = NodeParser.GetStr(d, "foreignDns");
                if (!string.IsNullOrWhiteSpace(forDns)) o.ForeignDns = forDns;

                if (d.ContainsKey("customAndroidPkgs")) o.CustomAndroidExcludePackages = NodeParser.GetStr(d, "customAndroidPkgs");
                if (d.ContainsKey("customDirect")) o.CustomDirectDomains = NodeParser.GetStr(d, "customDirect");
                if (d.ContainsKey("customProxy")) o.CustomProxyDomains = NodeParser.GetStr(d, "customProxy");
                if (d.ContainsKey("customBlock")) o.CustomBlockDomains = NodeParser.GetStr(d, "customBlock");

                if (!d.ContainsKey("adBlockMode"))
                    o.AdBlock = ReadBool(d, "adBlock", true) ? AdBlockMode.AutoByTier : AdBlockMode.Off;
                o.EnableExtraCnDirectRuleSet = ReadBool(d, "extraCnDirect", o.EnableExtraCnDirectRuleSet);
                o.EnableAntiQuicAndDot = ReadBool(d, "antiQuicDot", o.EnableAntiQuicAndDot);
                o.EnableAiGroup = ReadBool(d, "ai", o.EnableAiGroup);
                o.EnableFinanceGroup = ReadBool(d, "finance", o.EnableFinanceGroup);
                o.ExcludeHkForAiAndFinance = ReadBool(d, "excludeHk", o.ExcludeHkForAiAndFinance);
                o.EnableMediaAndTelegram = ReadBool(d, "mediaTg", o.EnableMediaAndTelegram);
                o.EnableGameAndSteam = ReadBool(d, "gameSteam", o.EnableGameAndSteam);
                o.EnableSpeedtestGroup = ReadBool(d, "speedtest", o.EnableSpeedtestGroup);
                o.StripTemplateNodes = ReadBool(d, "stripDummy", o.StripTemplateNodes);
                o.AutoFoldSingleNode = ReadBool(d, "autoFoldSingleNode", o.AutoFoldSingleNode);
                o.EnableEnterpriseVpnBypass = ReadBool(d, "enterpriseVpn", o.EnableEnterpriseVpnBypass);
                o.DnsProtocol = (DnsUpstreamProtocol)ClampInt(ReadInt(d, "dnsProtocol", (int)o.DnsProtocol), 0, 2);
                if (d.ContainsKey("dnsClientSubnet")) o.DnsClientSubnet = NodeParser.GetStr(d, "dnsClientSubnet");
                if (d.ContainsKey("customHosts")) o.CustomHosts = NodeParser.GetStr(d, "customHosts");
                if (d.ContainsKey("trustedWifiSsids")) o.TrustedWifiSsids = NodeParser.GetStr(d, "trustedWifiSsids");
                o.EnableExternalUi = ReadBool(d, "externalUi", o.EnableExternalUi);
                o.ExternalUi = (ExternalUiKind)ClampInt(ReadInt(d, "externalUiKind", (int)o.ExternalUi), 0, 7);
                if (d.ContainsKey("customExternalUiUrl")) o.CustomExternalUiUrl = NodeParser.GetStr(d, "customExternalUiUrl");
                o.UseDropForAds = ReadBool(d, "dropAds", o.UseDropForAds);
                o.EnableTlsFragment = ReadBool(d, "tlsFragment", o.EnableTlsFragment);
                o.EnableTcpFastOpen = ReadBool(d, "tfo", o.EnableTcpFastOpen);
                o.EnableTcpMultiPath = ReadBool(d, "mptcp", o.EnableTcpMultiPath);
                o.EnableMultiplex = ReadBool(d, "multiplex", o.EnableMultiplex);
                o.EnableTailscaleEndpoint = ReadBool(d, "tailscaleEp", o.EnableTailscaleEndpoint);
                if (d.ContainsKey("tailscaleAuthKey")) o.TailscaleAuthKey = NodeParser.GetStr(d, "tailscaleAuthKey");
                string tsHost = NodeParser.GetStr(d, "tailscaleHost");
                if (!string.IsNullOrWhiteSpace(tsHost)) o.TailscaleHostname = tsHost.Trim();
                o.EnableStunDirect = ReadBool(d, "stunDirect", o.EnableStunDirect);
                o.EnableTunExcludeCnIp = ReadBool(d, "tunExcludeCnIp", o.EnableTunExcludeCnIp);
                o.EnableBlockHttpDns = ReadBool(d, "blockHttpDns", o.EnableBlockHttpDns);

                o.EnableWindowsEnhancements = ReadBool(d, "winEnh", o.EnableWindowsEnhancements);
                o.EnableWinSystemProxyForNoTun = ReadBool(d, "winSysProxy", o.EnableWinSystemProxyForNoTun);
                o.SkipNaiveOnWindows = ReadBool(d, "skipNaiveWin", o.SkipNaiveOnWindows);
                o.EnableAndroidEnhancements = ReadBool(d, "androidEnh", o.EnableAndroidEnhancements);
                o.EnableIosEnhancements = ReadBool(d, "iosEnh", o.EnableIosEnhancements);
                o.EnableRegionGroups = ReadBool(d, "regionGroups", o.EnableRegionGroups);
                o.EnableFakeIp = ReadBool(d, "fakeIp", o.EnableFakeIp);
                o.AllowLan = ReadBool(d, "allowLan", o.AllowLan);

                int mp = ReadInt(d, "mixedPort", 7890);
                if (mp > 0 && mp <= 65535) o.MixedPort = mp;
                int cp = ReadInt(d, "clashPort", 9090);
                if (cp > 0 && cp <= 65535) o.ClashApiPort = cp;
                string clashSecret = NodeParser.GetStr(d, "clashSecret");
                o.ClashApiSecret = string.IsNullOrWhiteSpace(clashSecret) ? GeneratorOptions.GenerateDefaultSecret() : clashSecret.Trim();

                string outDir = NodeParser.GetStr(d, "outputDir");
                if (!string.IsNullOrWhiteSpace(outDir)) s.OutputDir = outDir;
                string sbPath = NodeParser.GetStr(d, "singBoxPath");
                if (!string.IsNullOrWhiteSpace(sbPath) && File.Exists(sbPath)) s.SingBoxPath = sbPath;
                if (d.ContainsKey("lastSubUrl")) s.LastSubUrl = NodeParser.GetStr(d, "lastSubUrl");

                var loadedTargets = new List<string>();
                if (d.ContainsKey("outputTargets") && d["outputTargets"] is System.Collections.IList)
                {
                    foreach (var item in (System.Collections.IList)d["outputTargets"])
                    {
                        string k = Convert.ToString(item);
                        if (!string.IsNullOrWhiteSpace(k) && OutputTargetSpec.FindByKey(k) != null && !loadedTargets.Contains(k))
                            loadedTargets.Add(k);
                    }
                }
                s.OutputTargets = loadedTargets.Count > 0 ? loadedTargets : AppSettings.BuildLegacyTargets(s);
            }
            catch { }

            return s;
        }

        private static bool ReadBool(Dictionary<string, object> d, string key, bool fallback)
        {
            if (!d.ContainsKey(key) || d[key] == null) return fallback;
            return NodeParser.GetBool(d, key, fallback);
        }

        private static int ReadInt(Dictionary<string, object> d, string key, int fallback)
        {
            if (!d.ContainsKey(key) || d[key] == null) return fallback;
            int v;
            return int.TryParse(Convert.ToString(d[key]), out v) ? v : fallback;
        }

        private static int ClampInt(int val, int min, int max)
        {
            if (val < min) return min;
            if (val > max) return max;
            return val;
        }
    }
}
