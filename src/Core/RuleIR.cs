using System;
using System.Collections.Generic;

namespace SingBoxMerger
{
    /// <summary>
    /// v5.0 5 层正交声明式分流流水线（顺序不可逆，一层只做一件事）
    /// </summary>
    public enum RuleLayer
    {
        S0_System = 0,
        S1_User = 1,
        S2_Block = 2,
        S3_Service = 3,
        S4_Region = 4,
        Final = 5
    }

    public enum RuleAction
    {
        Route,
        Reject,
        Resolve,
        Sniff,
        HijackDns
    }

    /// <summary>
    /// 由 RuleIR 自动推导出 sing-box dns.rules 与 Mihomo nameserver-policy / fake-ip-filter
    /// </summary>
    public enum DnsPolicy
    {
        /// <summary>自动推导：Direct -> DNS-Direct，Reject -> NXDOMAIN，Proxy/服务组 -> FakeIP 或 DNS-Proxy</summary>
        Auto = 0,
        /// <summary>系统本地 DHCP DNS 且禁用缓存（局域网 / Captive Portal）</summary>
        LocalNoCache = 1,
        /// <summary>国内 DoH（始终真实 IP，不走 FakeIP）</summary>
        Direct = 2,
        /// <summary>海外 DoH（开启 FakeIP 时 A/AAAA 走 FakeIP，其余记录走 DNS-Proxy）</summary>
        ProxyAllowFakeIp = 3,
        /// <summary>海外 DoH（强制真实 IP，即使开启 FakeIP 也不返回 198.18.x.x，如 FCM / XTRA / 游戏）</summary>
        ProxyForceRealIp = 4,
        /// <summary>返回 NXDOMAIN（广告 / iCloud 专用代理）</summary>
        NxDomain = 5,
        /// <summary>不生成 DNS 规则（纯 IP / 端口 / 协议 / 嗅探 / Resolve 规则）</summary>
        Skip = 6
    }

    [Flags]
    public enum RuleScope
    {
        None = 0,
        Windows = 1,
        Android = 2,
        iOS = 4,
        Mihomo = 8,
        AllSingBox = Windows | Android | iOS,
        All = Windows | Android | iOS | Mihomo
    }

    /// <summary>
    /// 声明式分流规则中间表示（Single Source of Truth）
    /// </summary>
    public class RuleSpec
    {
        public string Id { get; set; }
        public RuleLayer Layer { get; set; }
        public string Summary { get; set; }
        public RuleScope Scope { get; set; }
        public RuleAction Action { get; set; }
        public string Target { get; set; }
        public DnsPolicy DnsPolicy { get; set; }

        public List<string> RuleSets { get; set; }
        public List<string> Domains { get; set; }
        public List<string> DomainSuffixes { get; set; }
        /// <summary>v5.0 逻辑取反放行白名单（如去广告规则使用 logical AND + invert: true 自动跳过误杀域名）</summary>
        public List<string> ExcludeDomainSuffixes { get; set; }
        /// <summary>v5.0 sing-box 原生 type:"inline" 规则集标签（单次定义，dns.rules 与 route.rules 复用）</summary>
        public string InlineSetTag { get; set; }
        public List<string> IpCidrs { get; set; }
        public bool IpIsPrivate { get; set; }
        public List<int> Ports { get; set; }
        public string Network { get; set; }
        public string Protocol { get; set; }
        public List<string> ProcessNames { get; set; }
        public string ClashMode { get; set; }
        public string Inbound { get; set; }

        /// <summary>是否为纯 IP / GeoIP 规则（用于第 3 条铁律校验）</summary>
        public bool IsIpRule { get; set; }

        /// <summary>是否在 Mixed-In 下先显式 resolve 到 DNS-Local + disable_cache（L0 私有域 / Captive Portal）</summary>
        public bool RequiresMixedLocalResolve { get; set; }

        /// <summary>Resolve 动作使用的目标 DNS 服务器（如 DNS-Proxy / DNS-Local）</summary>
        public string ResolveServer { get; set; }

        /// <summary>Mihomo 中是否附加 ,no-resolve</summary>
        public bool MihomoNoResolve { get; set; }

        /// <summary>是否为 QUIC 降级规则（Mihomo 编译为 AND,((NETWORK,UDP),(DST-PORT,443),...)）</summary>
        public bool IsQuicReject { get; set; }

        /// <summary>UI 编辑状态标记：是否被用户修改过</summary>
        public bool IsModified { get; set; }

        /// <summary>UI 编辑状态标记：是否被用户禁用（仅在 includeDisabledForUi=true 时保留在流水线列表中）</summary>
        public bool IsDisabled { get; set; }

        /// <summary>是否为 L2/用户手动新增规则</summary>
        public bool IsCustomUserRule { get; set; }

        /// <summary>可编辑主匹配项类型（domain_suffix / domain / ip_cidr / process_name / port / rule_set / none）</summary>
        public string EditableItemKind { get; set; }

        public RuleSpec()
        {
            Scope = RuleScope.All;
            Action = RuleAction.Route;
            DnsPolicy = DnsPolicy.Auto;
            RuleSets = new List<string>();
            Domains = new List<string>();
            DomainSuffixes = new List<string>();
            ExcludeDomainSuffixes = new List<string>();
            IpCidrs = new List<string>();
            Ports = new List<int>();
            ProcessNames = new List<string>();
        }

        public bool AppliesTo(PlatformTarget platform, bool isMihomo)
        {
            if (isMihomo) return (Scope & RuleScope.Mihomo) != 0;
            switch (platform)
            {
                case PlatformTarget.Windows: return (Scope & RuleScope.Windows) != 0;
                case PlatformTarget.Android: return (Scope & RuleScope.Android) != 0;
                case PlatformTarget.iOS: return (Scope & RuleScope.iOS) != 0;
                default: return false;
            }
        }

        public DnsPolicy ResolveEffectiveDnsPolicy()
        {
            if (Action == RuleAction.Sniff || Action == RuleAction.HijackDns || Action == RuleAction.Resolve)
                return DnsPolicy.Skip;
            if (IsIpRule || IsQuicReject || !string.IsNullOrEmpty(Protocol) || !string.IsNullOrEmpty(Network) || Ports.Count > 0)
                return DnsPolicy.Skip;
            // 纯进程规则不生成 DNS 规则（Windows UDP/53 多由系统服务发出，避免无效扫描进程表）
            if (ProcessNames != null && ProcessNames.Count > 0 &&
                (Domains == null || Domains.Count == 0) &&
                (DomainSuffixes == null || DomainSuffixes.Count == 0) &&
                (RuleSets == null || RuleSets.Count == 0))
                return DnsPolicy.Skip;
            if (RuleSets != null && RuleSets.Count > 0)
            {
                foreach (var rs in RuleSets)
                {
                    RuleSetDef def;
                    if (RuleCatalog.RemoteSets.TryGetValue(rs, out def) && def.IsGeoIp)
                        return DnsPolicy.Skip;
                }
            }
            if (DnsPolicy != DnsPolicy.Auto) return DnsPolicy;
            if (Action == RuleAction.Reject)
                return DnsPolicy.NxDomain;
            if (string.Equals(Target, "Direct", StringComparison.OrdinalIgnoreCase))
                return DnsPolicy.Direct;
            return DnsPolicy.ProxyAllowFakeIp;
        }

        public List<string> GetEditableItems()
        {
            string kind = DetectEditableItemKind();
            switch (kind)
            {
                case "domain_suffix": return new List<string>(DomainSuffixes);
                case "domain": return new List<string>(Domains);
                case "ip_cidr": return new List<string>(IpCidrs);
                case "process_name": return new List<string>(ProcessNames);
                case "port":
                    var ps = new List<string>(Ports.Count);
                    for (int i = 0; i < Ports.Count; i++) ps.Add(Ports[i].ToString());
                    return ps;
                case "rule_set": return new List<string>(RuleSets);
                default: return new List<string>();
            }
        }

        public string DetectEditableItemKind()
        {
            if (!string.IsNullOrEmpty(EditableItemKind)) return EditableItemKind;
            if (DomainSuffixes.Count > 0) return "domain_suffix";
            if (Domains.Count > 0) return "domain";
            if (ProcessNames.Count > 0) return "process_name";
            if (IpCidrs.Count > 0) return "ip_cidr";
            if (Ports.Count > 0) return "port";
            if (RuleSets.Count > 0) return "rule_set";
            return "none";
        }

        public static List<string> NormalizeDomainItems(List<string> items)
        {
            var outList = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (items == null) return outList;
            foreach (var raw in items)
            {
                string d = (raw ?? "").Trim();
                while (d.StartsWith("+.") || d.StartsWith("*.")) d = d.Substring(2);
                d = d.TrimStart('.').TrimEnd('.').ToLowerInvariant();
                if (!string.IsNullOrEmpty(d) && seen.Add(d))
                    outList.Add(d);
            }
            return outList;
        }

        public static List<string> NormalizeCidrItems(List<string> items)
        {
            var outList = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (items == null) return outList;
            foreach (var raw in items)
            {
                string c = (raw ?? "").Trim();
                if (string.IsNullOrEmpty(c)) continue;
                int slash = c.IndexOf('/');
                string ipPart = (slash >= 0 ? c.Substring(0, slash) : c).Trim().Trim('[', ']');
                System.Net.IPAddress ip;
                if (!System.Net.IPAddress.TryParse(ipPart, out ip))
                    continue;
                int maxBits = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
                int prefix = maxBits;
                if (slash >= 0)
                {
                    if (!int.TryParse(c.Substring(slash + 1).Trim(), out prefix) || prefix < 0 || prefix > maxBits)
                        continue;
                }
                string canonical = ip.ToString() + "/" + prefix;
                if (seen.Add(canonical))
                    outList.Add(canonical);
            }
            return outList;
        }

        public void ApplyEditableItems(List<string> items)
        {
            string kind = DetectEditableItemKind();
            if (items == null) items = new List<string>();
            switch (kind)
            {
                case "domain_suffix":
                    DomainSuffixes = NormalizeDomainItems(items);
                    break;
                case "domain":
                    Domains = NormalizeDomainItems(items);
                    break;
                case "ip_cidr":
                    IpCidrs = NormalizeCidrItems(items);
                    break;
                case "process_name":
                    var procs = new List<string>();
                    var seenP = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var p in items)
                    {
                        string t = (p ?? "").Trim();
                        if (!string.IsNullOrEmpty(t) && seenP.Add(t)) procs.Add(t);
                    }
                    ProcessNames = procs;
                    break;
                case "port":
                    var parsedPorts = new List<int>();
                    foreach (var s in items)
                    {
                        int p;
                        if (int.TryParse((s ?? "").Trim(), out p) && p > 0 && p <= 65535)
                            parsedPorts.Add(p);
                    }
                    Ports = parsedPorts;
                    break;
                case "rule_set":
                    var validSets = new List<string>();
                    var seenS = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var s in items)
                    {
                        string t = (s ?? "").Trim();
                        if (!string.IsNullOrEmpty(t) && RuleCatalog.RemoteSets.ContainsKey(t) && seenS.Add(t))
                            validSets.Add(t);
                    }
                    RuleSets = validSets;
                    break;
            }
        }

        public static string GetLayerTitle(RuleLayer layer)
        {
            switch (layer)
            {
                case RuleLayer.S0_System: return "S0 系统底盘";
                case RuleLayer.S1_User: return "S1 用户主权";
                case RuleLayer.S2_Block: return "S2 自洽拦截";
                case RuleLayer.S3_Service: return "S3 精细业务";
                case RuleLayer.S4_Region: return "S4 地域兜底";
                case RuleLayer.Final: return "Final 兜底";
                default: return layer.ToString();
            }
        }

        public static string GetLayerDescription(RuleLayer layer)
        {
            switch (layer)
            {
                case RuleLayer.S0_System: return "嗅探 · DNS 劫持 · 私有 IP / 内联 .local / NTP / Wi-Fi 认证 / 模式开关";
                case RuleLayer.S1_User: return "用户自定义 直连 / 代理 / 拦截（规则模式下永远最高，覆盖拦截与业务）";
                case RuleLayer.S2_Block: return "去广告（logical invert 内置防误杀白名单）· QUIC 降级 · DoT/Private Relay 屏蔽";
                case RuleLayer.S3_Service: return "平台特例 · 国区大流量与防误杀直连 · Steam CDN · 海外核心组（单节点自动折叠）";
                case RuleLayer.S4_Region: return "国内域名（Lite 用 34KB cn-lite）· 海外域名 · Telegram IP · 显式解析 · GeoIP-CN";
                case RuleLayer.Final: return "未命中任何规则的流量按白/黑名单兜底";
                default: return "";
            }
        }
    }
}
