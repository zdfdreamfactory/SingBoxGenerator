using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;

namespace SingBoxMerger
{
    public class RegionGroupSpec
    {
        public string Tag { get; set; }
        public bool IsClean { get; set; }
        public List<string> NodeTags { get; set; }
    }

    public class StrategyGroupSpec
    {
        public string Tag { get; set; }
        public bool IsUrlTest { get; set; }
        public bool IsFallback { get; set; }
        public List<string> Members { get; set; }
        public string DefaultMember { get; set; }
        public int IntervalSec { get; set; }
        public int ToleranceMs { get; set; }
        public bool InterruptExistConnections { get; set; }
    }

    public class GroupPlan
    {
        public bool HasNodes { get; set; }
        public List<string> AllTags { get; set; }
        public List<string> CleanTags { get; set; }
        public List<StrategyGroupSpec> Groups { get; set; }
    }

    /// <summary>
    /// 双内核共用策略组构建器：统一地区正则、干净节点过滤、粘性默认节点选择与环路断链
    /// </summary>
    public static class GroupBuilder
    {
        public static readonly Regex CleanRegionExcludeRegex = new Regex(
            @"(香港|澳门|澳門|中国|中國|回国|回國|俄罗斯|俄羅斯|白俄|白俄羅斯|伊朗|朝鲜|朝鮮|🇭🇰|🇲🇴|🇨🇳|🇷🇺|🇧🇾|🇮🇷|🇰🇵|Hong\s*Kong|Macau|Macao|Russia|Belarus|Moscow|North\s*Korea|(?<![A-Za-z])(Iran|HKG|MFM|HKT|HKBN|HGC|BLR|MOW|SVO|HK|MO|RU|CN(?!2|GIA))(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static readonly Regex RegionHkRegex = new Regex(
            @"(香港|🇭🇰|Hong\s*Kong|(?<![A-Za-z])(HKG|HKT|HKBN|HGC|HK)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex RegionJpRegex = new Regex(
            @"(日本|🇯🇵|Japan|Tokyo|Osaka|Saitama|Fukuoka|Nagoya|(?<![A-Za-z])(JPN|TYO|OSA|NRT|HND|KIX|JP)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex RegionSgRegex = new Regex(
            @"(新加坡|狮城|獅城|🇸🇬|Singapore|(?<![A-Za-z])(SGP|SIN|SG)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex RegionTwRegex = new Regex(
            @"(台湾|台灣|🇹🇼|Taiwan|Taipei|Kaohsiung|(?<![A-Za-z])(TWN|TPE|TW)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex RegionUsRegex = new Regex(
            @"(美国|美國|🇺🇸|United\s*States|Los\s*Angeles|San\s*Jose|San\s*Francisco|Seattle|New\s*York|Las\s*Vegas|Ashburn|Virginia|Oregon|Santa\s*Clara|Newark|Silicon|Dallas|Chicago|Miami|Fremont|Phoenix|Atlanta|(?<![A-Za-z])(LAX|SJC|SFO|SEA|NYC|DFW|ORD|MIA|IAD|JFK|EWR|ATL|PHX|LAS|DEN|PDX|USA?)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);
        public static readonly Regex RegionEuRegex = new Regex(
            @"(英国|英國|德国|德國|荷兰|荷蘭|法国|法國|瑞士|爱尔兰|愛爾蘭|瑞典|意大利|西班牙|芬兰|芬蘭|波兰|波蘭|奥地利|比利时|挪威|丹麦|捷克|🇬🇧|🇩🇪|🇳🇱|🇫🇷|🇨🇭|🇮🇪|🇸🇪|🇮🇹|🇪🇸|🇫🇮|🇵🇱|United\s*Kingdom|Britain|London|Germany|Frankfurt|Netherlands|Amsterdam|France|Paris|Switzerland|Zurich|Ireland|Sweden|Stockholm|Italy|Milan|Spain|Finland|Poland|(?<![A-Za-z])(LHR|FRA|AMS|CDG|ZRH|ARN|MXP|UK|DE|NL|FR|CH|IE|ES|FI|PL)(?![A-Za-z]))",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        /// <summary>
        /// 构建 sing-box 与 Mihomo 共享的策略组计划（仅创建当前 Pipeline 实际引用的业务组，避免空组或死组）
        /// </summary>
        public static GroupPlan BuildPlan(
            List<string> allTags,
            GeneratorOptions opts,
            CompiledPipeline pipeline,
            string directToken)
        {
            bool hasNodes = allTags != null && allTags.Count > 0;
            var safeTags = hasNodes ? new List<string>(allTags) : new List<string>();
            var cleanTags = opts.ExcludeHkForAiAndFinance
                ? safeTags.Where(t => !CleanRegionExcludeRegex.IsMatch(t)).ToList()
                : new List<string>(safeTags);
            if (cleanTags.Count == 0) cleanTags = new List<string>(safeTags);

            var regionGroupTags = new List<string>();
            var cleanRegionGroupTags = new List<string>();
            var regionGroups = new List<StrategyGroupSpec>();

            if (hasNodes && opts.EnableRegionGroups)
            {
                var regionDefs = new[]
                {
                    new { Tag = "HongKong", Regex = RegionHkRegex, IsClean = false },
                    new { Tag = "Japan", Regex = RegionJpRegex, IsClean = true },
                    new { Tag = "Singapore", Regex = RegionSgRegex, IsClean = true },
                    new { Tag = "Taiwan", Regex = RegionTwRegex, IsClean = true },
                    new { Tag = "USA", Regex = RegionUsRegex, IsClean = true },
                    new { Tag = "Europe", Regex = RegionEuRegex, IsClean = true }
                };
                foreach (var rd in regionDefs)
                {
                    var matched = safeTags.Where(t => rd.Regex.IsMatch(t)).ToList();
                    if (matched.Count > 0)
                    {
                        regionGroupTags.Add(rd.Tag);
                        if (rd.IsClean || !opts.ExcludeHkForAiAndFinance)
                            cleanRegionGroupTags.Add(rd.Tag);
                        regionGroups.Add(new StrategyGroupSpec
                        {
                            Tag = rd.Tag,
                            IsUrlTest = true,
                            Members = matched,
                            IntervalSec = 300,
                            ToleranceMs = 100,
                            InterruptExistConnections = false
                        });
                    }
                }
            }

            // AI / Finance 粘性单一默认节点（优先 US -> JP -> SG -> TW -> EU，防频繁切换 IP 触发风控）
            string preferredCleanDefault = "Proxy";
            if (cleanTags.Count > 0)
            {
                var prefRegexes = new[] { RegionUsRegex, RegionJpRegex, RegionSgRegex, RegionTwRegex, RegionEuRegex };
                string picked = null;
                foreach (var rx in prefRegexes)
                {
                    picked = cleanTags.FirstOrDefault(t => rx.IsMatch(t));
                    if (picked != null) break;
                }
                preferredCleanDefault = picked ?? cleanTags[0];
            }

            var groups = new List<StrategyGroupSpec>();
            var refs = pipeline != null ? pipeline.ReferencedTargets : new HashSet<string>(StringComparer.Ordinal);
            bool singleNodeFold = pipeline != null && pipeline.SingleNodeFolded && safeTags.Count == 1;

            if (singleNodeFold)
            {
                // v5.0 单节点极简拓扑折叠：仅保留 Proxy + 单节点 (+ 可选 Speedtest / 用户自定义引用的分组)，不生成 Auto / Clean-Auto / 地区测速组
                string onlyNode = safeTags[0];
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Proxy",
                    IsUrlTest = false,
                    Members = new List<string> { onlyNode, directToken },
                    DefaultMember = onlyNode,
                    InterruptExistConnections = true
                });

                if (refs.Contains("Speedtest"))
                {
                    groups.Add(new StrategyGroupSpec
                    {
                        Tag = "Speedtest",
                        IsUrlTest = false,
                        Members = new List<string> { directToken, "Proxy", onlyNode },
                        DefaultMember = directToken,
                        InterruptExistConnections = true
                    });
                }

                // 若用户在 rule-overrides.json 中显式将某条规则指向了 AI/Finance/Media/Telegram/Game，也兜底建一个轻选择组防悬空引用
                foreach (var extraGrp in new[] { "AI", "Finance", "Media", "Telegram", "Game" })
                {
                    if (refs.Contains(extraGrp))
                    {
                        groups.Add(new StrategyGroupSpec
                        {
                            Tag = extraGrp,
                            IsUrlTest = false,
                            Members = new List<string> { "Proxy", onlyNode, directToken },
                            DefaultMember = "Proxy",
                            InterruptExistConnections = true
                        });
                    }
                }

                return new GroupPlan
                {
                    HasNodes = true,
                    AllTags = safeTags,
                    CleanTags = cleanTags,
                    Groups = groups
                };
            }

            // 1. Proxy 主选择组
            var proxyMembers = new List<string>();
            if (hasNodes)
            {
                proxyMembers.Add("Auto");
                proxyMembers.AddRange(regionGroupTags);
                proxyMembers.AddRange(safeTags);
            }
            proxyMembers.Add(directToken);
            groups.Add(new StrategyGroupSpec
            {
                Tag = "Proxy",
                IsUrlTest = false,
                Members = proxyMembers,
                DefaultMember = hasNodes ? "Auto" : directToken,
                InterruptExistConnections = true
            });

            // 2. Auto 自动测速组 + 地区测速组
            if (hasNodes)
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Auto",
                    IsUrlTest = true,
                    Members = new List<string>(safeTags),
                    IntervalSec = 180,
                    ToleranceMs = 50,
                    InterruptExistConnections = false
                });
                groups.AddRange(regionGroups);
            }

            // 2.5 Clean-Auto 干净节点故障转移组（仅当 AI 或 Finance 实际启用时生成，避免孤立组无效测速）
            bool hasCleanAuto = hasNodes && cleanTags.Count > 1 && (refs.Contains("AI") || refs.Contains("Finance"));
            if (hasCleanAuto)
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Clean-Auto",
                    IsUrlTest = true,
                    IsFallback = true,
                    Members = new List<string>(cleanTags),
                    IntervalSec = 900,
                    ToleranceMs = 500,
                    InterruptExistConnections = false
                });
            }

            Func<List<string>> buildCleanMembers = () =>
            {
                var list = new List<string>();
                // Mihomo select 组默认选列表首位，sing-box 用 default 字段；为了两内核默认一致，首选放首位
                if (!string.IsNullOrEmpty(preferredCleanDefault) && preferredCleanDefault != "Proxy")
                    list.Add(preferredCleanDefault);
                if (hasCleanAuto && !list.Contains("Clean-Auto"))
                    list.Add("Clean-Auto");
                foreach (var rt in cleanRegionGroupTags)
                    if (!list.Contains(rt)) list.Add(rt);
                foreach (var t in cleanTags)
                    if (!list.Contains(t)) list.Add(t);
                if (!list.Contains("Proxy")) list.Add("Proxy");
                return list;
            };

            Func<bool, List<string>> buildGeneralMembers = includeDirect =>
            {
                var list = new List<string> { "Proxy" };
                if (hasNodes) list.Add("Auto");
                list.AddRange(regionGroupTags);
                list.AddRange(safeTags);
                if (includeDirect) list.Add(directToken);
                return list;
            };

            if (refs.Contains("AI"))
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "AI",
                    IsUrlTest = false,
                    Members = buildCleanMembers(),
                    DefaultMember = preferredCleanDefault,
                    InterruptExistConnections = true
                });
            }

            if (refs.Contains("Finance"))
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Finance",
                    IsUrlTest = false,
                    Members = buildCleanMembers(),
                    DefaultMember = preferredCleanDefault,
                    InterruptExistConnections = true
                });
            }

            if (refs.Contains("Media"))
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Media",
                    IsUrlTest = false,
                    Members = buildGeneralMembers(false),
                    DefaultMember = "Proxy",
                    InterruptExistConnections = true
                });
            }

            if (refs.Contains("Telegram"))
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Telegram",
                    IsUrlTest = false,
                    Members = buildGeneralMembers(false),
                    DefaultMember = "Proxy",
                    InterruptExistConnections = true
                });
            }

            if (refs.Contains("Game"))
            {
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Game",
                    IsUrlTest = false,
                    Members = buildGeneralMembers(true),
                    DefaultMember = "Proxy",
                    InterruptExistConnections = true
                });
            }

            if (refs.Contains("Speedtest"))
            {
                var stList = new List<string> { directToken, "Proxy" };
                if (hasNodes) stList.Add("Auto");
                stList.AddRange(regionGroupTags);
                stList.AddRange(safeTags);
                groups.Add(new StrategyGroupSpec
                {
                    Tag = "Speedtest",
                    IsUrlTest = false,
                    Members = stList,
                    DefaultMember = directToken,
                    InterruptExistConnections = true
                });
            }

            return new GroupPlan
            {
                HasNodes = hasNodes,
                AllTags = safeTags,
                CleanTags = cleanTags,
                Groups = groups
            };
        }

        /// <summary>
        /// 清理 sing-box 节点中无效/自引用/direct/环路 detour
        /// </summary>
        public static void SanitizeSingBoxDetours(List<ParsedNode> nodes, bool allowTailscaleEp = false)
        {
            var nodeByTag = new Dictionary<string, ParsedNode>(StringComparer.Ordinal);
            foreach (var n in nodes) nodeByTag[n.Tag] = n;

            foreach (var n in nodes)
            {
                if (!n.Raw.ContainsKey("detour")) continue;
                string det = NodeParser.GetStr(n.Raw, "detour").Trim();
                bool isValidEp = allowTailscaleEp && string.Equals(det, "ts-ep", StringComparison.Ordinal);
                if (string.IsNullOrEmpty(det) ||
                    string.Equals(det, "direct", StringComparison.OrdinalIgnoreCase) ||
                    det == n.Tag ||
                    (!nodeByTag.ContainsKey(det) && !isValidEp))
                {
                    n.Raw.Remove("detour");
                }
                else
                {
                    n.Raw["detour"] = det;
                }
            }

            foreach (var n in nodes)
            {
                if (!n.Raw.ContainsKey("detour")) continue;
                var visited = new HashSet<string>(StringComparer.Ordinal) { n.Tag };
                string cur = NodeParser.GetStr(n.Raw, "detour");
                while (!string.IsNullOrEmpty(cur))
                {
                    if (!visited.Add(cur))
                    {
                        n.Raw.Remove("detour");
                        break;
                    }
                    ParsedNode nextNode;
                    if (!nodeByTag.TryGetValue(cur, out nextNode) || !nextNode.Raw.ContainsKey("detour"))
                        break;
                    cur = NodeParser.GetStr(nextNode.Raw, "detour");
                }
            }
        }
    }
}
