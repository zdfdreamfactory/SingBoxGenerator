using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// 单条内置规则的用户覆盖项（启用/禁用、目标策略组、DNS 策略、匹配项替换）
    /// </summary>
    public class RuleOverrideEntry
    {
        public string RuleId { get; set; }
        public bool? Enabled { get; set; }
        public string TargetOverride { get; set; }
        public DnsPolicy? DnsPolicyOverride { get; set; }
        /// <summary>非 null 时完整替换该规则的可编辑匹配项列表；为 null 表示使用内置默认列表</summary>
        public List<string> CustomItems { get; set; }

        public bool HasAnyChange()
        {
            return Enabled.HasValue ||
                   !string.IsNullOrEmpty(TargetOverride) ||
                   DnsPolicyOverride.HasValue ||
                   CustomItems != null;
        }

        public RuleOverrideEntry Clone()
        {
            return new RuleOverrideEntry
            {
                RuleId = RuleId,
                Enabled = Enabled,
                TargetOverride = TargetOverride,
                DnsPolicyOverride = DnsPolicyOverride,
                CustomItems = CustomItems != null ? new List<string>(CustomItems) : null
            };
        }
    }

    /// <summary>
    /// 用户手动新增的自定义规则（可放入 L2/L3/L4/L5 任意层）
    /// </summary>
    public class CustomUserRule
    {
        public string Id { get; set; }
        public bool Enabled { get; set; }
        public RuleLayer Layer { get; set; }
        public string Summary { get; set; }
        /// <summary>domain_suffix / domain / ip_cidr / process_name / port</summary>
        public string MatchKind { get; set; }
        public List<string> Items { get; set; }
        public string Target { get; set; }
        public DnsPolicy DnsPolicy { get; set; }

        public CustomUserRule()
        {
            Enabled = true;
            Layer = RuleLayer.S1_User;
            MatchKind = "domain_suffix";
            Items = new List<string>();
            Target = "Direct";
            DnsPolicy = DnsPolicy.Auto;
        }

        public CustomUserRule Clone()
        {
            return new CustomUserRule
            {
                Id = Id,
                Enabled = Enabled,
                Layer = Layer,
                Summary = Summary,
                MatchKind = MatchKind,
                Items = Items != null ? new List<string>(Items) : new List<string>(),
                Target = Target,
                DnsPolicy = DnsPolicy
            };
        }
    }

    /// <summary>
    /// 全部手动规则编辑的持久化集合（保存至 rule-overrides.json）
    /// </summary>
    public class RuleOverrideSet
    {
        public Dictionary<string, RuleOverrideEntry> RuleOverrides { get; set; }
        public List<CustomUserRule> CustomRules { get; set; }
        public List<string> AndroidExcludePackagesOverride { get; set; }

        public RuleOverrideSet()
        {
            RuleOverrides = new Dictionary<string, RuleOverrideEntry>(StringComparer.Ordinal);
            CustomRules = new List<CustomUserRule>();
            AndroidExcludePackagesOverride = null;
        }

        public int GetTotalOverrideCount()
        {
            int count = 0;
            foreach (var kv in RuleOverrides)
            {
                if (kv.Value != null && kv.Value.HasAnyChange()) count++;
            }
            count += CustomRules.Count;
            if (AndroidExcludePackagesOverride != null) count++;
            return count;
        }

        public bool HasOverride(string ruleId)
        {
            if (string.IsNullOrEmpty(ruleId)) return false;
            RuleOverrideEntry e;
            return RuleOverrides.TryGetValue(ruleId, out e) && e != null && e.HasAnyChange();
        }

        public RuleOverrideEntry GetOrCreateEntry(string ruleId)
        {
            RuleOverrideEntry e;
            if (!RuleOverrides.TryGetValue(ruleId, out e) || e == null)
            {
                e = new RuleOverrideEntry { RuleId = ruleId };
                RuleOverrides[ruleId] = e;
            }
            return e;
        }

        public void SetEntry(RuleOverrideEntry entry)
        {
            if (entry == null || string.IsNullOrEmpty(entry.RuleId)) return;
            if (!entry.HasAnyChange())
                RuleOverrides.Remove(entry.RuleId);
            else
                RuleOverrides[entry.RuleId] = entry;
        }

        public void ResetRule(string ruleId)
        {
            if (string.IsNullOrEmpty(ruleId)) return;
            RuleOverrides.Remove(ruleId);
        }

        public void ResetAll()
        {
            RuleOverrides.Clear();
            CustomRules.Clear();
            AndroidExcludePackagesOverride = null;
        }

        public string NextCustomRuleId()
        {
            int maxNum = 0;
            foreach (var cr in CustomRules)
            {
                if (cr != null && !string.IsNullOrEmpty(cr.Id) && cr.Id.StartsWith("USR-", StringComparison.OrdinalIgnoreCase))
                {
                    int n;
                    if (int.TryParse(cr.Id.Substring(4), out n) && n > maxNum) maxNum = n;
                }
            }
            return "USR-" + (maxNum + 1);
        }

        public RuleOverrideSet Clone()
        {
            var copy = new RuleOverrideSet();
            foreach (var kv in RuleOverrides)
            {
                if (kv.Value != null)
                    copy.RuleOverrides[kv.Key] = kv.Value.Clone();
            }
            foreach (var cr in CustomRules)
            {
                if (cr != null)
                    copy.CustomRules.Add(cr.Clone());
            }
            if (AndroidExcludePackagesOverride != null)
                copy.AndroidExcludePackagesOverride = new List<string>(AndroidExcludePackagesOverride);
            return copy;
        }

        public void SaveToFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return;

            var overridesDict = new Dictionary<string, object>();
            foreach (var kv in RuleOverrides)
            {
                var e = kv.Value;
                if (e == null || !e.HasAnyChange()) continue;
                var ed = new Dictionary<string, object>();
                if (e.Enabled.HasValue) ed["enabled"] = e.Enabled.Value;
                if (!string.IsNullOrEmpty(e.TargetOverride)) ed["target"] = e.TargetOverride;
                if (e.DnsPolicyOverride.HasValue) ed["dnsPolicy"] = (int)e.DnsPolicyOverride.Value;
                if (e.CustomItems != null) ed["items"] = ToObjList(e.CustomItems);
                overridesDict[kv.Key] = ed;
            }

            var customList = new List<object>();
            foreach (var cr in CustomRules)
            {
                if (cr == null || string.IsNullOrEmpty(cr.Id)) continue;
                customList.Add(new Dictionary<string, object>
                {
                    { "id", cr.Id },
                    { "enabled", cr.Enabled },
                    { "layer", (int)cr.Layer },
                    { "summary", cr.Summary ?? "" },
                    { "matchKind", cr.MatchKind ?? "domain_suffix" },
                    { "items", ToObjList(cr.Items ?? new List<string>()) },
                    { "target", cr.Target ?? "Direct" },
                    { "dnsPolicy", (int)cr.DnsPolicy }
                });
            }

            var root = new Dictionary<string, object>
            {
                { "schemaVersion", 2 },
                { "ruleOverrides", overridesDict },
                { "customRules", customList }
            };
            if (AndroidExcludePackagesOverride != null)
                root["androidExcludePackages"] = ToObjList(AndroidExcludePackagesOverride);

            NodeParser.WriteTextAtomic(path, JsonHelper.Format(root));
        }

        private static readonly string[] CanonicalTargets = new[]
        {
            "Direct", "Proxy", "AI", "Finance", "Media", "Telegram", "Game", "Speedtest", "REJECT"
        };

        private static readonly HashSet<string> ValidMatchKinds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "domain_suffix", "domain", "ip_cidr", "process_name", "port"
        };

        public static string NormalizeTarget(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return null;
            string t = raw.Trim();
            for (int i = 0; i < CanonicalTargets.Length; i++)
            {
                if (string.Equals(t, CanonicalTargets[i], StringComparison.OrdinalIgnoreCase))
                    return CanonicalTargets[i];
            }
            return null;
        }

        public static bool TryLoadFromFile(string path, out RuleOverrideSet loaded, out string error)
        {
            loaded = new RuleOverrideSet();
            error = null;
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                error = "文件不存在";
                return false;
            }

            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8).TrimStart('\uFEFF');
                var root = JsonHelper.Parse(raw) as Dictionary<string, object>;
                if (root == null)
                {
                    error = "JSON 根节点必须是对象 ({ ... })";
                    return false;
                }

                bool hasSchema = root.ContainsKey("ruleOverrides") ||
                                 root.ContainsKey("customRules") ||
                                 root.ContainsKey("androidExcludePackages");
                if (!hasSchema)
                {
                    error = "不是有效的规则覆盖文件（缺少 ruleOverrides / customRules / androidExcludePackages 字段）";
                    return false;
                }

                var set = new RuleOverrideSet();
                int ovSchemaVer = 1;
                if (root.ContainsKey("schemaVersion") && root["schemaVersion"] != null)
                    int.TryParse(Convert.ToString(root["schemaVersion"]), out ovSchemaVer);

                if (root.ContainsKey("ruleOverrides") && root["ruleOverrides"] is Dictionary<string, object>)
                {
                    var ovMap = (Dictionary<string, object>)root["ruleOverrides"];
                    foreach (var kv in ovMap)
                    {
                        var ed = kv.Value as Dictionary<string, object>;
                        if (ed == null) continue;
                        string ruleId = ovSchemaVer < 2 ? MigrateLegacyRuleId(kv.Key) : kv.Key;
                        var entry = new RuleOverrideEntry { RuleId = ruleId };
                        if (ed.ContainsKey("enabled") && ed["enabled"] != null)
                            entry.Enabled = NodeParser.GetBool(ed, "enabled", true);
                        string tgt = NormalizeTarget(NodeParser.GetStr(ed, "target"));
                        if (!string.IsNullOrEmpty(tgt))
                            entry.TargetOverride = tgt;
                        if (ed.ContainsKey("dnsPolicy") && ed["dnsPolicy"] != null)
                        {
                            int dp;
                            if (int.TryParse(Convert.ToString(ed["dnsPolicy"]), out dp) && dp >= 0 && dp <= 6)
                                entry.DnsPolicyOverride = (DnsPolicy)dp;
                        }
                        if (ed.ContainsKey("items") && ed["items"] is IList)
                            entry.CustomItems = ReadStringList((IList)ed["items"]);

                        if (entry.HasAnyChange())
                            set.RuleOverrides[ruleId] = entry;
                    }
                }

                if (root.ContainsKey("customRules") && root["customRules"] is IList)
                {
                    var seenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var item in (IList)root["customRules"])
                    {
                        var cd = item as Dictionary<string, object>;
                        if (cd == null) continue;
                        string id = NodeParser.GetStr(cd, "id").Trim();
                        if (string.IsNullOrEmpty(id) || !seenIds.Add(id)) continue;
                        int layerInt = 1;
                        if (cd.ContainsKey("layer") && cd["layer"] != null)
                            int.TryParse(Convert.ToString(cd["layer"]), out layerInt);
                        RuleLayer mappedLayer;
                        if (ovSchemaVer < 2)
                            mappedLayer = MigrateLegacyLayer(layerInt);
                        else
                            mappedLayer = (layerInt >= 0 && layerInt <= 4) ? (RuleLayer)layerInt : RuleLayer.S1_User;
                        int dpInt = 0;
                        if (cd.ContainsKey("dnsPolicy") && cd["dnsPolicy"] != null)
                            int.TryParse(Convert.ToString(cd["dnsPolicy"]), out dpInt);

                        string mk = NodeParser.GetStr(cd, "matchKind").Trim().ToLowerInvariant();
                        if (string.IsNullOrEmpty(mk) || !ValidMatchKinds.Contains(mk))
                            mk = "domain_suffix";
                        string normTgt = NormalizeTarget(NodeParser.GetStr(cd, "target")) ?? "Direct";

                        set.CustomRules.Add(new CustomUserRule
                        {
                            Id = id,
                            Enabled = NodeParser.GetBool(cd, "enabled", true),
                            Layer = mappedLayer,
                            Summary = NodeParser.GetStr(cd, "summary"),
                            MatchKind = mk,
                            Items = (cd.ContainsKey("items") && cd["items"] is IList) ? ReadStringList((IList)cd["items"]) : new List<string>(),
                            Target = normTgt,
                            DnsPolicy = (dpInt >= 0 && dpInt <= 6) ? (DnsPolicy)dpInt : DnsPolicy.Auto
                        });
                    }
                }

                if (root.ContainsKey("androidExcludePackages") && root["androidExcludePackages"] is IList)
                {
                    set.AndroidExcludePackagesOverride = ReadStringList((IList)root["androidExcludePackages"]);
                }

                loaded = set;
                return true;
            }
            catch (Exception ex)
            {
                error = ex.Message;
                return false;
            }
        }

        private static RuleLayer MigrateLegacyLayer(int oldLayer)
        {
            switch (oldLayer)
            {
                case 0:
                case 1: return RuleLayer.S0_System;
                case 2: return RuleLayer.S1_User;
                case 3: return RuleLayer.S3_Service;
                case 4: return RuleLayer.S2_Block;
                case 5: return RuleLayer.S3_Service;
                case 6: return RuleLayer.S4_Region;
                default: return RuleLayer.S1_User;
            }
        }

        private static string MigrateLegacyRuleId(string oldId)
        {
            if (string.IsNullOrEmpty(oldId)) return oldId;
            if (oldId.StartsWith("L0-")) return "S0-" + oldId.Substring(3);
            if (oldId.StartsWith("L1-")) return "S0-" + oldId.Substring(3);
            if (oldId.StartsWith("L2-")) return "S1-" + oldId.Substring(3);
            if (oldId.StartsWith("L3-")) return "S3-" + oldId.Substring(3);
            if (oldId.StartsWith("L4-")) return "S2-" + oldId.Substring(3);
            if (oldId.StartsWith("L5-")) return "S3-" + oldId.Substring(3);
            if (oldId.StartsWith("L6-")) return "S4-" + oldId.Substring(3);
            return oldId;
        }

        public static RuleOverrideSet LoadFromFile(string path)
        {
            RuleOverrideSet loaded;
            string err;
            return TryLoadFromFile(path, out loaded, out err) ? loaded : new RuleOverrideSet();
        }

        private static List<object> ToObjList(List<string> items)
        {
            var list = new List<object>(items.Count);
            for (int i = 0; i < items.Count; i++) list.Add(items[i]);
            return list;
        }

        private static List<string> ReadStringList(IList arr)
        {
            var list = new List<string>();
            foreach (var obj in arr)
            {
                string s = Convert.ToString(obj);
                if (!string.IsNullOrWhiteSpace(s))
                    list.Add(s.Trim());
            }
            return list;
        }
    }
}
