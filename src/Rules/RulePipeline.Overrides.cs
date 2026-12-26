using System;
using System.Collections.Generic;
using System.Linq;

namespace SingBoxMerger
{
    public static partial class RulePipeline
    {
        private static void ApplyOverrides(List<RuleSpec> rules, RuleOverrideSet ov, RuleSetSource ruleSource, bool includeDisabledForUi)
        {
            bool isSagerNet = ruleSource == RuleSetSource.SagerNetGitHub || ruleSource == RuleSetSource.SagerNetJsDelivr;
            for (int i = rules.Count - 1; i >= 0; i--)
            {
                var r = rules[i];
                RuleOverrideEntry entry;
                if (!ov.RuleOverrides.TryGetValue(r.Id, out entry) || entry == null || !entry.HasAnyChange())
                    continue;

                r.IsModified = true;
                if (entry.Enabled.HasValue)
                    r.IsDisabled = !entry.Enabled.Value;

                bool isCoreAction = r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve;
                if (!isCoreAction && !string.IsNullOrEmpty(entry.TargetOverride))
                {
                    if (string.Equals(entry.TargetOverride, "REJECT", StringComparison.OrdinalIgnoreCase))
                    {
                        r.Action = RuleAction.Reject;
                        r.Target = "REJECT";
                    }
                    else
                    {
                        if (r.Action == RuleAction.Reject) r.Action = RuleAction.Route;
                        r.Target = entry.TargetOverride;
                    }
                }

                if (!isCoreAction && entry.DnsPolicyOverride.HasValue)
                    r.DnsPolicy = entry.DnsPolicyOverride.Value;

                if (!isCoreAction && entry.CustomItems != null)
                {
                    var itemsToApply = entry.CustomItems;
                    if (r.DetectEditableItemKind() == "rule_set")
                    {
                        var filtered = new List<string>();
                        foreach (var rawTag in itemsToApply)
                        {
                            string t = (rawTag ?? "").Trim();
                            RuleSetDef def;
                            if (!RuleCatalog.RemoteSets.TryGetValue(t, out def)) continue;
                            if (isSagerNet && string.IsNullOrEmpty(def.SagerNetName)) continue;
                            filtered.Add(t);
                        }
                        itemsToApply = filtered;
                    }
                    r.ApplyEditableItems(itemsToApply);
                    bool isQuicEmpty = r.IsQuicReject && r.RuleSets.Count == 0 && r.DomainSuffixes.Count == 0;
                    if (itemsToApply.Count == 0 || isQuicEmpty || !HasAnyMatcher(r))
                    {
                        r.IsDisabled = true;
                    }
                }
            }

            foreach (var cr in ov.CustomRules)
            {
                if (cr == null || string.IsNullOrEmpty(cr.Id)) continue;
                var spec = BuildCustomRuleSpec(cr);
                if (spec == null) continue;
                if (!spec.IsDisabled && !includeDisabledForUi && !HasAnyMatcher(spec))
                    continue;

                int insertIdx = rules.Count;
                for (int i = 0; i < rules.Count; i++)
                {
                    if (rules[i].Layer > spec.Layer)
                    {
                        insertIdx = i;
                        break;
                    }
                }
                rules.Insert(insertIdx, spec);
            }

            if (!includeDisabledForUi)
                rules.RemoveAll(r => r.IsDisabled);
        }

        private static RuleSpec BuildCustomRuleSpec(CustomUserRule cr)
        {
            bool isReject = string.Equals(cr.Target, "REJECT", StringComparison.OrdinalIgnoreCase);
            var spec = new RuleSpec
            {
                Id = cr.Id,
                Layer = cr.Layer,
                Summary = string.IsNullOrWhiteSpace(cr.Summary) ? ("自定义规则 " + cr.Id) : cr.Summary.Trim(),
                InlineSetTag = "Inline-" + cr.Id,
                Scope = RuleScope.All,
                Action = isReject ? RuleAction.Reject : RuleAction.Route,
                Target = isReject ? "REJECT" : (string.IsNullOrEmpty(cr.Target) ? "Direct" : cr.Target),
                DnsPolicy = cr.DnsPolicy,
                IsCustomUserRule = true,
                IsModified = true,
                IsDisabled = !cr.Enabled,
                EditableItemKind = string.IsNullOrEmpty(cr.MatchKind) ? "domain_suffix" : cr.MatchKind
            };

            if (spec.EditableItemKind == "ip_cidr")
            {
                spec.IsIpRule = true;
                spec.MihomoNoResolve = true;
            }
            spec.ApplyEditableItems(cr.Items ?? new List<string>());
            return spec;
        }

        private static bool HasAnyMatcher(RuleSpec r)
        {
            if (r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve)
                return true;
            return r.IpIsPrivate ||
                   r.RuleSets.Count > 0 ||
                   r.Domains.Count > 0 ||
                   r.DomainSuffixes.Count > 0 ||
                   r.IpCidrs.Count > 0 ||
                   r.Ports.Count > 0 ||
                   r.ProcessNames.Count > 0 ||
                   !string.IsNullOrEmpty(r.ClashMode) ||
                   !string.IsNullOrEmpty(r.Protocol);
        }

        /// <summary>
        /// v5.0 4 条顺序铁律代码断言（每次编译自动执行）
        /// </summary>
        public static void ValidateInvariants(CompiledPipeline pipeline)
        {
            if (pipeline == null || pipeline.Rules == null)
                throw new InvalidOperationException("Pipeline is null.");

            // 铁律 1：5 层单调递增（S0 <= S1 <= S2 <= S3 <= S4）
            for (int i = 1; i < pipeline.Rules.Count; i++)
            {
                if (pipeline.Rules[i].Layer < pipeline.Rules[i - 1].Layer)
                {
                    throw new InvalidOperationException(string.Format(
                        "Law 1 violated: rule '{0}' ({1}) appears after '{2}' ({3}).",
                        pipeline.Rules[i].Id, pipeline.Rules[i].Layer,
                        pipeline.Rules[i - 1].Id, pipeline.Rules[i - 1].Layer));
                }
            }

            // 铁律 2：S2 拦截层先于 S3 业务层；S3 内例外紧贴其母规则之前
            int idxAdsRemote = FindActiveIndex(pipeline.Rules, "S2-block-ads-remote");
            int idxAdsLite = FindActiveIndex(pipeline.Rules, "S2-block-ads-lite");
            int idxAds = idxAdsRemote >= 0 ? idxAdsRemote : idxAdsLite;

            int idxWinCnApps = FindActiveIndex(pipeline.Rules, "S3-win-cn-apps");
            int idxCnExc = FindActiveIndex(pipeline.Rules, "S3-cn-exceptions");
            int idxAi = FindActiveIndex(pipeline.Rules, "S3-service-ai-set");
            int idxCnVendor = FindActiveIndex(pipeline.Rules, "S3-cn-vendor-sets");
            int idxAppleAiGeo = FindActiveIndex(pipeline.Rules, "S3-ios-apple-ai-geo");
            int idxAppleLoc = FindActiveIndex(pipeline.Rules, "S3-ios-apple-push-loc");
            int idxGames = FindActiveIndex(pipeline.Rules, "S3-service-game-set");

            if (idxWinCnApps >= 0 && idxAds >= 0 && idxWinCnApps < idxAds)
                throw new InvalidOperationException("Law 2 violated: S3-win-cn-apps must follow S2 ad-block.");
            if (idxWinCnApps >= 0 && idxAi >= 0 && idxWinCnApps > idxAi)
                throw new InvalidOperationException("Law 2 violated: S3-win-cn-apps must precede S3-service-ai-set.");
            if (idxAi >= 0 && idxCnExc >= 0 && idxCnExc > idxAi)
                throw new InvalidOperationException("Law 2 violated: S3-cn-exceptions must precede S3-service-ai-set.");
            if (idxAi >= 0 && idxCnVendor >= 0 && idxAi > idxCnVendor)
                throw new InvalidOperationException("Law 2 violated: S3-service-ai-set must precede S3-cn-vendor-sets.");
            if (idxAppleAiGeo >= 0 && idxAppleLoc >= 0 && idxAppleAiGeo > idxAppleLoc)
                throw new InvalidOperationException("Law 2 violated: gspe1-ssl.ls.apple.com must precede ls.apple.com.");
            if (idxGames >= 0 && idxCnVendor >= 0 && idxCnVendor > idxGames)
                throw new InvalidOperationException("Law 2 violated: GeoSite-Games-CN must precede GeoSite-Games.");

            // 铁律 3：S4 域名规则全部先于 TG 纯 IP 与 GeoIP-CN，且 sing-box 含前置 resolve
            int idxGeoSiteCn = FindActiveIndex(pipeline.Rules, "S4-region-cn-domain");
            int idxGeoSiteNonCn = FindActiveIndex(pipeline.Rules, "S4-region-noncn-domain");
            int idxTgIp = FindActiveIndex(pipeline.Rules, "S4-region-tg-ip");
            if (idxTgIp < 0) idxTgIp = FindActiveIndex(pipeline.Rules, "S4-region-tg-ip-fallback");
            int idxResolve = FindActiveIndex(pipeline.Rules, "S4-region-resolve");
            int idxGeoIpCn = FindActiveIndex(pipeline.Rules, "S4-region-cn-ip");
            if (idxTgIp >= 0)
            {
                if (idxGeoSiteCn >= 0 && idxTgIp < idxGeoSiteCn)
                    throw new InvalidOperationException("Law 3 violated: Telegram IP rule must follow CN domain rule.");
                if (idxGeoSiteNonCn >= 0 && idxTgIp < idxGeoSiteNonCn)
                    throw new InvalidOperationException("Law 3 violated: Telegram IP rule must follow GeoSite-NonCN.");
                if (idxResolve >= 0 && idxTgIp > idxResolve)
                    throw new InvalidOperationException("Law 3 violated: Telegram IP rule must precede S4-region-resolve.");
            }
            if (idxGeoSiteCn >= 0 && idxGeoIpCn >= 0 && idxGeoSiteCn > idxGeoIpCn)
                throw new InvalidOperationException("Law 3 violated: CN domain rule must precede GeoIP-CN.");
            if (idxGeoSiteNonCn >= 0 && idxGeoIpCn >= 0 && idxGeoSiteNonCn > idxGeoIpCn)
                throw new InvalidOperationException("Law 3 violated: GeoSite-NonCN must precede GeoIP-CN.");
            if (!pipeline.IsMihomo && idxGeoIpCn >= 0 && idxResolve >= 0 && idxResolve > idxGeoIpCn)
                throw new InvalidOperationException("Law 3 violated: sing-box must insert resolve before GeoIP-CN.");

            // 铁律 4：所有激活规则引用的远程 rule_set 均已注册在 RequiredRuleSets 中
            var declared = new HashSet<string>(pipeline.RequiredRuleSets.Select(s => s.Tag), StringComparer.Ordinal);
            foreach (var r in pipeline.Rules)
            {
                if (r.IsDisabled) continue;
                foreach (var rs in r.RuleSets)
                {
                    if (!declared.Contains(rs))
                        throw new InvalidOperationException("Law 4 violated: undeclared rule_set " + rs);
                }
            }
        }

        private static int FindActiveIndex(List<RuleSpec> rules, string id)
        {
            for (int i = 0; i < rules.Count; i++)
            {
                if (rules[i].Id == id && !rules[i].IsDisabled) return i;
            }
            return -1;
        }
    }
}
