using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    public class RuleSetDef
    {
        public string Tag { get; set; }
        public bool IsGeoIp { get; set; }
        public string MetaCubeXName { get; set; }
        public string SagerNetName { get; set; }
        public bool IsDustinWin { get; set; }
        public string Interval { get; set; }
        public string LiteInterval { get; set; }
        public int MihomoIntervalSec { get; set; }
        public RuleProfileTier MinTier { get; set; }
        public string Description { get; set; }
    }

    /// <summary>
    /// 统一规则目录：收口全部远程规则集与 3 张高内聚内联表（Guard / Service / Platform）
    /// </summary>
    public static class RuleCatalog
    {
        // ==================== 1. 远程规则集目录（精简档 6~7 / 均衡档 ~15 / 全能档 ~18） ====================

        public static readonly Dictionary<string, RuleSetDef> RemoteSets = new Dictionary<string, RuleSetDef>(StringComparer.Ordinal)
        {
            // 核心（所有档位）
            { "GeoSite-Private", new RuleSetDef { Tag = "GeoSite-Private", IsGeoIp = false, MetaCubeXName = "private", SagerNetName = "private", Interval = "7d", LiteInterval = "7d", MihomoIntervalSec = 604800, MinTier = RuleProfileTier.Lite, Description = "局域网与保留私有域名" } },
            { "GeoSite-CN-Lite", new RuleSetDef { Tag = "GeoSite-CN-Lite", IsGeoIp = false, MetaCubeXName = "cn-lite", SagerNetName = "cn-lite", IsDustinWin = true, Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "DustinWin 精简国内库（34KB，仅 v2fly/cn，专供 iOS 与精简档）" } },
            { "GeoSite-CN", new RuleSetDef { Tag = "GeoSite-CN", IsGeoIp = false, MetaCubeXName = "cn", SagerNetName = "cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "中国大陆域名库（完整版）" } },
            { "GeoIP-CN", new RuleSetDef { Tag = "GeoIP-CN", IsGeoIp = true, MetaCubeXName = "cn", SagerNetName = "cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "中国大陆 IP 段" } },
            { "GeoSite-Apple-CN", new RuleSetDef { Tag = "GeoSite-Apple-CN", IsGeoIp = false, MetaCubeXName = "apple-cn", SagerNetName = "apple@cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "苹果中国大陆 CDN 与服务" } },
            { "GeoSite-Microsoft-CN", new RuleSetDef { Tag = "GeoSite-Microsoft-CN", IsGeoIp = false, MetaCubeXName = "microsoft@cn", SagerNetName = "microsoft@cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "微软中国大陆 CDN 与服务" } },
            { "GeoSite-AI", new RuleSetDef { Tag = "GeoSite-AI", IsGeoIp = false, MetaCubeXName = "category-ai-!cn", SagerNetName = "category-ai-!cn", Interval = "1d", LiteInterval = "3d", MihomoIntervalSec = 86400, MinTier = RuleProfileTier.Lite, Description = "海外 AI 服务（OpenAI/Claude/Gemini 等）" } },
            { "GeoSite-Apple-Intelligence", new RuleSetDef { Tag = "GeoSite-Apple-Intelligence", IsGeoIp = false, MetaCubeXName = "apple-intelligence", SagerNetName = "apple-intelligence", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Lite, Description = "iOS Apple Intelligence 域名" } },

            // 均衡档（Balanced+）
            { "GeoSite-NonCN", new RuleSetDef { Tag = "GeoSite-NonCN", IsGeoIp = false, MetaCubeXName = "geolocation-!cn", SagerNetName = "geolocation-!cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "海外非中国域名库" } },
            { "GeoSite-Ads", new RuleSetDef { Tag = "GeoSite-Ads", IsGeoIp = false, MetaCubeXName = "category-ads-all", SagerNetName = "category-ads-all", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "全量广告与追踪域名库" } },
            { "GeoSite-Telegram", new RuleSetDef { Tag = "GeoSite-Telegram", IsGeoIp = false, MetaCubeXName = "telegram", SagerNetName = "telegram", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "Telegram 域名" } },
            { "GeoIP-Telegram", new RuleSetDef { Tag = "GeoIP-Telegram", IsGeoIp = true, MetaCubeXName = "telegram", SagerNetName = "", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "Telegram IP 段（MetaCubeX）" } },
            { "GeoSite-YouTube", new RuleSetDef { Tag = "GeoSite-YouTube", IsGeoIp = false, MetaCubeXName = "youtube", SagerNetName = "youtube", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "YouTube 流媒体" } },
            { "GeoSite-Netflix", new RuleSetDef { Tag = "GeoSite-Netflix", IsGeoIp = false, MetaCubeXName = "netflix", SagerNetName = "netflix", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "Netflix 流媒体" } },
            { "GeoSite-Disney", new RuleSetDef { Tag = "GeoSite-Disney", IsGeoIp = false, MetaCubeXName = "disney", SagerNetName = "disney", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "Disney+ 流媒体" } },
            { "GeoSite-TikTok", new RuleSetDef { Tag = "GeoSite-TikTok", IsGeoIp = false, MetaCubeXName = "tiktok", SagerNetName = "tiktok", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Balanced, Description = "TikTok 国际版" } },

            // 全能档（Full）
            { "GeoSite-Games-CN", new RuleSetDef { Tag = "GeoSite-Games-CN", IsGeoIp = false, MetaCubeXName = "category-games@cn", SagerNetName = "category-games@cn", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Full, Description = "游戏国区与国内 CDN" } },
            { "GeoSite-Games", new RuleSetDef { Tag = "GeoSite-Games", IsGeoIp = false, MetaCubeXName = "category-games", SagerNetName = "category-games", Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Full, Description = "游戏国际区（含 Steam 等）" } },
            { "GeoSite-CN-Extra", new RuleSetDef { Tag = "GeoSite-CN-Extra", IsGeoIp = false, MetaCubeXName = "cn", SagerNetName = "cn", IsDustinWin = true, Interval = "3d", LiteInterval = "7d", MihomoIntervalSec = 259200, MinTier = RuleProfileTier.Full, Description = "DustinWin 增强国内直连库（替代 GeoSite-CN，仅全能档 & 非 iOS）" } }
        };

        // ==================== 2. L0 系统层内联名单 ====================

        public static string[] CaptivePortalSuffixes = new[]
        {
            "captive.apple.com",
            "msftconnecttest.com",
            "msftncsi.com",
            "detectportal.firefox.com",
            "connect.rom.miui.com",
            "connectivitycheck.platform.hicloud.com",
            "connectivitycheck.platform.hihonorcloud.com",
            "wifi.vivo.com.cn",
            "conn1.oppomobile.com",
            "conn2.oppomobile.com",
            "conn1.coloros.com",
            "conn2.coloros.com"
        };

        public static string[] NtpDomainSuffixes = new[]
        {
            "ntp.org",
            "time.windows.com",
            "time.apple.com",
            "time.asia.apple.com",
            "time.euro.apple.com",
            "time.cloudflare.com",
            "ntp.aliyun.com",
            "ntp.tencent.com",
            "ntp.ntsc.ac.cn"
        };

        public static string[] LocalPrivateDomainSuffixes = new[]
        {
            "local",
            "lan",
            "arpa"
        };

        // ==================== 3. 表一：Guard 保护表（L3，紧贴去广告之前，防误杀） ====================

        /// <summary>国内防误杀保护名单（仅限定位/A-GPS、微信/支付宝/银联/12306、运营商一键登录、验证码、剪映与创作者后台）</summary>
        public static string[] GuardDirectSuffixes = new[]
        {
            // 定位与 A-GPS
            "amap.com", "autonavi.com", "gaode.com",
            "amdc.m.taobao.com", "amdcopen.m.taobao.com",
            "map.baidu.com", "lbsyun.baidu.com",
            "map.qq.com", "lbs.gtimg.com",
            "qxwz.com", "findcm.com", "lbs.hicloud.com", "supl.bd-lbs.com",
            // 微信 / 支付宝 / 银联 / 12306
            "servicewechat.com", "wx.qq.com", "weixin.qq.com", "qpic.cn", "qlogo.cn", "weixinbridge.com", "tenpay.com",
            "alipay.com", "alipayobjects.com", "alipaydns.com",
            "12306.cn", "95516.com", "unionpay.com", "cup.com.cn",
            // 运营商一键登录 / 验证码（防误杀滑块）/ 短链 / 创作者后台
            "cmpassport.com", "id6.me", "wostore.cn",
            "geetest.com", "captcha.qq.com", "turing.captcha.qcloud.com",
            "dun.163.com", "cstaticdun.126.net", "cf.aliyun.com",
            "b23.tv",
            "jianying.com", "ulikecam.com", "capcut.cn", "creator.douyin.com", "cp.kuaishou.com"
        };

        /// <summary>海外通用登录/SDK/验证码防误杀名单（L3 -> Proxy）</summary>
        public static string[] GuardProxySuffixes = new[]
        {
            "login.microsoftonline.com",
            "login.live.com",
            "msauth.net",
            "msftauth.net",
            "firebaseinstallations.googleapis.com",
            "services.googleapis.cn",
            "recaptcha.google.cn",
            "recaptcha.net",
            // 通用人机验证跟随 Proxy 主站 IP，避免多节点下香港主站 + 美国验证码引发死循环
            "challenges.cloudflare.com",
            "hcaptcha.com"
        };

        /// <summary>海外 AI 防误杀名单（L3 -> AI，防落入广告拦截或香港节点）</summary>
        public static string[] GuardAiSuffixes = new[]
        {
            "ab.chatgpt.com",
            "statsig.anthropic.com",
            "arkoselabs.com",
            "funcaptcha.com"
        };

        /// <summary>海外金融风控防误杀名单（L3 -> Finance）</summary>
        public static string[] GuardFinanceSuffixes = new[]
        {
            "m.stripe.com",
            "m.stripe.network",
            "q.stripe.com",
            "r.stripe.com",
            "js.stripe.com"
        };

        /// <summary>海外流媒体播放记录防误杀名单（L3 -> Media）</summary>
        public static string[] GuardMediaSuffixes = new[]
        {
            "s.youtube.com",
            "video-stats.l.google.com"
        };

        // ==================== 4. L4 拦截层内联名单（精简档广告 + QUIC 降级） ====================

        /// <summary>精简档（Lite）零内存内联广告拦截（覆盖主流移动/网页广告 SDK）</summary>
        public static string[] LiteAdSuffixes = new[]
        {
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
            "app-measurement.com", "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com",
            "gdt.qq.com", "ad.qq.com", "adsmind.ugdtimg.com", "applovin.com",
            "unityads.unity3d.com", "vungle.com", "pangle.io", "ironsrc.com", "umeng.com",
            // 常见网页与追踪广告 SDK（零内存成本补充，提升 iOS/Lite 档拦截率）
            "google-analytics.com", "analytics.google.com",
            "pos.baidu.com", "cpro.baidu.com", "hm.baidu.com",
            "ads.tiktok.com", "analytics.tiktok.com",
            "hotjar.com", "adnxs.com", "criteo.com", "taboola.com", "outbrain.com",
            "amazon-adsystem.com", "ads-twitter.com"
        };

        /// <summary>YouTube / Google QUIC 降级内联后缀（解耦 GeoSite-Google，避免无谓加载大体积规则集）</summary>
        public static string[] QuicDowngradeSuffixes = new[]
        {
            "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com",
            "google.com", "googleapis.com", "gstatic.com"
        };

        /// <summary>常见国内 App HTTPDNS 域名（拦截后自动回退系统 DNS，不伤 223.5.5.5/119.29.29.29 等常规 DNS）</summary>
        public static string[] HttpDnsSuffixes = new[]
        {
            "httpdns.alicdn.com", "httpdns.n.netease.com", "httpdns.meituan.com",
            "httpdns.push.oppomobile.com", "httpdns.baidubce.com",
            "httpdns-api.aliyuncs.com", "httpdns-sc.aliyuncs.com",
            "httpdns.bilivideo.com", "httpdns.c.cdnhwc2.com",
            "dns.weixin.qq.com.cn", "dns.weixin.qq.com",
            "httpdns.volcengineapi.com", "httpdns.jd.com"
        };

        /// <summary>常见国内 App HTTPDNS 专用 IP（严禁加入 119.29.29.29 / 223.5.5.5 / 1.12.12.12 等公网常规 DNS）</summary>
        public static string[] HttpDnsIps = new[]
        {
            "203.107.1.1/32", "203.107.1.33/32", "203.107.1.34/32",
            "119.29.29.98/32", "119.29.29.99/32", "182.254.116.116/32"
        };

        /// <summary>Spotify 音乐流媒体内联后缀（并入 Media 组，方便跨区解锁）</summary>
        public static string[] ServiceSpotifySuffixes = new[]
        {
            "spotify.com", "scdn.co", "spotifycdn.com", "spoti.fi"
        };

        /// <summary>当 GeoSite-YouTube 已启用时的 QUIC 降级 Google 内联后缀（避免重复展开 5 条 YouTube 后缀）</summary>
        public static string[] QuicGoogleOnlySuffixes = new[]
        {
            "google.com", "googleapis.com", "gstatic.com"
        };

        // ==================== 5. 表二：Service 服务表（L5 国区例外 + 海外服务内联补充） ====================

        /// <summary>L5 国区例外与高频直连补充（位于去广告之后、海外 AI/Media/NonCN 之前）</summary>
        public static string[] ServiceCnExceptions = new[]
        {
            // 阿里卖家 (AliSupplier) / 阿里巴巴国际站（排在去广告之后，不放行广告子域）
            "alibaba.com", "alicdn.com", "alibabagroup.com", "1688.com",
            // 国产 AI（排在海外 AI 组之前，防 deepseek / kimi / qwen 误走代理）
            "deepseek.com", "doubao.com", "moonshot.cn", "kimi.ai", "kimi.com",
            "qwen.ai", "tongyi.aliyun.com", "qianwen.aliyun.com",
            "minimaxi.com", "hailuoai.com", "zhipuai.cn", "stepfun.com",
            "hunyuan.tencent.com", "ima.qq.com", "yiyan.baidu.com", "xinghuo.xfyun.cn",
            "siliconflow.cn", "volces.com", "volcengine.com",
            "coze.cn", "chatglm.cn", "bigmodel.cn", "yuanbao.tencent.com",
            // 抖音纯国内 CDN（绝不放泛根域 bytedance.com 等，防抢 TikTok）
            "douyin.com", "iesdouyin.com", "douyincdn.com", "douyinpic.com",
            "douyinvod.com", "douyinstatic.com", "amemv.com", "bytecdn.cn", "zjcdn.com",
            // 快手与视频上传 CDN
            "kuaishou.com", "kwaicdn.com", "kwimgs.com", "yximgs.com",
            "gifshow.com", "ksapisrv.com", "chenzhongtech.com", "kwaizt.com",
            // B站 / 小红书 / 办公 / 远控 / 网盘 / 京东静态资源
            "bilibili.com", "bilivideo.com", "bilivideo.cn", "hdslb.com", "biliapi.net", "biliapi.com",
            "xiaohongshu.com", "xhscdn.com", "xhscdn.net",
            "meeting.qq.com", "docs.qq.com", "dingtalk.com",
            "feishu.cn", "feishucdn.com", "wps.cn", "wpscdn.cn", "kdocs.cn", "yuque.com",
            "todesk.com", "oray.com", "oray.net",
            "alipan.com", "aliyundrive.com", "quark.cn", "360buyimg.com",
            // 国区 Apple Music 音频流直连（icloud-content.com 交由 GeoSite-Apple-CN 判定，防拖慢外区 Apple ID）
            "aod.itunes.apple.com", "audio-ssl.itunes.apple.com", "mvod.itunes.apple.com",
            // Windows Store / 系统更新大体积下载 CDN 直连（商店目录仍交由常规策略，避免应用安装包消耗代理流量）
            "dl.delivery.mp.microsoft.com", "tlu.dl.delivery.mp.microsoft.com",
            "storeedgefd.dsx.mp.microsoft.com", "download.windowsupdate.com"
        };

        /// <summary>Steam 国区下载 CDN 补充（并入游戏国区直连，取代独立的 GeoSite-Steam-CN）</summary>
        public static string[] ServiceSteamCnSuffixes = new[]
        {
            "steamserver.net",
            "steamcontent.com",
            "dl.steam.clngaa.com",
            "st.dl.eccdnx.com",
            "st.dl.bscstorage.net",
            "wmsjsteam.com",
            "csgo.wmsj.cn",
            "dota2.wmsj.cn"
        };

        /// <summary>Steam 国际站补充（并入 Game 组，取代独立的 GeoSite-Steam）</summary>
        public static string[] ServiceSteamGlobalSuffixes = new[]
        {
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamgames.com",
            "steamusercontent.com"
        };

        /// <summary>AI 与 AI 编程服务内联补充（L5 -> AI）</summary>
        public static string[] ServiceAiSuffixes = new[]
        {
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com", "sora.com",
            "claude.ai", "claude.com", "claudeusercontent.com", "anthropic.com",
            "copilot.microsoft.com", "sydney.bing.com",
            "gemini.google.com", "aistudio.google.com", "ai.google.dev", "generativelanguage.googleapis.com",
            "alkalimakersuite-pa.clients6.google.com", "proactivebackend-pa.googleapis.com",
            "notebooklm.google.com", "notebooklm.google", "labs.google", "deepmind.google", "jules.google.com",
            "antigravity.google", "cloudcode-pa.googleapis.com", "vertexai.googleapis.com", "aiplatform.googleapis.com",
            "githubcopilot.com", "copilot.github.com", "cursor.sh", "cursor.com", "cursor-cdn.com",
            "codeium.com", "windsurf.com", "codeiumdata.com", "augmentcode.com", "trae.ai",
            "manus.im", "lovable.dev", "bolt.new", "replit.com",
            "perplexity.ai", "pplx.ai", "x.ai", "grok.com", "openrouter.ai", "mistral.ai",
            "groq.com", "cohere.com", "poe.com", "huggingface.co", "hf.co",
            "together.ai", "fireworks.ai", "replicate.com",
            "elevenlabs.io", "suno.com", "midjourney.com", "v0.dev",
            "runwayml.com", "klingai.com", "luma.ai", "ideogram.ai",
            // OpenAI 等 AI/金融站常用 FunCaptcha 人机验证（通用 Turnstile/hCaptcha 已归入 GuardProxySuffixes 防多节点 IP 不一致死循环）
            "arkoselabs.com", "funcaptcha.com"
        };

        /// <summary>海外金融与支付服务内联名单（L5 -> Finance，已合并 PayPal/券商/银行/交易所）</summary>
        public static string[] ServiceFinanceSuffixes = new[]
        {
            "paypal.com", "paypalobjects.com", "paypal.me",
            "stripe.com", "stripe.network", "stripecdn.com",
            "wise.com", "transferwise.com", "payoneer.com", "revolut.com", "airwallex.com", "mercury.com",
            "adyen.com", "braintreegateway.com", "braintree-api.com",
            "paddle.com", "lemonsqueezy.com", "fastspring.com", "venmo.com",
            "interactivebrokers.com", "ibkr.com", "schwab.com", "fidelity.com",
            "futunn.com", "moomoo.com", "tigerbrokers.com",
            "hsbc.com", "chase.com", "citibank.com",
            "binance.com", "okx.com", "bybit.com", "coinbase.com"
        };

        /// <summary>测速服务内联小名单（L5 -> Speedtest，取代独立远程集）</summary>
        public static string[] ServiceSpeedtestSuffixes = new[]
        {
            "speedtest.net",
            "ooklaserver.net",
            "fast.com",
            "speed.cloudflare.com",
            "librespeed.org",
            "nperf.com",
            "speedtestcustom.com"
        };

        /// <summary>SagerNet 官方源下 Telegram IP 兜底段</summary>
        public static readonly string[] TelegramFallbackCidrs = new[]
        {
            "91.105.192.0/23", "91.108.4.0/22", "91.108.8.0/22", "91.108.12.0/22",
            "91.108.16.0/22", "91.108.20.0/22", "91.108.56.0/22", "149.154.160.0/20",
            "185.76.151.0/24", "2001:67c:4e8::/48", "2001:b28:f23c::/48",
            "2001:b28:f23d::/48", "2001:b28:f23f::/48", "2a0a:f280::/32"
        };

        // ==================== 6. 表三：Platform 平台表（平台专属差异全部收口于此） ====================

        /// <summary>Windows BT/PT 下载器与国内网盘直连进程（独立分组，可在蓝图中单独启停/编辑）</summary>
        public static string[] WindowsDirectProcesses = new[]
        {
            "qbittorrent.exe", "aria2c.exe", "transmission-qt.exe", "transmission-daemon.exe",
            "BitComet.exe", "uTorrent.exe", "BitTorrent.exe",
            "Thunder.exe", "ThunderPlatform.exe", "DownloadSDKServer.exe", "XLDownload.exe", "Motrix.exe",
            "BaiduNetdisk.exe", "BaiduNetdiskHost.exe", "aDrive.exe",
            "115.exe", "115wangpan.exe",
            "QuarkCloudDrive.exe", "eCloud.exe", "Weiyun.exe", "Pan123.exe"
        };

        /// <summary>Windows 国内常用软件进程直连组（腾讯/阿里/字节/快手/B站/网易/WPS/影音与远控；不含浏览器与国际版 Lark）</summary>
        public static string[] WindowsCnAppProcesses = new[]
        {
            // 腾讯系（微信 / 企业微信 / QQ / TIM / 腾讯文档 / 腾讯会议 / 音乐视频 / WeGame；不含 WeChatAppEx.exe 防 PC 微信内置浏览器打不开外链）
            "WeChat.exe", "Weixin.exe", "WeChatPlayer.exe", "WeChatOCR.exe",
            "WXWork.exe", "WXWorkWeb.exe",
            "QQ.exe", "QQNT.exe", "TIM.exe",
            "TencentDocs.exe", "wemeetapp.exe", "QQMusic.exe", "QQLive.exe", "TenVideo.exe",
            "WeGame.exe", "tgp_daemon.exe",
            // 阿里系（钉钉 / 阿里卖家 / 千牛 / 旺旺 / 阿里郎 / 优酷）
            "DingTalk.exe", "DingTalkLauncher.exe",
            "AliSupplier.exe", "AliWorkbench.exe", "AliIM.exe", "wwbizsrv.exe", "AliLang.exe",
            "YoukuDesktop.exe",
            // 字节系（抖音 / 直播伴侣 / 剪映 / 飞书 / 豆包 / 汽水音乐；不含国际版 Lark.exe）
            "Douyin.exe", "DouyinLive.exe", "WebcastMate.exe", "JianyingPro.exe",
            "Feishu.exe", "Doubao.exe", "SodaMusic.exe",
            // 快手 / B站 / 小红书 / 网易 / WPS / 国产 AI 客户端 / 影音直播与远控
            "KsLive.exe", "Kwai.exe",
            "bilibili.exe", "Bcut.exe", "livehime.exe",
            "Xiaohongshu.exe", "Kimi.exe", "Yuanbao.exe", "ima.exe", "Yuque.exe", "WeRead.exe",
            "cloudmusic.exe", "MailMaster.exe", "YoudaoDict.exe", "YoudaoNote.exe",
            "wps.exe", "wpsoffice.exe", "et.exe", "wpp.exe", "wpscloudsvr.exe", "ksolaunch.exe",
            "KuGou.exe", "KwMusic.exe", "Ximalaya.exe", "QyClient.exe", "QyPlayer.exe", "MGTV.exe",
            "HuyaClient.exe", "DouyuLive.exe",
            "uu.exe", "uu_accelerator.exe", "GameViewer.exe",
            "ToDesk.exe", "SunloginClient.exe"
        };

        public static string[] AndroidGoogleRealIpDomains = new[]
        {
            "mtalk.google.com",
            "alt1-mtalk.google.com", "alt2-mtalk.google.com", "alt3-mtalk.google.com", "alt4-mtalk.google.com",
            "alt5-mtalk.google.com", "alt6-mtalk.google.com", "alt7-mtalk.google.com", "alt8-mtalk.google.com",
            "mtalk4.google.com", "clients3.google.com", "supl.google.com",
            "services.googleapis.cn", "xn--ngstr-lra8j.com",
            "connectivitycheck.gstatic.com", "connectivitycheck.android.com"
        };

        public static string[] AndroidXtraSuffixes = new[]
        {
            "izatcloud.net",
            "xtracloud.net"
        };

        public static readonly int[] AndroidFcmPorts = new[] { 5228, 5229, 5230 };

        public static string[] AndroidExcludePackages = new[]
        {
            // Captive Portal 登录器
            "com.android.captiveportallogin", "com.google.android.captiveportallogin",
            // 系统级网络定位服务
            "com.amap.android.location", "com.baidu.map.location", "com.tencent.android.location",
            "com.oplus.location", "com.coloros.location", "com.vivo.location",
            "com.xiaomi.metoknlp", "com.xiaomi.location.fused",
            "com.huawei.lbs", "com.hihonor.lbs", "com.sec.location.nsflp2",
            // 导航与出行
            "com.autonavi.minimap", "com.baidu.BaiduMap", "com.tencent.map",
            "com.sdu.didi.psnger", "com.sankuai.meituan", "me.ele",
            // 视频剪辑
            "com.lemon.lv", "com.kwai.videoeditor",
            // 购物 / 社交短视频 / 商旅（不默认绕过微信 com.tencent.mm / QQ com.tencent.mobileqq，防内置浏览器打不开外链）
            "com.taobao.taobao", "com.taobao.idlefish", "com.alibaba.wireless", "com.jingdong.app.mall",
            "com.xunmeng.pinduoduo", "com.shizhuang.duapp", "com.wudaokou.hippo",
            "com.cainiao.wireless", "com.sf.activity",
            "com.xingin.xhs", "com.ss.android.ugc.aweme", "tv.danmaku.bili", "com.smile.gifmaker",
            "com.sina.weibo", "com.zhihu.android",
            "ctrip.android.view", "com.dianping.v1", "com.taobao.trip", "com.Qunar",
            "com.umetrip.android.msky.app", "com.jingyao.easybike",
            // 大流量音视频 / 音乐 / 直播（含国区 Apple Music）
            "com.netease.cloudmusic", "com.tencent.qqmusic", "com.kugou.android", "com.ximalaya.ting.android",
            "com.apple.android.music", "com.tencent.qqlive", "com.qiyi.video", "com.youku.phone",
            "com.hunantv.imgo.activity", "com.duowan.kiwi", "air.tv.douyu.android",
            // 网盘 / 办公协作
            "com.baidu.netdisk", "com.alicloud.databox", "com.alibaba.android.rimet",
            "com.ss.android.lark", "com.tencent.wework", "com.tencent.wemeet.app", "cn.wps.moffice_eng",
            // 金融支付 / 数字人民币 / 医保 / 运营商 / 政务
            "com.eg.android.AlipayGphone", "com.unionpay", "cn.gov.pbc.dcep",
            "com.chinamworld.main", "com.icbc", "com.chinamworld.bocmbci",
            "com.android.bankabc", "cmb.pb", "com.cmbchina.ccd.pluto.cmbActivity",
            "com.bankcomm.Bankcomm", "com.yitong.mbank.psbc", "com.pingan.paces.ccms",
            "com.cib.cibmb", "cn.com.spdb.mobilebank.per", "cn.com.cmbc.newmbank",
            "com.ecitic.bank.mobile", "com.cebbank.mobile.cemb", "com.cgbchina.xpt",
            "com.tmri.app.main", "cn.gov.tax.its", "cn.hsa.app", "com.MobileTicket",
            "com.greenpoint.android.mc10086.activity", "com.sinovatech.unicom.ui", "com.ct.client"
        };

        public static string[] IosPrivateRelayDomains = new[]
        {
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "mask-api.icloud.com",
            // iOS / macOS 系统 DoH 与 Private Relay 变体（切勿误封 apple-relay.*，它是 Apple Intelligence PCC 必需域名）
            "doh.dns.apple.com",
            "mask.apple-dns.net"
        };

        public static string[] IosAppleIntelligenceGeoDomains = new[]
        {
            "gspe1-ssl.ls.apple.com"
        };

        public static string[] IosAppleDirectSuffixes = new[]
        {
            "push.apple.com",
            "ls.apple.com"
        };

        public static readonly string[] IosApnsCidrs = new[] { "17.0.0.0/8" };
        public static readonly int[] IosApnsPorts = new[] { 5223, 2197 };

        // ==================== 6.5 v5.0 外置 rules-catalog.json 热加载与防误杀聚合 ====================

        private static readonly Dictionary<string, string[]> BuiltInDefaults = CaptureCurrentCatalog();
        public static string ExternalCatalogPath { get; private set; }

        private static Dictionary<string, string[]> CaptureCurrentCatalog()
        {
            return new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
            {
                { "captivePortalSuffixes", (string[])CaptivePortalSuffixes.Clone() },
                { "ntpDomainSuffixes", (string[])NtpDomainSuffixes.Clone() },
                { "localPrivateDomainSuffixes", (string[])LocalPrivateDomainSuffixes.Clone() },
                { "adAllowlistDirect", (string[])GuardDirectSuffixes.Clone() },
                { "adAllowlistProxy", (string[])GuardProxySuffixes.Clone() },
                { "adAllowlistAi", (string[])GuardAiSuffixes.Clone() },
                { "adAllowlistFinance", (string[])GuardFinanceSuffixes.Clone() },
                { "adAllowlistMedia", (string[])GuardMediaSuffixes.Clone() },
                { "liteAdSuffixes", (string[])LiteAdSuffixes.Clone() },
                { "quicDowngradeSuffixes", (string[])QuicDowngradeSuffixes.Clone() },
                { "quicGoogleOnlySuffixes", (string[])QuicGoogleOnlySuffixes.Clone() },
                { "httpDnsSuffixes", (string[])HttpDnsSuffixes.Clone() },
                { "httpDnsIps", (string[])HttpDnsIps.Clone() },
                { "serviceSpotifySuffixes", (string[])ServiceSpotifySuffixes.Clone() },
                { "serviceCnExceptions", (string[])ServiceCnExceptions.Clone() },
                { "serviceSteamCnSuffixes", (string[])ServiceSteamCnSuffixes.Clone() },
                { "serviceSteamGlobalSuffixes", (string[])ServiceSteamGlobalSuffixes.Clone() },
                { "serviceAiSuffixes", (string[])ServiceAiSuffixes.Clone() },
                { "serviceFinanceSuffixes", (string[])ServiceFinanceSuffixes.Clone() },
                { "serviceSpeedtestSuffixes", (string[])ServiceSpeedtestSuffixes.Clone() },
                { "windowsDirectProcesses", (string[])WindowsDirectProcesses.Clone() },
                { "windowsCnAppProcesses", (string[])WindowsCnAppProcesses.Clone() },
                { "androidGoogleRealIpDomains", (string[])AndroidGoogleRealIpDomains.Clone() },
                { "androidXtraSuffixes", (string[])AndroidXtraSuffixes.Clone() },
                { "androidExcludePackages", (string[])AndroidExcludePackages.Clone() },
                { "iosPrivateRelayDomains", (string[])IosPrivateRelayDomains.Clone() },
                { "iosAppleIntelligenceGeoDomains", (string[])IosAppleIntelligenceGeoDomains.Clone() },
                { "iosAppleDirectSuffixes", (string[])IosAppleDirectSuffixes.Clone() }
            };
        }

        public static List<string> GetAllAdAllowlistSuffixes()
        {
            return MergeUnique(GuardDirectSuffixes, GuardProxySuffixes, GuardAiSuffixes, GuardFinanceSuffixes, GuardMediaSuffixes);
        }

        public static List<string> GetOverseasAdAllowlistSuffixes()
        {
            return MergeUnique(GuardAiSuffixes, GuardFinanceSuffixes, GuardMediaSuffixes);
        }

        public static List<string> GetMergedCnExceptions()
        {
            return MergeUnique(GuardDirectSuffixes, ServiceCnExceptions);
        }

        private static List<string> MergeUnique(params string[][] arrays)
        {
            var res = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (arrays == null) return res;
            foreach (var arr in arrays)
            {
                if (arr == null) continue;
                foreach (var item in arr)
                {
                    if (string.IsNullOrWhiteSpace(item)) continue;
                    string clean = item.Trim();
                    if (seen.Add(clean)) res.Add(clean);
                }
            }
            return res;
        }

        public static void ResetToBuiltInDefaults()
        {
            ApplyCatalogMap(BuiltInDefaults);
            ExternalCatalogPath = null;
        }

        public static void ExportCatalogTemplate(string filePath)
        {
            if (string.IsNullOrEmpty(filePath)) return;
            var cur = CaptureCurrentCatalog();
            var root = new Dictionary<string, object>();
            root["schemaVersion"] = 5;
            root["comment"] = "SingBoxGenerator v5 外置规则词典：置于程序同目录命名为 rules-catalog.json 即可热加载，无需重新编译；省略的字段自动回退内置默认。";
            foreach (var kv in cur)
            {
                var list = new List<object>(kv.Value.Length);
                for (int i = 0; i < kv.Value.Length; i++) list.Add(kv.Value[i]);
                root[kv.Key] = list;
            }
            NodeParser.WriteTextAtomic(filePath, JsonHelper.Format(root));
        }

        public static bool LoadExternalCatalogIfPresent(string appDir, out string status)
        {
            status = null;
            if (string.IsNullOrEmpty(appDir)) return false;
            string path = Path.Combine(appDir, "rules-catalog.json");
            if (!File.Exists(path)) return false;

            try
            {
                string raw = File.ReadAllText(path, Encoding.UTF8).TrimStart('\uFEFF');
                var root = JsonHelper.Parse(raw) as Dictionary<string, object>;
                if (root == null)
                {
                    status = "rules-catalog.json 解析失败：根节点必须是对象";
                    return false;
                }

                var patch = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in root)
                {
                    if (kv.Value is IList)
                    {
                        var parsed = new List<string>();
                        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        foreach (var x in (IList)kv.Value)
                        {
                            string s = x == null ? "" : Convert.ToString(x).Trim();
                            if (!string.IsNullOrEmpty(s) && seen.Add(s))
                                parsed.Add(s);
                        }
                        patch[kv.Key] = parsed.ToArray();
                    }
                }

                int applied = ApplyCatalogMap(patch);
                ExternalCatalogPath = path;
                status = string.Format("已热加载外置规则库 rules-catalog.json（覆盖 {0} 组名单）", applied);
                return applied > 0;
            }
            catch (Exception ex)
            {
                status = "rules-catalog.json 加载异常：" + ex.Message;
                return false;
            }
        }

        private static int ApplyCatalogMap(Dictionary<string, string[]> map)
        {
            if (map == null) return 0;
            int count = 0;
            string[] v;
            if (map.TryGetValue("captivePortalSuffixes", out v)) { CaptivePortalSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("ntpDomainSuffixes", out v)) { NtpDomainSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("localPrivateDomainSuffixes", out v)) { LocalPrivateDomainSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("adAllowlistDirect", out v)) { GuardDirectSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("adAllowlistProxy", out v)) { GuardProxySuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("adAllowlistAi", out v)) { GuardAiSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("adAllowlistFinance", out v)) { GuardFinanceSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("adAllowlistMedia", out v)) { GuardMediaSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("liteAdSuffixes", out v)) { LiteAdSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("quicDowngradeSuffixes", out v)) { QuicDowngradeSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("quicGoogleOnlySuffixes", out v)) { QuicGoogleOnlySuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("httpDnsSuffixes", out v)) { HttpDnsSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("httpDnsIps", out v)) { HttpDnsIps = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceSpotifySuffixes", out v)) { ServiceSpotifySuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceCnExceptions", out v)) { ServiceCnExceptions = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceSteamCnSuffixes", out v)) { ServiceSteamCnSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceSteamGlobalSuffixes", out v)) { ServiceSteamGlobalSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceAiSuffixes", out v)) { ServiceAiSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceFinanceSuffixes", out v)) { ServiceFinanceSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("serviceSpeedtestSuffixes", out v)) { ServiceSpeedtestSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("windowsDirectProcesses", out v)) { WindowsDirectProcesses = (string[])v.Clone(); count++; }
            if (map.TryGetValue("windowsCnAppProcesses", out v)) { WindowsCnAppProcesses = (string[])v.Clone(); count++; }
            if (map.TryGetValue("androidGoogleRealIpDomains", out v)) { AndroidGoogleRealIpDomains = (string[])v.Clone(); count++; }
            if (map.TryGetValue("androidXtraSuffixes", out v)) { AndroidXtraSuffixes = (string[])v.Clone(); count++; }
            if (map.TryGetValue("androidExcludePackages", out v)) { AndroidExcludePackages = (string[])v.Clone(); count++; }
            if (map.TryGetValue("iosPrivateRelayDomains", out v)) { IosPrivateRelayDomains = (string[])v.Clone(); count++; }
            if (map.TryGetValue("iosAppleIntelligenceGeoDomains", out v)) { IosAppleIntelligenceGeoDomains = (string[])v.Clone(); count++; }
            if (map.TryGetValue("iosAppleDirectSuffixes", out v)) { IosAppleDirectSuffixes = (string[])v.Clone(); count++; }
            return count;
        }

        // ==================== 7. URL 拼装与通用解析工具 ====================

        public static bool IsSagerNetOfficial(RuleSetSource src)
        {
            return src == RuleSetSource.SagerNetGitHub || src == RuleSetSource.SagerNetJsDelivr;
        }

        public static bool UsesDomesticMirror(RuleSetSource src, string mirrorPrefix)
        {
            return !string.IsNullOrWhiteSpace(mirrorPrefix) &&
                   (src == RuleSetSource.MetaCubeXGitHub || src == RuleSetSource.SagerNetGitHub);
        }

        public static string ApplyMirrorPrefix(string rawUrl, string mirrorPrefix)
        {
            if (string.IsNullOrWhiteSpace(mirrorPrefix)) return rawUrl;
            string prefix = mirrorPrefix.Trim();
            if (!prefix.EndsWith("/")) prefix += "/";
            return prefix + rawUrl;
        }

        public static string GetExternalUiDownloadUrl(ExternalUiKind kind, string mirrorPrefix, string customUrl = null)
        {
            string url;
            switch (kind)
            {
                case ExternalUiKind.Metacubexd:
                    url = "https://github.com/MetaCubeX/metacubexd/archive/refs/heads/gh-pages.zip";
                    break;
                case ExternalUiKind.YacdMeta:
                    url = "https://github.com/MetaCubeX/Yacd-meta/archive/refs/heads/gh-pages.zip";
                    break;
                case ExternalUiKind.Zashboard:
                    url = "https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip";
                    break;
                case ExternalUiKind.ZashboardFork:
                    url = "https://github.com/Starfie1d1272/zashboard/releases/latest/download/dist.zip";
                    break;
                case ExternalUiKind.SingDeck:
                    url = "https://github.com/KnowSky404/SingDeck/releases/latest/download/singdeck.zip";
                    break;
                case ExternalUiKind.ExternalApiOnly:
                    return "";
                case ExternalUiKind.CustomUrl:
                    if (string.IsNullOrWhiteSpace(customUrl)) return "";
                    string trimmedUrl = customUrl.Trim();
                    if (trimmedUrl.IndexOf("github.com/", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        trimmedUrl.IndexOf("raw.githubusercontent.com/", StringComparison.OrdinalIgnoreCase) >= 0)
                        return ApplyMirrorPrefix(trimmedUrl, mirrorPrefix);
                    return trimmedUrl;
                default:
                    url = "https://github.com/SagerNet/sing-box-dashboard/archive/refs/heads/gh-pages.zip";
                    break;
            }
            return ApplyMirrorPrefix(url, mirrorPrefix);
        }

        public static string GetExternalUiDirName(ExternalUiKind kind)
        {
            switch (kind)
            {
                case ExternalUiKind.Metacubexd:
                    return "ui-metacubexd";
                case ExternalUiKind.YacdMeta:
                    return "ui-yacd";
                case ExternalUiKind.Zashboard:
                    return "ui-zashboard";
                case ExternalUiKind.ZashboardFork:
                    return "ui-zashboard-fork";
                case ExternalUiKind.SingDeck:
                    return "ui-singdeck";
                case ExternalUiKind.ExternalApiOnly:
                    return "";
                case ExternalUiKind.CustomUrl:
                    return "ui-custom";
                default:
                    return "ui-singbox";
            }
        }

        public static string BuildSingBoxRuleSetUrl(RuleSetDef def, RuleSetSource src, string mirrorPrefix)
        {
            if (def.IsDustinWin)
            {
                string dwName = string.IsNullOrEmpty(def.MetaCubeXName) ? "cn" : def.MetaCubeXName;
                if (src == RuleSetSource.MetaCubeXJsDelivr || src == RuleSetSource.SagerNetJsDelivr)
                    return string.Format("https://fastly.jsdelivr.net/gh/DustinWin/ruleset_geodata@sing-box-ruleset/{0}.srs", dwName);
                return ApplyMirrorPrefix(string.Format("https://github.com/DustinWin/ruleset_geodata/releases/download/sing-box-ruleset/{0}.srs", dwName), mirrorPrefix);
            }

            string kind = def.IsGeoIp ? "geoip" : "geosite";
            switch (src)
            {
                case RuleSetSource.MetaCubeXJsDelivr:
                    return string.Format("https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/{0}/{1}.srs", kind, def.MetaCubeXName);

                case RuleSetSource.SagerNetGitHub:
                    if (string.IsNullOrEmpty(def.SagerNetName))
                        throw new InvalidOperationException(string.Format("SagerNet 官方源不包含规则集：{0}", def.Tag));
                    return ApplyMirrorPrefix(
                        def.IsGeoIp
                            ? string.Format("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{0}.srs", def.SagerNetName)
                            : string.Format("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{0}.srs", def.SagerNetName),
                        mirrorPrefix);

                case RuleSetSource.SagerNetJsDelivr:
                    if (string.IsNullOrEmpty(def.SagerNetName))
                        throw new InvalidOperationException(string.Format("SagerNet 官方源不包含规则集：{0}", def.Tag));
                    return def.IsGeoIp
                        ? string.Format("https://fastly.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-{0}.srs", def.SagerNetName)
                        : string.Format("https://fastly.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-{0}.srs", def.SagerNetName);

                case RuleSetSource.MetaCubeXGitHub:
                default:
                    return ApplyMirrorPrefix(
                        string.Format("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/{0}/{1}.srs", kind, def.MetaCubeXName),
                        mirrorPrefix);
            }
        }

        public static string BuildMihomoMrsUrl(RuleSetDef def, RuleSetSource src, string mirrorPrefix)
        {
            if (def.IsDustinWin)
            {
                string dwName = string.IsNullOrEmpty(def.MetaCubeXName) ? "cn" : def.MetaCubeXName;
                if (src == RuleSetSource.MetaCubeXJsDelivr || src == RuleSetSource.SagerNetJsDelivr)
                    return string.Format("https://fastly.jsdelivr.net/gh/DustinWin/ruleset_geodata@mihomo-ruleset/{0}.mrs", dwName);
                return ApplyMirrorPrefix(string.Format("https://github.com/DustinWin/ruleset_geodata/releases/download/mihomo-ruleset/{0}.mrs", dwName), mirrorPrefix);
            }

            string kind = def.IsGeoIp ? "geoip" : "geosite";
            if (src == RuleSetSource.MetaCubeXJsDelivr || src == RuleSetSource.SagerNetJsDelivr)
                return string.Format("https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/{0}/{1}.mrs", kind, def.MetaCubeXName);

            string raw = string.Format("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/{0}/{1}.mrs", kind, def.MetaCubeXName);
            return ApplyMirrorPrefix(raw, mirrorPrefix);
        }

        public static List<string> ParseDomainList(string raw)
        {
            var list = new List<string>();
            if (string.IsNullOrWhiteSpace(raw)) return list;
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var part in raw.Split(new[] { ',', ';', '\r', '\n', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string d = part.Trim().TrimStart('.');
                if (!string.IsNullOrEmpty(d) && seen.Add(d))
                    list.Add(d);
            }
            return list;
        }

        public static List<string> ParseCommaList(string raw)
        {
            var list = new List<string>();
            if (string.IsNullOrWhiteSpace(raw)) return list;
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var part in raw.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string s = part.Trim();
                if (!string.IsNullOrEmpty(s) && seen.Add(s))
                    list.Add(s);
            }
            return list;
        }

        public static Dictionary<string, List<string>> ParseCustomHosts(string raw)
        {
            var map = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrWhiteSpace(raw)) return map;
            foreach (var part in raw.Split(new[] { ',', ';', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = part.Trim();
                int eq = line.IndexOf('=');
                if (eq <= 0 || eq >= line.Length - 1) continue;
                string host = line.Substring(0, eq).Trim().TrimEnd('.');
                string ipStr = line.Substring(eq + 1).Trim();
                System.Net.IPAddress ip;
                if (string.IsNullOrEmpty(host) || !System.Net.IPAddress.TryParse(ipStr, out ip)) continue;
                List<string> ips;
                if (!map.TryGetValue(host, out ips))
                {
                    ips = new List<string>();
                    map[host] = ips;
                }
                string normIp = ip.ToString();
                if (!ips.Contains(normIp)) ips.Add(normIp);
            }
            return map;
        }

        public static string ResolveEffectiveDnsProtocol(DnsUpstreamProtocol requested, string hostOrIp)
        {
            string h = (hostOrIp ?? "").Trim().Trim('[', ']').ToLowerInvariant();
            // 仅支持 HTTPS DoH 的公共 DNS（不支持 DoQ/DoH3）
            if (h == "9.9.9.9" || h == "149.112.112.112" || h == "dns.quad9.net" ||
                h == "1.12.12.12" || h == "120.53.53.53" || h == "119.29.29.29" || h == "doh.pub")
                return "https";

            if (requested == DnsUpstreamProtocol.Quic)
            {
                // Cloudflare / Google 等不支持 UDP/853 DoQ，但支持 HTTP/3 DoH (h3)
                if (h == "1.1.1.1" || h == "1.0.0.1" || h == "8.8.8.8" || h == "8.8.4.4" ||
                    h == "one.one.one.one" || h == "cloudflare-dns.com" ||
                    h == "mozilla.cloudflare-dns.com" || h == "dns.google" ||
                    h == "2606:4700:4700::1111" || h == "2606:4700:4700::1001" ||
                    h == "2001:4860:4860::8888" || h == "2001:4860:4860::8844")
                    return "h3";
                return "quic";
            }
            if (requested == DnsUpstreamProtocol.Http3) return "h3";
            return "https";
        }

        public static void ParseDohServerAndPath(string raw, string fallbackServer, out string server, out string path, out int port)
        {
            bool hasExplicitPort;
            ParseDohServerAndPath(raw, fallbackServer, out server, out path, out port, out hasExplicitPort);
        }

        public static void ParseDohServerAndPath(string raw, string fallbackServer, out string server, out string path, out int port, out bool hasExplicitPort)
        {
            server = fallbackServer;
            path = "/dns-query";
            port = 443;
            hasExplicitPort = false;
            if (string.IsNullOrWhiteSpace(raw)) return;
            string s = raw.Trim();
            int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx > 0)
            {
                string scheme = s.Substring(0, schemeIdx).ToLowerInvariant();
                if (scheme == "https" || scheme == "http" || scheme == "h3" || scheme == "quic" || scheme == "tls")
                {
                    string normalized = (scheme == "https" || scheme == "http")
                        ? s
                        : ("https://" + s.Substring(schemeIdx + 3));
                    try
                    {
                        var u = new Uri(normalized);
                        string h = (u.DnsSafeHost ?? "").Trim('[', ']');
                        if (!string.IsNullOrEmpty(h)) server = h;
                        if (!string.IsNullOrEmpty(u.AbsolutePath) && u.AbsolutePath != "/") path = u.AbsolutePath;
                        // 仅在 authority 子串中检测显式端口，防止误命中 IPv6 字面量或 path 中的 ":443"
                        int authStart = schemeIdx + 3;
                        int authEnd = s.Length;
                        int pSlash = s.IndexOf('/', authStart);
                        int pQ = s.IndexOf('?', authStart);
                        int pH = s.IndexOf('#', authStart);
                        if (pSlash >= 0 && pSlash < authEnd) authEnd = pSlash;
                        if (pQ >= 0 && pQ < authEnd) authEnd = pQ;
                        if (pH >= 0 && pH < authEnd) authEnd = pH;
                        string authority = s.Substring(authStart, authEnd - authStart);
                        string portCandidate = null;
                        if (authority.StartsWith("["))
                        {
                            int br = authority.IndexOf(']');
                            if (br >= 0 && br + 1 < authority.Length && authority[br + 1] == ':')
                                portCandidate = authority.Substring(br + 2);
                        }
                        else
                        {
                            int col = authority.LastIndexOf(':');
                            if (col >= 0) portCandidate = authority.Substring(col + 1);
                        }
                        int parsedPort;
                        if (!string.IsNullOrEmpty(portCandidate) && int.TryParse(portCandidate, out parsedPort) && parsedPort > 0 && parsedPort <= 65535)
                        {
                            port = parsedPort;
                            hasExplicitPort = true;
                        }
                        else if (!u.IsDefaultPort && u.Port > 0 && u.Port <= 65535)
                        {
                            port = u.Port;
                            hasExplicitPort = true;
                        }
                    }
                    catch { }
                    return;
                }
            }

            string hostPart = s;
            int slash = s.IndexOf('/');
            if (slash > 0)
            {
                hostPart = s.Substring(0, slash).Trim();
                string p = s.Substring(slash).Trim();
                if (!string.IsNullOrEmpty(p) && p != "/") path = p;
            }

            if (hostPart.StartsWith("["))
            {
                int close = hostPart.IndexOf(']');
                if (close > 1)
                {
                    string h = hostPart.Substring(1, close - 1).Trim();
                    if (!string.IsNullOrEmpty(h)) server = h;
                    if (close + 2 < hostPart.Length && hostPart[close + 1] == ':')
                    {
                        int p;
                        if (int.TryParse(hostPart.Substring(close + 2), out p) && p > 0 && p <= 65535)
                        {
                            port = p;
                            hasExplicitPort = true;
                        }
                    }
                }
                return;
            }

            System.Net.IPAddress bareIp;
            if (System.Net.IPAddress.TryParse(hostPart, out bareIp))
            {
                server = bareIp.ToString();
                return;
            }

            int colon = hostPart.LastIndexOf(':');
            if (colon > 0 && hostPart.IndexOf(':') == colon)
            {
                string h = hostPart.Substring(0, colon).Trim();
                int p;
                if (!string.IsNullOrEmpty(h) && int.TryParse(hostPart.Substring(colon + 1), out p) && p > 0 && p <= 65535)
                {
                    server = h;
                    port = p;
                    hasExplicitPort = true;
                    return;
                }
            }

            if (!string.IsNullOrEmpty(hostPart)) server = hostPart.Trim('[', ']');
        }

        public static void ResolveKnownForeignDoh(string foreignHost, out string serverIp, out string tlsSni)
        {
            serverIp = foreignHost;
            tlsSni = null;
            switch ((foreignHost ?? "").ToLowerInvariant())
            {
                case "dns.google":
                    serverIp = "8.8.8.8";
                    tlsSni = "dns.google";
                    break;
                case "cloudflare-dns.com":
                case "one.one.one.one":
                case "mozilla.cloudflare-dns.com":
                    serverIp = "1.1.1.1";
                    tlsSni = foreignHost;
                    break;
                case "dns.quad9.net":
                    serverIp = "9.9.9.9";
                    tlsSni = "dns.quad9.net";
                    break;
                case "dns.adguard-dns.com":
                    serverIp = "94.140.14.14";
                    tlsSni = "dns.adguard-dns.com";
                    break;
            }
        }
    }
}
