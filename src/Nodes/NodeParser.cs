using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace SingBoxMerger
{
    public static partial class NodeParser
    {
        private static readonly HashSet<string> NonProxyTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "selector", "urltest", "direct", "bridge", "block", "dns"
        };

        private static readonly HashSet<string> ReservedTags = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "Proxy", "Auto", "Clean-Auto", "AI", "Media", "Telegram", "Finance", "Game", "Speedtest", "Direct", "Block", "DNS", "DNS-Out",
            "HongKong", "Japan", "Singapore", "Taiwan", "USA", "Europe",
            "ts-ep", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE", "GLOBAL"
        };

        private static readonly HashSet<string> KnownOutboundTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "vless", "vmess", "trojan", "shadowsocks", "shadowtls",
            "hysteria", "hysteria2", "tuic", "anytls", "naive",
            "socks", "http", "ssh", "tor", "snell", "tailcat"
        };

        private static readonly HashSet<string> KnownEndpointTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "wireguard", "tailscale", "warp", "openvpn", "openconnect", "cloudflared"
        };

        private static readonly string[] KnownUriPrefixes = new[]
        {
            "vless://", "vmess://", "trojan://", "ss://",
            "hysteria2://", "hy2://", "hysteria://", "tuic://",
            "anytls://", "naive+https://", "naive+quic://", "naive://",
            "socks5://", "socks4a://", "socks4://", "socks://",
            "https://", "http://", "ssh://", "wireguard://", "wg://", "snell://"
        };

        private static readonly Regex TemplateTagRegex = new Regex(
            @"(^node[-_ ]?\d+$|模板|示例|占位|测试节点|\btemplate\b|\bexample\b|\bplaceholder\b|\bdemo[-_ ]?node\b|剩余流量|套餐到期|过期时间|距离下次重置|最新官网|官方地址|更新订阅|防失联|通知公告|重置剩余|Traffic|Expire|Remaining)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex TemplateHostRegex = new Regex(
            @"(^localhost$|^127\.0\.0\.1$|^0\.0\.0\.0$|^::1$|(^|\.)example\.(com|org|net)$|your-server|placeholder|change-?me)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        private static readonly Regex TemplateSecretRegex = new Regex(
            @"(^00000000-0000-0000-0000-000000000000$|^replace-with|^your-(password|uuid)|^AAAAAAAAAAAAAAAAAAAAAA==$)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static bool IsEndpointType(string type)
        {
            return !string.IsNullOrEmpty(type) && KnownEndpointTypes.Contains(type);
        }

        public static bool IsNonProxyType(string type)
        {
            return !string.IsNullOrEmpty(type) && NonProxyTypes.Contains(type);
        }

        public static bool GetBool(Dictionary<string, object> dict, string key, bool fallback = false)
        {
            object val;
            if (dict == null || !dict.TryGetValue(key, out val) || val == null) return fallback;
            if (val is bool) return (bool)val;
            string s = Convert.ToString(val, CultureInfo.InvariantCulture).Trim();
            if (s == "1" || string.Equals(s, "true", StringComparison.OrdinalIgnoreCase) || string.Equals(s, "yes", StringComparison.OrdinalIgnoreCase))
                return true;
            if (s == "0" || string.Equals(s, "false", StringComparison.OrdinalIgnoreCase) || string.Equals(s, "no", StringComparison.OrdinalIgnoreCase))
                return false;
            return fallback;
        }

        public static string GetStrIgnoreCase(Dictionary<string, object> dict, string key)
        {
            if (dict == null || string.IsNullOrEmpty(key)) return "";
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
                return Convert.ToString(val, CultureInfo.InvariantCulture);
            foreach (var kv in dict)
            {
                if (string.Equals(kv.Key, key, StringComparison.OrdinalIgnoreCase) && kv.Value != null)
                    return Convert.ToString(kv.Value, CultureInfo.InvariantCulture);
            }
            return "";
        }

        public static List<ParsedNode> ParseText(string input, string sourceName, List<string> warnings)
        {
            var result = new List<ParsedNode>();
            if (string.IsNullOrWhiteSpace(input)) return result;

            // .NET 4 的 Trim() 不会去除 UTF-8 BOM (\uFEFF)，显式剔除防止记事本保存的 JSON/YAML/首行链接解析失败
            string trimmed = input.Trim().TrimStart('\uFEFF').Trim();

            if (trimmed.StartsWith("{") || trimmed.StartsWith("["))
            {
                try
                {
                    var parsed = JsonHelper.Parse(trimmed);
                    ExtractFromJsonObject(parsed, sourceName, result);
                    if (result.Count > 0) return result;
                }
                catch (Exception ex)
                {
                    warnings.Add(string.Format("[{0}] JSON 解析失败，尝试按其他格式解析：{1}", sourceName, ex.Message));
                }
            }

            // 1.5 尝试作为 Clash / Mihomo YAML 的 proxies 段落解析
            if (Regex.IsMatch(trimmed, @"(?m)^proxies\s*:") ||
                (trimmed.Contains("server:") && trimmed.Contains("port:") && trimmed.Contains("type:")))
            {
                var yamlNodes = ParseClashYaml(trimmed, sourceName, warnings);
                if (yamlNodes.Count > 0) return yamlNodes;
            }

            string textForLines = trimmed;
            if (!ContainsKnownScheme(trimmed))
            {
                string decoded = TryDecodeBase64(trimmed);
                if (!string.IsNullOrEmpty(decoded) && ContainsKnownScheme(decoded))
                {
                    textForLines = decoded.TrimStart('\uFEFF');
                }
            }

            var lines = textForLines.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            int lineNo = 0;
            foreach (var rawLine in lines)
            {
                lineNo++;
                string line = rawLine.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#") || line.StartsWith("//")) continue;

                try
                {
                    bool isEndpoint = false;
                    Dictionary<string, object> node = ParseUriLine(line, out isEndpoint);

                    if (node != null)
                    {
                        SanitizeNodeFor114(node);
                        result.Add(WrapNode(node, sourceName, isEndpoint));
                    }
                    else
                    {
                        warnings.Add(string.Format("[{0}] 第 {1} 行未识别的协议，已跳过。", sourceName, lineNo));
                    }
                }
                catch (Exception ex)
                {
                    warnings.Add(string.Format("[{0}] 第 {1} 行解析失败：{2}", sourceName, lineNo, ex.Message));
                }
            }

            return result;
        }

        public static string FetchSubscriptionText(string url)
        {
            Uri uri;
            if (!Uri.TryCreate((url ?? "").Trim(), UriKind.Absolute, out uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
                throw new ArgumentException("订阅链接必须是有效的 http:// 或 https:// 地址。");

            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch (NotSupportedException)
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            }
            var req = (HttpWebRequest)WebRequest.Create(uri);
            req.Method = "GET";
            req.UserAgent = "sing-box/1.14.9";
            req.Timeout = 15000;
            req.ReadWriteTimeout = 15000;
            req.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;

            using (var resp = (HttpWebResponse)req.GetResponse())
            using (var stream = resp.GetResponseStream())
            using (var reader = new StreamReader(stream, Encoding.UTF8))
            {
                const int maxChars = 16 * 1024 * 1024;
                var sb = new StringBuilder();
                var buf = new char[8192];
                int read;
                while ((read = reader.Read(buf, 0, buf.Length)) > 0)
                {
                    sb.Append(buf, 0, read);
                    if (sb.Length > maxChars)
                        throw new InvalidOperationException("订阅响应超过 16 MB 安全上限，已中止下载。");
                }
                return sb.ToString();
            }
        }

        /// <summary>
        /// 轻量级 Clash / Mihomo YAML proxies 解析器（支持单行 flow 风格与多行缩进风格）
        /// </summary>
        private static List<ParsedNode> ParseClashYaml(string yaml, string sourceName, List<string> warnings)
        {
            var result = new List<ParsedNode>();
            var lines = yaml.Split(new[] { '\r', '\n' });
            bool inProxies = !Regex.IsMatch(yaml, @"(?m)^proxies\s*:");
            int proxyIndent = -1;
            Dictionary<string, string> cur = null;

            Action flushCurrent = () =>
            {
                if (cur == null || cur.Count == 0) return;
                try
                {
                    bool isEp;
                    var converted = ConvertClashProxyDict(cur, out isEp);
                    if (converted != null)
                    {
                        SanitizeNodeFor114(converted);
                        result.Add(WrapNode(converted, sourceName, isEp));
                    }
                }
                catch (Exception ex)
                {
                    warnings.Add(string.Format("[{0}] Clash 节点 [{1}] 转换跳过：{2}",
                        sourceName, cur.ContainsKey("name") ? cur["name"] : "?", ex.Message));
                }
                cur = null;
            };

            foreach (var raw in lines)
            {
                string trimmed = raw.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith("#")) continue;

                if (!raw.StartsWith(" ") && !raw.StartsWith("\t") && !trimmed.StartsWith("-"))
                {
                    if (Regex.IsMatch(trimmed, @"^proxies\s*:"))
                    {
                        inProxies = true;
                        proxyIndent = -1;
                        continue;
                    }
                    if (inProxies && trimmed.Contains(":"))
                    {
                        flushCurrent();
                        inProxies = false;
                        proxyIndent = -1;
                        continue;
                    }
                }

                if (!inProxies) continue;

                int indent = 0;
                while (indent < raw.Length && (raw[indent] == ' ' || raw[indent] == '\t')) indent++;

                // 单行 flow 风格: - { name: HK, type: ss, server: 1.2.3.4, port: 443, ... } (# comment allowed)
                string flowTrimmed = StripYamlInlineComment(trimmed);
                if (Regex.IsMatch(flowTrimmed, @"^-\s*\{") && flowTrimmed.EndsWith("}"))
                {
                    if (proxyIndent < 0) proxyIndent = indent;
                    if (indent <= proxyIndent)
                    {
                        flushCurrent();
                        int braceStart = flowTrimmed.IndexOf('{');
                        string inner = flowTrimmed.Substring(braceStart + 1, flowTrimmed.Length - braceStart - 2);
                        cur = ParseInlineYamlMap(inner);
                        flushCurrent();
                        continue;
                    }
                }

                if (trimmed.StartsWith("- ") || trimmed == "-")
                {
                    if (proxyIndent < 0) proxyIndent = indent;
                    if (indent <= proxyIndent)
                    {
                        flushCurrent();
                        cur = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                        if (trimmed.Length > 2) ParseYamlKv(trimmed.Substring(2).Trim(), cur);
                    }
                    else if (cur != null && cur.ContainsKey("__listKey") && !string.IsNullOrEmpty(cur["__listKey"]) && trimmed.Length > 2)
                    {
                        string lk = cur["__listKey"];
                        string li = StripYamlInlineComment(trimmed.Substring(2).Trim()).Trim('"', '\'');
                        if (!string.IsNullOrEmpty(li))
                            cur[lk] = cur.ContainsKey(lk) && !string.IsNullOrEmpty(cur[lk]) ? (cur[lk] + "," + li) : li;
                    }
                }
                else if (cur != null)
                {
                    int cIdx = trimmed.IndexOf(':');
                    if (cIdx > 0)
                    {
                        string ck = trimmed.Substring(0, cIdx).Trim().Trim('"', '\'');
                        string cv = StripYamlInlineComment(trimmed.Substring(cIdx + 1).Trim());
                        if (string.IsNullOrEmpty(cv) && !string.IsNullOrEmpty(ck))
                        {
                            cur["__listKey"] = ck;
                            continue;
                        }
                        cur.Remove("__listKey");
                    }
                    ParseYamlKv(trimmed, cur);
                }
            }
            flushCurrent();
            return result;
        }

        private static Dictionary<string, string> ParseInlineYamlMap(string inner)
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var sb = new StringBuilder();
            bool inQuote = false;
            char quoteChar = '\0';
            int depth = 0;

            var parts = new List<string>();
            bool escaped = false;
            foreach (char c in inner)
            {
                if (inQuote)
                {
                    if (escaped) { escaped = false; sb.Append(c); }
                    else if (c == '\\' && quoteChar == '"') { escaped = true; sb.Append(c); }
                    else
                    {
                        if (c == quoteChar) inQuote = false;
                        sb.Append(c);
                    }
                }
                else if (c == '"' || c == '\'')
                {
                    inQuote = true;
                    quoteChar = c;
                    sb.Append(c);
                }
                else if (c == '{' || c == '[')
                {
                    depth++;
                    sb.Append(c);
                }
                else if (c == '}' || c == ']')
                {
                    if (depth > 0) depth--;
                    sb.Append(c);
                }
                else if (c == ',' && depth == 0)
                {
                    parts.Add(sb.ToString());
                    sb.Clear();
                }
                else
                {
                    sb.Append(c);
                }
            }
            if (sb.Length > 0) parts.Add(sb.ToString());

            foreach (var p in parts) ParseYamlKv(p.Trim(), map);
            return map;
        }

        private static string StripYamlInlineComment(string val)
        {
            if (string.IsNullOrEmpty(val)) return val;
            if (val[0] == '#') return "";
            bool inQuote = false;
            char q = '\0';
            bool escaped = false;
            for (int i = 0; i < val.Length; i++)
            {
                char c = val[i];
                if (inQuote)
                {
                    if (escaped) { escaped = false; continue; }
                    if (q == '"' && c == '\\') { escaped = true; continue; }
                    if (q == '\'' && c == '\'' && i + 1 < val.Length && val[i + 1] == '\'') { i++; continue; }
                    if (c == q) inQuote = false;
                }
                else
                {
                    if ((c == '"' || c == '\'') && (i == 0 || char.IsWhiteSpace(val[i - 1]) || val[i - 1] == ':' || val[i - 1] == ',' || val[i - 1] == '['))
                    {
                        inQuote = true;
                        q = c;
                    }
                    else if (c == '#' && i > 0 && char.IsWhiteSpace(val[i - 1]))
                        return val.Substring(0, i).Trim();
                }
            }
            return val;
        }

        private static void ParseYamlKv(string line, Dictionary<string, string> map)
        {
            int idx = line.IndexOf(':');
            if (idx <= 0) return;
            string k = line.Substring(0, idx).Trim().Trim('"', '\'');
            string v = StripYamlInlineComment(line.Substring(idx + 1).Trim());
            if (string.IsNullOrEmpty(k) || string.IsNullOrEmpty(v)) return;
            if (v.StartsWith("{") && v.EndsWith("}"))
            {
                var nested = ParseInlineYamlMap(v.Substring(1, v.Length - 2));
                foreach (var kv in nested)
                {
                    // 防止嵌套对象（如 plugin-opts）覆盖顶层已有的关键字段
                    bool isProtected = string.Equals(kv.Key, "type", StringComparison.OrdinalIgnoreCase) ||
                                       string.Equals(kv.Key, "name", StringComparison.OrdinalIgnoreCase) ||
                                       string.Equals(kv.Key, "server", StringComparison.OrdinalIgnoreCase) ||
                                       string.Equals(kv.Key, "port", StringComparison.OrdinalIgnoreCase) ||
                                       string.Equals(kv.Key, "password", StringComparison.OrdinalIgnoreCase);
                    if (!isProtected || !map.ContainsKey(kv.Key))
                        map[kv.Key] = kv.Value;
                }
                return;
            }
            if (v.StartsWith("[") && v.EndsWith("]"))
            {
                // 规范化内联数组如 [a.com, b.com] -> a.com,b.com
                string innerArr = v.Substring(1, v.Length - 2);
                var arrItems = innerArr.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => x.Trim().Trim('"', '\''))
                    .Where(x => !string.IsNullOrEmpty(x))
                    .ToArray();
                if (arrItems.Length > 0) map[k] = string.Join(",", arrItems);
                return;
            }
            v = v.Trim('"', '\'');
            bool isTopProtected = string.Equals(k, "type", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(k, "name", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(k, "server", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(k, "port", StringComparison.OrdinalIgnoreCase) ||
                                  string.Equals(k, "password", StringComparison.OrdinalIgnoreCase);
            if (!string.IsNullOrEmpty(v) && (!isTopProtected || !map.ContainsKey(k)))
                map[k] = v;
        }

        private static Dictionary<string, object> ConvertClashProxyDict(Dictionary<string, string> m, out bool isEndpoint)
        {
            isEndpoint = false;
            string type = (m.ContainsKey("type") ? m["type"] : "").ToLowerInvariant();
            string name = m.ContainsKey("name") ? m["name"] : "";
            string server = (m.ContainsKey("server") ? m["server"] : "").Trim('[', ']');
            int port;
            if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) ||
                !m.ContainsKey("port") || !int.TryParse(m["port"], out port) || port <= 0 || port > 65535)
                return null;

            Func<string, string> g = k => m.ContainsKey(k) ? m[k] : "";

            if (type == "ss")
            {
                var ss = new Dictionary<string, object>
                {
                    { "type", "shadowsocks" },
                    { "tag", name },
                    { "server", server },
                    { "server_port", port },
                    { "method", g("cipher") },
                    { "password", g("password") }
                };
                if (!string.IsNullOrEmpty(g("plugin"))) ss["plugin"] = g("plugin");
                var pOptsParts = new List<string>();
                if (!string.IsNullOrEmpty(g("mode"))) pOptsParts.Add("obfs=" + g("mode"));
                if (!string.IsNullOrEmpty(g("host"))) pOptsParts.Add("obfs-host=" + g("host"));
                if (pOptsParts.Count > 0) ss["plugin_opts"] = string.Join(";", pOptsParts.ToArray());
                return ss;
            }

            if (type == "vless" || type == "vmess" || type == "trojan" || type == "anytls" || type == "hysteria2" || type == "tuic")
            {
                var node = new Dictionary<string, object>
                {
                    { "type", type },
                    { "tag", name },
                    { "server", server },
                    { "server_port", port }
                };

                if (type == "vless" || type == "vmess" || type == "tuic") node["uuid"] = g("uuid");
                if (type == "trojan" || type == "anytls" || type == "hysteria2" || type == "tuic")
                {
                    if (!string.IsNullOrEmpty(g("password"))) node["password"] = g("password");
                }
                if (type == "vless" && !string.IsNullOrEmpty(g("flow"))) node["flow"] = g("flow");
                if (type == "vmess")
                {
                    node["security"] = string.IsNullOrEmpty(g("cipher")) ? "auto" : g("cipher");
                    int aid;
                    if (int.TryParse(g("alterId"), out aid) && aid > 0) node["alter_id"] = aid;
                }
                if (type == "tuic")
                {
                    if (!string.IsNullOrEmpty(g("congestion-controller"))) node["congestion_control"] = g("congestion-controller");
                    if (!string.IsNullOrEmpty(g("udp-relay-mode"))) node["udp_relay_mode"] = g("udp-relay-mode");
                }
                if (type == "hysteria2")
                {
                    if (string.Equals(g("obfs"), "salamander", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(g("obfs-password")))
                        node["obfs"] = new Dictionary<string, object> { { "type", "salamander" }, { "password", g("obfs-password") } };
                    string hyPorts = g("ports");
                    if (!string.IsNullOrEmpty(hyPorts))
                    {
                        var sp = hyPorts.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                            .Select(x => x.Trim().Replace('-', ':'))
                            .Where(x => !string.IsNullOrEmpty(x))
                            .Select(x => (object)(x.Contains(":") ? x : (x + ":" + x)))
                            .ToList();
                        if (sp.Count > 0)
                        {
                            node["server_ports"] = sp;
                            node.Remove("server_port");
                        }
                    }
                }

                bool needTls = type == "trojan" || type == "anytls" || type == "hysteria2" || type == "tuic" ||
                               string.Equals(g("tls"), "true", StringComparison.OrdinalIgnoreCase) ||
                               !string.IsNullOrEmpty(g("public-key"));
                if (needTls)
                {
                    var tls = new Dictionary<string, object> { { "enabled", true } };
                    string sni = !string.IsNullOrEmpty(g("sni")) ? g("sni") : g("servername");
                    IPAddress ip;
                    if (!string.IsNullOrEmpty(sni) && !IPAddress.TryParse(sni, out ip)) tls["server_name"] = sni;
                    if (string.Equals(g("skip-cert-verify"), "true", StringComparison.OrdinalIgnoreCase)) tls["insecure"] = true;
                    string alpnRaw = g("alpn").Trim('[', ']');
                    if (!string.IsNullOrEmpty(alpnRaw))
                    {
                        var alpns = alpnRaw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                            .Select(x => x.Trim().Trim('"', '\''))
                            .Where(x => !string.IsNullOrEmpty(x))
                            .Cast<object>()
                            .ToList();
                        if (alpns.Count > 0) tls["alpn"] = alpns;
                    }
                    bool supportsUtls = type != "hysteria2" && type != "tuic";
                    string fp = g("client-fingerprint");
                    if (supportsUtls && !string.IsNullOrEmpty(fp))
                        tls["utls"] = new Dictionary<string, object> { { "enabled", true }, { "fingerprint", fp } };
                    if (supportsUtls && !string.IsNullOrEmpty(g("public-key")))
                    {
                        var real = new Dictionary<string, object> { { "enabled", true }, { "public_key", g("public-key") } };
                        if (!string.IsNullOrEmpty(g("short-id"))) real["short_id"] = g("short-id");
                        tls["reality"] = real;
                        if (!tls.ContainsKey("utls"))
                            tls["utls"] = new Dictionary<string, object> { { "enabled", true }, { "fingerprint", "chrome" } };
                    }
                    node["tls"] = tls;
                }

                string netType = g("network");
                if (string.Equals(netType, "ws", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(g("v2ray-http-upgrade"), "true", StringComparison.OrdinalIgnoreCase))
                    netType = "httpupgrade";
                ApplyTransport(node, netType, g("path"), g("Host"), g("grpc-service-name"));
                return node;
            }

            if (type == "wireguard")
            {
                isEndpoint = true;
                var addrs = new List<object>();
                string ip = g("ip").Trim();
                if (!string.IsNullOrEmpty(ip))
                {
                    if (!ip.Contains("/")) ip += ip.Contains(":") ? "/128" : "/32";
                    addrs.Add(ip);
                }
                string ipv6 = g("ipv6").Trim();
                if (!string.IsNullOrEmpty(ipv6))
                {
                    if (!ipv6.Contains("/")) ipv6 += "/128";
                    addrs.Add(ipv6);
                }
                if (addrs.Count == 0) addrs.Add("10.0.0.2/32");

                var peer = new Dictionary<string, object>
                {
                    { "address", server },
                    { "port", port },
                    { "public_key", g("public-key") },
                    { "allowed_ips", new List<object> { "0.0.0.0/0", "::/0" } }
                };
                string psk = !string.IsNullOrEmpty(g("pre-shared-key")) ? g("pre-shared-key") : g("preshared-key");
                if (!string.IsNullOrEmpty(psk)) peer["pre_shared_key"] = psk;
                object resVal = ParseWireGuardReserved(g("reserved").Trim('[', ']'));
                if (resVal != null) peer["reserved"] = resVal;

                var wgEp = new Dictionary<string, object>
                {
                    { "type", "wireguard" },
                    { "tag", name },
                    { "address", addrs },
                    { "private_key", g("private-key") },
                    { "peers", new List<object> { peer } }
                };
                int mtu;
                if (int.TryParse(g("mtu"), out mtu) && mtu > 0) wgEp["mtu"] = mtu;
                return wgEp;
            }

            return null;
        }

        public static ParsedNode WrapNode(Dictionary<string, object> node, string sourceName, bool isEndpoint)
        {
            string type = GetStr(node, "type");
            return new ParsedNode
            {
                Selected = true,
                Tag = GetStr(node, "tag"),
                Type = isEndpoint ? (type + " [EP]") : type,
                Server = ExtractDisplayServer(node),
                Source = sourceName,
                IsEndpoint = isEndpoint,
                Raw = node
            };
        }

        public static void WriteTextAtomic(string filePath, string content)
        {
            string dir = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string tmp = filePath + "." + Guid.NewGuid().ToString("N").Substring(0, 8) + ".tmp";
            try
            {
                File.WriteAllText(tmp, content, new UTF8Encoding(false));
                if (File.Exists(filePath))
                {
                    try
                    {
                        File.Replace(tmp, filePath, null);
                    }
                    catch (FileNotFoundException)
                    {
                        File.Move(tmp, filePath);
                    }
                    catch (IOException)
                    {
                        File.Copy(tmp, filePath, true);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        File.Copy(tmp, filePath, true);
                    }
                }
                else
                {
                    File.Move(tmp, filePath);
                }
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        public static void SaveNodesToFile(string filePath, IEnumerable<ParsedNode> nodes)
        {
            if (string.IsNullOrWhiteSpace(filePath) || nodes == null) return;
            var payload = new List<object>();
            foreach (var n in nodes)
            {
                if (n == null || n.Raw == null) continue;
                payload.Add(new Dictionary<string, object>
                {
                    { "selected", n.Selected },
                    { "is_endpoint", n.IsEndpoint },
                    { "source", n.Source ?? "Saved" },
                    { "raw", n.Raw }
                });
            }
            WriteTextAtomic(filePath, JsonHelper.Format(payload));
        }

        public static List<ParsedNode> LoadNodesFromFile(string filePath)
        {
            var list = new List<ParsedNode>();
            if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return list;
            try
            {
                string json = File.ReadAllText(filePath, Encoding.UTF8).TrimStart('\uFEFF');
                var arr = JsonHelper.Parse(json) as IEnumerable;
                if (arr == null) return list;
                foreach (var item in arr)
                {
                    try
                    {
                        var d = item as Dictionary<string, object>;
                        if (d == null || !d.ContainsKey("raw")) continue;
                        var raw = d["raw"] as Dictionary<string, object>;
                        if (raw == null) continue;
                        string type = GetStr(raw, "type").Trim().ToLowerInvariant();
                        if (string.IsNullOrEmpty(type) || NonProxyTypes.Contains(type)) continue;
                        raw["type"] = type;
                        if (type == "wireguard") raw = MigrateLegacyWireGuardIfNeeded(raw);
                        bool isEp = GetBool(d, "is_endpoint", false) || IsEndpointType(type);
                        bool sel = GetBool(d, "selected", true);
                        string src = GetStr(d, "source");
                        SanitizeNodeFor114(raw);
                        var wrapped = WrapNode(raw, string.IsNullOrEmpty(src) ? "Saved" : src, isEp);
                        wrapped.Selected = sel;
                        list.Add(wrapped);
                    }
                    catch { }
                }
            }
            catch { }
            return list;
        }

        private static Dictionary<string, object> ParseUriLine(string line, out bool isEndpoint)
        {
            isEndpoint = false;

            if (StartsWith(line, "vless://")) return ParseVless(line);
            if (StartsWith(line, "trojan://")) return ParseTrojan(line);
            if (StartsWith(line, "ss://")) return ParseShadowsocks(line);
            if (StartsWith(line, "vmess://")) return ParseVmess(line);
            if (StartsWith(line, "hysteria2://") || StartsWith(line, "hy2://")) return ParseHysteria2(line);
            if (StartsWith(line, "hysteria://")) return ParseHysteria1(line);
            if (StartsWith(line, "tuic://")) return ParseTuic(line);
            if (StartsWith(line, "anytls://")) return ParseAnyTls(line);
            if (StartsWith(line, "naive+https://") || StartsWith(line, "naive+quic://") || StartsWith(line, "naive://"))
                return ParseNaive(line);
            if (StartsWith(line, "socks5://") || StartsWith(line, "socks4a://") || StartsWith(line, "socks4://") || StartsWith(line, "socks://"))
                return ParseSocks(line);
            if (StartsWith(line, "https://") || StartsWith(line, "http://")) return ParseHttp(line);
            if (StartsWith(line, "ssh://")) return ParseSsh(line);
            if (StartsWith(line, "snell://")) return ParseSnell(line);
            if (StartsWith(line, "wireguard://") || StartsWith(line, "wg://"))
            {
                isEndpoint = true;
                return ParseWireGuard(line);
            }

            return null;
        }

        private static bool StartsWith(string s, string prefix)
        {
            return s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
        }

        private static bool ContainsKnownScheme(string text)
        {
            foreach (var p in KnownUriPrefixes)
            {
                if (text.IndexOf(p, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        private static void ExtractFromJsonObject(object parsed, string sourceName, List<ParsedNode> result)
        {
            var dict = parsed as Dictionary<string, object>;
            if (dict != null)
            {
                bool extractedAny = false;
                if (dict.ContainsKey("outbounds"))
                {
                    var outbounds = dict["outbounds"] as IEnumerable;
                    if (outbounds != null)
                    {
                        foreach (var item in outbounds)
                        {
                            var ob = item as Dictionary<string, object>;
                            if (ob != null)
                            {
                                TryAddJsonNode(ob, sourceName, false, result);
                                extractedAny = true;
                            }
                        }
                    }
                }
                if (dict.ContainsKey("endpoints"))
                {
                    var endpoints = dict["endpoints"] as IEnumerable;
                    if (endpoints != null)
                    {
                        foreach (var item in endpoints)
                        {
                            var ep = item as Dictionary<string, object>;
                            if (ep != null)
                            {
                                TryAddJsonNode(ep, sourceName, true, result);
                                extractedAny = true;
                            }
                        }
                    }
                }
                if (!extractedAny && dict.ContainsKey("type"))
                {
                    string t = GetStr(dict, "type");
                    TryAddJsonNode(dict, sourceName, KnownEndpointTypes.Contains(t), result);
                }
                return;
            }

            var arr = parsed as IEnumerable;
            if (arr != null)
            {
                foreach (var item in arr)
                {
                    var ob = item as Dictionary<string, object>;
                    if (ob != null)
                    {
                        // 兼容本工具导出的节点库备份格式 [{ selected, is_endpoint, source, raw: { ... } }]
                        if (!ob.ContainsKey("type") && ob.ContainsKey("raw") && ob["raw"] is Dictionary<string, object>)
                        {
                            var rawObj = (Dictionary<string, object>)ob["raw"];
                            bool isEp = ob.ContainsKey("is_endpoint") && Convert.ToBoolean(ob["is_endpoint"]);
                            TryAddJsonNode(rawObj, sourceName, isEp, result);
                            continue;
                        }
                        string t = GetStr(ob, "type");
                        TryAddJsonNode(ob, sourceName, KnownEndpointTypes.Contains(t), result);
                    }
                }
            }
        }

        private static void TryAddJsonNode(Dictionary<string, object> ob, string sourceName, bool isEndpoint, List<ParsedNode> result)
        {
            string type = GetStr(ob, "type");
            if (string.IsNullOrEmpty(type) || NonProxyTypes.Contains(type)) return;

            bool treatAsEndpoint = isEndpoint || KnownEndpointTypes.Contains(type);
            if (!treatAsEndpoint && !KnownOutboundTypes.Contains(type) && !ob.ContainsKey("server")) return;

            var clone = JsonHelper.DeepCloneDict(ob);

            if (string.Equals(type, "wireguard", StringComparison.OrdinalIgnoreCase))
            {
                clone = MigrateLegacyWireGuardIfNeeded(clone);
                treatAsEndpoint = true;
            }

            SanitizeNodeFor114(clone);
            result.Add(WrapNode(clone, sourceName, treatAsEndpoint));
        }

    }
}
