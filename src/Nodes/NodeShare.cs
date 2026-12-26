using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// 节点分享链接序列化器：将 sing-box ParsedNode 反向导出为标准分享 URI / Base64 订阅 / sing-box JSON
    /// </summary>
    public static class NodeShareSerializer
    {
        public static bool TrySerializeToUri(ParsedNode node, out string uri, out string note)
        {
            uri = "";
            note = "";
            if (node == null || node.Raw == null)
            {
                note = "空节点，无法导出";
                return false;
            }

            var raw = node.Raw;
            string type = GetStr(raw, "type").Trim().ToLowerInvariant();
            string tag = string.IsNullOrWhiteSpace(node.Tag) ? GetStr(raw, "tag") : node.Tag;
            string frag = string.IsNullOrWhiteSpace(tag) ? "" : ("#" + Uri.EscapeDataString(tag.Trim()));

            if (type == "wireguard")
            {
                return TrySerializeWireGuard(raw, frag, out uri, out note);
            }

            string server = GetStr(raw, "server").Trim().Trim('[', ']');
            if (string.IsNullOrEmpty(server))
            {
                note = string.Format("协议 {0} 缺少 server 地址", type);
                return false;
            }
            int port = GetInt(raw, "server_port", 0);
            string hostPort = FormatHostPort(server, port);

            if (type == "vless")
            {
                string uuid = GetStr(raw, "uuid").Trim();
                if (string.IsNullOrEmpty(uuid))
                {
                    note = "VLESS 缺少 uuid";
                    return false;
                }
                var qs = new List<string>();
                AddQuery(qs, "encryption", "none");
                AddQueryIfNotEmpty(qs, "flow", GetStr(raw, "flow"));
                AppendTlsQuery(raw, qs, true, false);
                AppendTransportQuery(raw, qs);
                uri = string.Format("vless://{0}@{1}{2}{3}",
                    Uri.EscapeDataString(uuid),
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "trojan")
            {
                string pwd = GetStr(raw, "password");
                if (string.IsNullOrEmpty(pwd))
                {
                    note = "Trojan 缺少 password";
                    return false;
                }
                var qs = new List<string>();
                AppendTlsQuery(raw, qs, true, false);
                AppendTransportQuery(raw, qs);
                uri = string.Format("trojan://{0}@{1}{2}{3}",
                    Uri.EscapeDataString(pwd),
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "hysteria2")
            {
                string pwd = GetStr(raw, "password");
                int hyPort = port > 0 ? port : 443;
                string mport = ExtractHysteria2MPort(raw, out hyPort, hyPort);
                var qs = new List<string>();
                AppendTlsQuery(raw, qs, false, true);
                AddQueryIfNotEmpty(qs, "mport", mport);
                var obfs = GetDict(raw, "obfs");
                if (obfs != null)
                {
                    string obfsType = GetStr(obfs, "type");
                    string obfsPwd = GetStr(obfs, "password");
                    if (!string.IsNullOrEmpty(obfsType) && !string.IsNullOrEmpty(obfsPwd))
                    {
                        AddQuery(qs, "obfs", obfsType);
                        AddQuery(qs, "obfs-password", obfsPwd);
                    }
                }
                uri = string.Format("hysteria2://{0}@{1}{2}{3}",
                    Uri.EscapeDataString(pwd),
                    FormatHostPort(server, hyPort),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "hysteria")
            {
                var qs = new List<string>();
                AddQueryIfNotEmpty(qs, "auth", GetStr(raw, "auth_str"));
                int upMbps = GetInt(raw, "up_mbps", 0);
                int downMbps = GetInt(raw, "down_mbps", 0);
                if (upMbps > 0) AddQuery(qs, "upmbps", upMbps.ToString(CultureInfo.InvariantCulture));
                if (downMbps > 0) AddQuery(qs, "downmbps", downMbps.ToString(CultureInfo.InvariantCulture));
                AddQueryIfNotEmpty(qs, "obfsParam", GetStr(raw, "obfs"));
                var tls = GetDict(raw, "tls");
                if (tls != null)
                {
                    AddQueryIfNotEmpty(qs, "peer", GetStr(tls, "server_name"));
                    string alpn = JoinStringList(tls, "alpn");
                    AddQueryIfNotEmpty(qs, "alpn", alpn);
                    if (NodeParser.GetBool(tls, "insecure", false)) AddQuery(qs, "insecure", "1");
                }
                uri = string.Format("hysteria://{0}{1}{2}",
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "shadowsocks")
            {
                string method = GetStr(raw, "method");
                string pwd = GetStr(raw, "password");
                if (string.IsNullOrEmpty(method) || string.IsNullOrEmpty(pwd))
                {
                    note = "Shadowsocks 缺少 method 或 password";
                    return false;
                }
                string userInfo = Base64UrlSafeNoPad(method + ":" + pwd);
                var qs = new List<string>();
                string plugin = GetStr(raw, "plugin");
                if (!string.IsNullOrEmpty(plugin))
                {
                    string pluginOpts = GetStr(raw, "plugin_opts");
                    string combined = string.IsNullOrEmpty(pluginOpts) ? plugin : (plugin + ";" + pluginOpts);
                    AddQuery(qs, "plugin", combined);
                }
                uri = string.Format("ss://{0}@{1}{2}{3}",
                    userInfo,
                    FormatHostPort(server, port > 0 ? port : 8388),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "vmess")
            {
                var v = new Dictionary<string, object>();
                v["v"] = "2";
                v["ps"] = string.IsNullOrWhiteSpace(tag) ? ("VMess-" + server) : tag.Trim();
                v["add"] = server;
                v["port"] = (port > 0 ? port : 443).ToString(CultureInfo.InvariantCulture);
                v["id"] = GetStr(raw, "uuid");
                v["aid"] = GetInt(raw, "alter_id", 0).ToString(CultureInfo.InvariantCulture);
                string scy = GetStr(raw, "security");
                v["scy"] = string.IsNullOrEmpty(scy) ? "auto" : scy;

                string net = "tcp";
                string hostVal = "";
                string pathVal = "";
                var tr = GetDict(raw, "transport");
                if (tr != null)
                {
                    string trType = GetStr(tr, "type").Trim().ToLowerInvariant();
                    if (trType == "ws")
                    {
                        net = "ws";
                        pathVal = GetStr(tr, "path");
                        var hdrs = GetDict(tr, "headers");
                        if (hdrs != null) hostVal = NodeParser.GetStrIgnoreCase(hdrs, "Host");
                        int ed = GetInt(tr, "max_early_data", 0);
                        if (ed > 0)
                        {
                            string sep = pathVal.Contains("?") ? "&" : "?";
                            pathVal = pathVal + sep + "ed=" + ed.ToString(CultureInfo.InvariantCulture);
                        }
                    }
                    else if (trType == "grpc")
                    {
                        net = "grpc";
                        pathVal = GetStr(tr, "service_name");
                    }
                    else if (trType == "httpupgrade")
                    {
                        net = "httpupgrade";
                        pathVal = GetStr(tr, "path");
                        hostVal = ExtractHostString(tr);
                    }
                    else if (trType == "http" || trType == "h2")
                    {
                        net = "http";
                        pathVal = GetStr(tr, "path");
                        hostVal = ExtractHostString(tr);
                    }
                }
                v["net"] = net;
                v["type"] = "none";
                v["host"] = hostVal;
                v["path"] = pathVal;

                var tls = GetDict(raw, "tls");
                if (tls != null && NodeParser.GetBool(tls, "enabled", true))
                {
                    v["tls"] = "tls";
                    string sni = GetStr(tls, "server_name");
                    if (!string.IsNullOrEmpty(sni)) v["sni"] = sni;
                    string alpn = JoinStringList(tls, "alpn");
                    if (!string.IsNullOrEmpty(alpn)) v["alpn"] = alpn;
                    var utls = GetDict(tls, "utls");
                    if (utls != null)
                    {
                        string fp = GetStr(utls, "fingerprint");
                        if (!string.IsNullOrEmpty(fp)) v["fp"] = fp;
                    }
                    if (NodeParser.GetBool(tls, "insecure", false)) v["allowInsecure"] = "1";
                }
                else
                {
                    v["tls"] = "";
                }

                string json = JsonHelper.Format(v);
                string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(json));
                uri = "vmess://" + b64;
                return true;
            }

            if (type == "tuic")
            {
                string uuid = GetStr(raw, "uuid");
                string pwd = GetStr(raw, "password");
                var qs = new List<string>();
                AddQueryIfNotEmpty(qs, "congestion_control", GetStr(raw, "congestion_control"));
                AddQueryIfNotEmpty(qs, "udp_relay_mode", GetStr(raw, "udp_relay_mode"));
                var tls = GetDict(raw, "tls");
                if (tls != null)
                {
                    AddQueryIfNotEmpty(qs, "sni", GetStr(tls, "server_name"));
                    AddQueryIfNotEmpty(qs, "alpn", JoinStringList(tls, "alpn"));
                    if (NodeParser.GetBool(tls, "insecure", false)) AddQuery(qs, "allow_insecure", "1");
                }
                uri = string.Format("tuic://{0}:{1}@{2}{3}{4}",
                    Uri.EscapeDataString(uuid),
                    Uri.EscapeDataString(pwd),
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "anytls")
            {
                string pwd = GetStr(raw, "password");
                var qs = new List<string>();
                AppendTlsQuery(raw, qs, true, true);
                AddQueryIfNotEmpty(qs, "idle_session_check_interval", GetStr(raw, "idle_session_check_interval"));
                AddQueryIfNotEmpty(qs, "idle_session_timeout", GetStr(raw, "idle_session_timeout"));
                int minIdle = GetInt(raw, "min_idle_session", 0);
                if (minIdle > 0) AddQuery(qs, "min_idle_session", minIdle.ToString(CultureInfo.InvariantCulture));
                uri = string.Format("anytls://{0}@{1}{2}{3}",
                    Uri.EscapeDataString(pwd),
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "naive")
            {
                bool isQuic = NodeParser.GetBool(raw, "quic", false);
                string scheme = isQuic ? "naive+quic" : "naive+https";
                string user = GetStr(raw, "username");
                string pwd = GetStr(raw, "password");
                string auth = string.IsNullOrEmpty(user) && string.IsNullOrEmpty(pwd)
                    ? ""
                    : (Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(pwd) + "@");
                var qs = new List<string>();
                var tls = GetDict(raw, "tls");
                if (tls != null)
                {
                    AddQueryIfNotEmpty(qs, "sni", GetStr(tls, "server_name"));
                    if (NodeParser.GetBool(tls, "insecure", false)) AddQuery(qs, "insecure", "1");
                }
                uri = string.Format("{0}://{1}{2}{3}{4}",
                    scheme,
                    auth,
                    FormatHostPort(server, port > 0 ? port : 443),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            if (type == "socks")
            {
                string ver = GetStr(raw, "version").Trim().ToLowerInvariant();
                string scheme = "socks5";
                if (ver == "4a") scheme = "socks4a";
                else if (ver == "4") scheme = "socks4";
                string user = GetStr(raw, "username");
                string pwd = GetStr(raw, "password");
                string auth = "";
                if (!string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(pwd))
                    auth = Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(pwd) + "@";
                uri = string.Format("{0}://{1}{2}{3}",
                    scheme,
                    auth,
                    FormatHostPort(server, port > 0 ? port : 1080),
                    frag);
                return true;
            }

            if (type == "http")
            {
                var tls = GetDict(raw, "tls");
                bool isHttps = tls != null && NodeParser.GetBool(tls, "enabled", true);
                string scheme = isHttps ? "https" : "http";
                string user = GetStr(raw, "username");
                string pwd = GetStr(raw, "password");
                string auth = "";
                if (!string.IsNullOrEmpty(user) || !string.IsNullOrEmpty(pwd))
                    auth = Uri.EscapeDataString(user) + ":" + Uri.EscapeDataString(pwd) + "@";
                var qs = new List<string>();
                if (isHttps) AppendTlsQuery(raw, qs, false, true);
                uri = string.Format("{0}://{1}{2}{3}{4}",
                    scheme,
                    auth,
                    FormatHostPort(server, port > 0 ? port : (isHttps ? 443 : 80)),
                    BuildQuery(qs),
                    frag);
                return true;
            }

            note = string.Format("协议 {0} 暂无通用 URI 标准，请切换至「sing-box JSON」标签复制完整配置。", type);
            return false;
        }

        private static bool TrySerializeWireGuard(Dictionary<string, object> raw, string frag, out string uri, out string note)
        {
            uri = "";
            note = "";
            string privKey = GetStr(raw, "private_key").Trim();
            Dictionary<string, object> peer = null;
            if (raw.ContainsKey("peers") && raw["peers"] is IEnumerable)
            {
                foreach (var p in (IEnumerable)raw["peers"])
                {
                    var pd = p as Dictionary<string, object>;
                    if (pd != null) { peer = pd; break; }
                }
            }
            string peerAddr = peer != null ? GetStr(peer, "address").Trim().Trim('[', ']') : GetStr(raw, "server").Trim().Trim('[', ']');
            int peerPort = peer != null ? GetInt(peer, "port", 51820) : GetInt(raw, "server_port", 51820);
            string pubKey = peer != null ? GetStr(peer, "public_key") : GetStr(raw, "peer_public_key");

            if (string.IsNullOrEmpty(peerAddr) || string.IsNullOrEmpty(privKey))
            {
                note = "WireGuard 缺少 peer address 或 private_key";
                return false;
            }

            var qs = new List<string>();
            AddQueryIfNotEmpty(qs, "publickey", pubKey);

            string addrCsv = JoinStringList(raw, "address");
            if (string.IsNullOrEmpty(addrCsv)) addrCsv = JoinStringList(raw, "local_address");
            AddQueryIfNotEmpty(qs, "address", addrCsv);

            string psk = peer != null ? GetStr(peer, "pre_shared_key") : GetStr(raw, "pre_shared_key");
            AddQueryIfNotEmpty(qs, "presharedkey", psk);

            object resObj = null;
            if (peer != null && peer.ContainsKey("reserved")) resObj = peer["reserved"];
            else if (raw.ContainsKey("reserved")) resObj = raw["reserved"];
            if (resObj != null)
            {
                string resStr = FormatReserved(resObj);
                AddQueryIfNotEmpty(qs, "reserved", resStr);
            }

            int mtu = GetInt(raw, "mtu", 0);
            if (mtu > 0) AddQuery(qs, "mtu", mtu.ToString(CultureInfo.InvariantCulture));

            uri = string.Format("wireguard://{0}@{1}{2}{3}",
                Uri.EscapeDataString(privKey),
                FormatHostPort(peerAddr, peerPort > 0 ? peerPort : 51820),
                BuildQuery(qs),
                frag);
            return true;
        }

        public static string SerializeToSingBoxJson(IList<ParsedNode> nodes)
        {
            if (nodes == null || nodes.Count == 0) return "";
            if (nodes.Count == 1)
            {
                return nodes[0] != null && nodes[0].Raw != null ? JsonHelper.Format(nodes[0].Raw) : "";
            }
            var list = new List<object>(nodes.Count);
            for (int i = 0; i < nodes.Count; i++)
            {
                if (nodes[i] != null && nodes[i].Raw != null)
                    list.Add(nodes[i].Raw);
            }
            return JsonHelper.Format(list);
        }

        public static string SerializeToBase64Subscription(IList<ParsedNode> nodes, out int okCount, out List<string> skippedTags)
        {
            okCount = 0;
            skippedTags = new List<string>();
            if (nodes == null || nodes.Count == 0) return "";
            var lines = new List<string>();
            for (int i = 0; i < nodes.Count; i++)
            {
                string uri, note;
                if (TrySerializeToUri(nodes[i], out uri, out note))
                {
                    lines.Add(uri);
                    okCount++;
                }
                else
                {
                    skippedTags.Add(nodes[i] != null ? (nodes[i].Tag ?? "未命名节点") : "空节点");
                }
            }
            if (lines.Count == 0) return "";
            string joined = string.Join("\n", lines.ToArray());
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(joined));
        }

        private static void AppendTlsQuery(Dictionary<string, object> raw, List<string> qs, bool includeReality, bool useInsecureShortName)
        {
            var tls = GetDict(raw, "tls");
            if (tls == null) return;
            if (!NodeParser.GetBool(tls, "enabled", true)) return;

            var reality = includeReality ? GetDict(tls, "reality") : null;
            bool isReality = reality != null && NodeParser.GetBool(reality, "enabled", false);

            AddQuery(qs, "security", isReality ? "reality" : "tls");
            AddQueryIfNotEmpty(qs, "sni", GetStr(tls, "server_name"));

            var utls = GetDict(tls, "utls");
            if (utls != null && NodeParser.GetBool(utls, "enabled", true))
                AddQueryIfNotEmpty(qs, "fp", GetStr(utls, "fingerprint"));

            if (isReality)
            {
                AddQueryIfNotEmpty(qs, "pbk", GetStr(reality, "public_key"));
                AddQueryIfNotEmpty(qs, "sid", GetStr(reality, "short_id"));
            }

            AddQueryIfNotEmpty(qs, "alpn", JoinStringList(tls, "alpn"));

            if (NodeParser.GetBool(tls, "insecure", false))
                AddQuery(qs, useInsecureShortName ? "insecure" : "allowInsecure", "1");
        }

        private static void AppendTransportQuery(Dictionary<string, object> raw, List<string> qs)
        {
            var tr = GetDict(raw, "transport");
            if (tr == null) return;
            string trType = GetStr(tr, "type").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(trType)) return;

            AddQuery(qs, "type", trType);
            if (trType == "ws")
            {
                string path = GetStr(tr, "path");
                int ed = GetInt(tr, "max_early_data", 0);
                if (ed > 0)
                {
                    string sep = path.Contains("?") ? "&" : "?";
                    path = path + sep + "ed=" + ed.ToString(CultureInfo.InvariantCulture);
                }
                AddQueryIfNotEmpty(qs, "path", path);
                var hdrs = GetDict(tr, "headers");
                if (hdrs != null) AddQueryIfNotEmpty(qs, "host", NodeParser.GetStrIgnoreCase(hdrs, "Host"));
            }
            else if (trType == "grpc")
            {
                AddQueryIfNotEmpty(qs, "serviceName", GetStr(tr, "service_name"));
            }
            else if (trType == "httpupgrade" || trType == "http" || trType == "h2")
            {
                AddQueryIfNotEmpty(qs, "path", GetStr(tr, "path"));
                AddQueryIfNotEmpty(qs, "host", ExtractHostString(tr));
            }
        }

        private static string ExtractHysteria2MPort(Dictionary<string, object> raw, out int firstPort, int fallbackPort)
        {
            firstPort = fallbackPort;
            if (!raw.ContainsKey("server_ports") || raw["server_ports"] == null) return "";

            var parts = new List<string>();
            var spStr = raw["server_ports"] as string;
            if (!string.IsNullOrWhiteSpace(spStr))
            {
                parts.Add(spStr.Trim().Replace(':', '-'));
            }
            else if (raw["server_ports"] is IEnumerable)
            {
                foreach (var x in (IEnumerable)raw["server_ports"])
                {
                    string s = Convert.ToString(x, CultureInfo.InvariantCulture);
                    if (!string.IsNullOrWhiteSpace(s))
                        parts.Add(s.Trim().Replace(':', '-'));
                }
            }
            if (parts.Count == 0) return "";

            string mport = string.Join(",", parts.ToArray());
            if (!raw.ContainsKey("server_port") || fallbackPort <= 0)
            {
                string firstToken = parts[0].Split(new[] { '-' }, StringSplitOptions.RemoveEmptyEntries)[0].Trim();
                int p;
                if (int.TryParse(firstToken, out p) && p > 0 && p <= 65535)
                    firstPort = p;
            }
            return mport;
        }

        private static string FormatHostPort(string host, int port)
        {
            string formattedHost = host.Contains(":") && !host.StartsWith("[")
                ? ("[" + host + "]")
                : host;
            return port > 0 ? (formattedHost + ":" + port.ToString(CultureInfo.InvariantCulture)) : formattedHost;
        }

        private static void AddQuery(List<string> qs, string key, string value)
        {
            qs.Add(Uri.EscapeDataString(key) + "=" + Uri.EscapeDataString(value ?? ""));
        }

        private static void AddQueryIfNotEmpty(List<string> qs, string key, string value)
        {
            if (!string.IsNullOrEmpty(value)) AddQuery(qs, key, value);
        }

        private static string BuildQuery(List<string> qs)
        {
            if (qs == null || qs.Count == 0) return "";
            return "?" + string.Join("&", qs.ToArray());
        }

        private static string Base64UrlSafeNoPad(string text)
        {
            string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(text ?? ""));
            return b64.Replace('+', '-').Replace('/', '_').TrimEnd('=');
        }

        private static string FormatReserved(object resObj)
        {
            if (resObj == null) return "";
            var s = resObj as string;
            if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
            var en = resObj as IEnumerable;
            if (en != null)
            {
                var nums = new List<string>();
                foreach (var x in en)
                {
                    if (x != null) nums.Add(Convert.ToString(x, CultureInfo.InvariantCulture));
                }
                return string.Join(",", nums.ToArray());
            }
            return "";
        }

        private static string ExtractHostString(Dictionary<string, object> tr)
        {
            if (tr == null || !tr.ContainsKey("host") || tr["host"] == null) return "";
            var s = tr["host"] as string;
            if (s != null) return s.Trim();
            var en = tr["host"] as IEnumerable;
            if (en != null)
            {
                var list = new List<string>();
                foreach (var item in en)
                {
                    string v = Convert.ToString(item, CultureInfo.InvariantCulture).Trim();
                    if (!string.IsNullOrEmpty(v)) list.Add(v);
                }
                return string.Join(",", list.ToArray());
            }
            return "";
        }

        private static string JoinStringList(Dictionary<string, object> dict, string key)
        {
            if (dict == null || !dict.ContainsKey(key) || dict[key] == null) return "";
            var s = dict[key] as string;
            if (s != null) return s.Trim();
            var en = dict[key] as IEnumerable;
            if (en != null)
            {
                var list = new List<string>();
                foreach (var item in en)
                {
                    string v = Convert.ToString(item, CultureInfo.InvariantCulture).Trim();
                    if (!string.IsNullOrEmpty(v)) list.Add(v);
                }
                return string.Join(",", list.ToArray());
            }
            return "";
        }

        private static Dictionary<string, object> GetDict(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val))
                return val as Dictionary<string, object>;
            return null;
        }

        private static string GetStr(Dictionary<string, object> dict, string key)
        {
            return NodeParser.GetStr(dict, key);
        }

        private static int GetInt(Dictionary<string, object> dict, string key, int fallback)
        {
            object val;
            if (dict == null || !dict.TryGetValue(key, out val) || val == null) return fallback;
            int parsed;
            if (int.TryParse(Convert.ToString(val, CultureInfo.InvariantCulture).Trim(), out parsed))
                return parsed;
            return fallback;
        }
    }
}
