using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;

namespace SingBoxMerger
{
    /// <summary>
    /// sing-box 节点 -> Mihomo (Clash Meta 1.19+) 节点转换器（支持 12 种协议 + dialer-proxy 环路断链）
    /// </summary>
    public static class MihomoProxyConverter
    {
        public static List<Dictionary<string, object>> ConvertAll(
            List<ParsedNode> candidateNodes,
            out List<string> convertedTags,
            out int skippedCount)
        {
            return ConvertAll(candidateNodes, null, out convertedTags, out skippedCount);
        }

        public static List<Dictionary<string, object>> ConvertAll(
            List<ParsedNode> candidateNodes,
            GeneratorOptions opts,
            out List<string> convertedTags,
            out int skippedCount)
        {
            skippedCount = 0;
            convertedTags = new List<string>();
            var mihomoProxies = new List<Dictionary<string, object>>();
            var proxyByName = new Dictionary<string, Dictionary<string, object>>(StringComparer.Ordinal);

            foreach (var n in candidateNodes)
            {
                var mp = ConvertSingle(n);
                if (mp == null)
                {
                    skippedCount++;
                    continue;
                }
                if (opts != null)
                {
                    string mpType = mp.ContainsKey("type") ? Convert.ToString(mp["type"]).ToLowerInvariant() : "";
                    if (opts.EnableTcpFastOpen && (mpType == "vless" || mpType == "vmess" || mpType == "trojan" || mpType == "ss" || mpType == "socks5" || mpType == "http"))
                        mp["tfo"] = true;
                    if (opts.EnableTcpMultiPath && (mpType == "vless" || mpType == "vmess" || mpType == "trojan" || mpType == "ss"))
                        mp["mptcp"] = true;
                }
                mihomoProxies.Add(mp);
                convertedTags.Add(n.Tag);
                proxyByName[n.Tag] = mp;
            }

            // 校验并清理 dialer-proxy（仅允许指向已转换的有效节点，防止自环与多节点环路）
            foreach (var mp in mihomoProxies)
            {
                if (!mp.ContainsKey("dialer-proxy")) continue;
                string name = Convert.ToString(mp["name"]);
                string dp = Convert.ToString(mp["dialer-proxy"]).Trim();
                if (string.IsNullOrEmpty(dp) ||
                    string.Equals(dp, "direct", StringComparison.OrdinalIgnoreCase) ||
                    dp == name ||
                    !proxyByName.ContainsKey(dp))
                {
                    mp.Remove("dialer-proxy");
                }
                else
                {
                    mp["dialer-proxy"] = dp;
                }
            }

            foreach (var mp in mihomoProxies)
            {
                if (!mp.ContainsKey("dialer-proxy")) continue;
                string startName = Convert.ToString(mp["name"]);
                var visited = new HashSet<string>(StringComparer.Ordinal) { startName };
                string cur = Convert.ToString(mp["dialer-proxy"]);
                while (!string.IsNullOrEmpty(cur))
                {
                    if (!visited.Add(cur))
                    {
                        mp.Remove("dialer-proxy");
                        break;
                    }
                    Dictionary<string, object> nextProxy;
                    if (!proxyByName.TryGetValue(cur, out nextProxy) || !nextProxy.ContainsKey("dialer-proxy"))
                        break;
                    cur = Convert.ToString(nextProxy["dialer-proxy"]);
                }
            }

            return mihomoProxies;
        }

        internal static Dictionary<string, object> ConvertSingle(ParsedNode node)
        {
            if (node == null || node.Raw == null) return null;
            var raw = node.Raw;
            string type = NodeParser.GetStr(raw, "type").Trim().ToLowerInvariant();
            string server = NodeParser.GetStr(raw, "server").Trim().Trim('[', ']');
            int port = GetInt(raw, "server_port", 0);

            Dictionary<string, object> m = null;
            if (type == "wireguard")
            {
                m = ConvertWireGuard(node.Tag, raw);
            }
            else
            {
                string hyPortsStr = null;
                if (port <= 0 && type == "hysteria2")
                {
                    port = ExtractBasePortFromServerPorts(raw, out hyPortsStr);
                }
                if (string.IsNullOrEmpty(server) || port <= 0 || port > 65535) return null;
                switch (type)
                {
                    case "vless": m = ConvertVless(node.Tag, raw, server, port); break;
                    case "vmess": m = ConvertVmess(node.Tag, raw, server, port); break;
                    case "trojan": m = ConvertTrojan(node.Tag, raw, server, port); break;
                    case "shadowsocks": m = ConvertShadowsocks(node.Tag, raw, server, port); break;
                    case "hysteria2": m = ConvertHysteria2(node.Tag, raw, server, port, hyPortsStr); break;
                    case "hysteria": m = ConvertHysteria(node.Tag, raw, server, port); break;
                    case "tuic": m = ConvertTuic(node.Tag, raw, server, port); break;
                    case "anytls": m = ConvertAnyTls(node.Tag, raw, server, port); break;
                    case "socks": m = ConvertSocks(node.Tag, raw, server, port); break;
                    case "http": m = ConvertHttp(node.Tag, raw, server, port); break;
                    case "ssh": m = ConvertSsh(node.Tag, raw, server, port); break;
                    case "snell": m = ConvertSnell(node.Tag, raw, server, port); break;
                    default: return null;
                }
            }

            if (m != null && raw.ContainsKey("detour"))
            {
                string det = NodeParser.GetStr(raw, "detour").Trim();
                if (!string.IsNullOrEmpty(det) && !string.Equals(det, "direct", StringComparison.OrdinalIgnoreCase))
                    m["dialer-proxy"] = det;
            }
            return m;
        }

        private static Dictionary<string, object> ConvertVless(string name, Dictionary<string, object> raw, string server, int port)
        {
            string uuid = NodeParser.GetStr(raw, "uuid");
            if (string.IsNullOrEmpty(uuid)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "vless" }, { "server", server }, { "port", port },
                { "uuid", uuid }, { "udp", true }
            };
            string flow = NodeParser.GetStr(raw, "flow");
            if (!string.IsNullOrEmpty(flow)) m["flow"] = flow;
            string pe = NodeParser.GetStr(raw, "packet_encoding");
            if (!string.IsNullOrEmpty(pe)) m["packet-encoding"] = pe;
            ApplyTls(raw, m, "servername", true);
            ApplyTransport(raw, m);
            return m;
        }

        private static Dictionary<string, object> ConvertVmess(string name, Dictionary<string, object> raw, string server, int port)
        {
            string uuid = NodeParser.GetStr(raw, "uuid");
            if (string.IsNullOrEmpty(uuid)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "vmess" }, { "server", server }, { "port", port },
                { "uuid", uuid }, { "alterId", GetInt(raw, "alter_id", 0) },
                { "cipher", NonEmpty(NodeParser.GetStr(raw, "security"), "auto") }, { "udp", true }
            };
            ApplyTls(raw, m, "servername", false);
            ApplyTransport(raw, m);
            return m;
        }

        private static Dictionary<string, object> ConvertTrojan(string name, Dictionary<string, object> raw, string server, int port)
        {
            string pwd = NodeParser.GetStr(raw, "password");
            if (string.IsNullOrEmpty(pwd)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "trojan" }, { "server", server }, { "port", port },
                { "password", pwd }, { "udp", true }
            };
            ApplyTls(raw, m, "sni", true);
            m.Remove("tls");
            ApplyTransport(raw, m);
            return m;
        }

        private static Dictionary<string, object> ConvertShadowsocks(string name, Dictionary<string, object> raw, string server, int port)
        {
            string method = NodeParser.GetStr(raw, "method");
            string pwd = NodeParser.GetStr(raw, "password");
            if (string.IsNullOrEmpty(method)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "ss" }, { "server", server }, { "port", port },
                { "cipher", method }, { "password", pwd }, { "udp", true }
            };
            string plugin = NodeParser.GetStr(raw, "plugin");
            if (!string.IsNullOrEmpty(plugin))
            {
                string lowPlugin = plugin.Trim().ToLowerInvariant();
                m["plugin"] = (lowPlugin == "obfs-local" || lowPlugin == "simple-obfs") ? "obfs" : plugin;
                string pOpts = NodeParser.GetStr(raw, "plugin_opts");
                if (!string.IsNullOrEmpty(pOpts))
                {
                    var optDict = new Dictionary<string, object>();
                    foreach (var pair in pOpts.Split(';'))
                    {
                        string trimmed = pair.Trim();
                        if (string.IsNullOrEmpty(trimmed)) continue;
                        int eq = trimmed.IndexOf('=');
                        if (eq > 0)
                        {
                            string k = trimmed.Substring(0, eq).Trim();
                            string v = trimmed.Substring(eq + 1).Trim();
                            if (k == "obfs") k = "mode";
                            if (k == "obfs-host") k = "host";
                            if (string.Equals(v, "true", StringComparison.OrdinalIgnoreCase)) optDict[k] = true;
                            else if (string.Equals(v, "false", StringComparison.OrdinalIgnoreCase)) optDict[k] = false;
                            else optDict[k] = v;
                        }
                        else
                        {
                            optDict[trimmed] = true;
                        }
                    }
                    if (optDict.Count > 0) m["plugin-opts"] = optDict;
                }
            }
            return m;
        }

        private static int ExtractBasePortFromServerPorts(Dictionary<string, object> raw, out string mihomoPorts)
        {
            mihomoPorts = null;
            if (raw == null || !raw.ContainsKey("server_ports") || raw["server_ports"] == null) return 0;
            var items = new List<string>();
            if (raw["server_ports"] is string)
                items.Add((string)raw["server_ports"]);
            else if (raw["server_ports"] is IList)
            {
                foreach (var obj in (IList)raw["server_ports"])
                    items.Add(Convert.ToString(obj));
            }
            if (items.Count == 0) return 0;
            var parts = new List<string>();
            int firstPort = 0;
            foreach (var rawStr in items)
            {
                string s = (rawStr ?? "").Trim();
                if (string.IsNullOrEmpty(s)) continue;
                string normalized = s.Replace(':', '-');
                parts.Add(normalized);
                if (firstPort <= 0)
                {
                    string[] splitItems = normalized.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                    string firstItem = splitItems.Length > 0 ? splitItems[0] : normalized;
                    int dash = firstItem.IndexOf('-');
                    string pTok = dash > 0 ? firstItem.Substring(0, dash) : firstItem;
                    int p;
                    if (int.TryParse(pTok.Trim(), out p) && p > 0 && p <= 65535)
                        firstPort = p;
                }
            }
            if (parts.Count > 0) mihomoPorts = string.Join(",", parts.ToArray());
            return firstPort;
        }

        private static Dictionary<string, object> ConvertHysteria2(string name, Dictionary<string, object> raw, string server, int port, string hyPortsStr)
        {
            string pwd = NodeParser.GetStr(raw, "password");
            if (string.IsNullOrEmpty(pwd)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "hysteria2" }, { "server", server }, { "port", port },
                { "password", pwd }
            };
            if (!string.IsNullOrEmpty(hyPortsStr))
            {
                m["ports"] = hyPortsStr;
            }
            else if (raw.ContainsKey("server_ports"))
            {
                string pStr;
                ExtractBasePortFromServerPorts(raw, out pStr);
                if (!string.IsNullOrEmpty(pStr)) m["ports"] = pStr;
            }
            int up = GetInt(raw, "up_mbps", 0);
            int down = GetInt(raw, "down_mbps", 0);
            if (up > 0) m["up"] = up + " Mbps";
            if (down > 0) m["down"] = down + " Mbps";
            var obfs = raw.ContainsKey("obfs") ? raw["obfs"] as Dictionary<string, object> : null;
            if (obfs != null)
            {
                string obfsType = NodeParser.GetStr(obfs, "type");
                string obfsPwd = NodeParser.GetStr(obfs, "password");
                if (!string.IsNullOrEmpty(obfsType)) m["obfs"] = obfsType;
                if (!string.IsNullOrEmpty(obfsPwd)) m["obfs-password"] = obfsPwd;
            }
            ApplyTls(raw, m, "sni", false);
            m.Remove("tls");
            return m;
        }

        private static Dictionary<string, object> ConvertHysteria(string name, Dictionary<string, object> raw, string server, int port)
        {
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "hysteria" }, { "server", server }, { "port", port }
            };
            string authStr = NodeParser.GetStr(raw, "auth_str");
            if (!string.IsNullOrEmpty(authStr)) m["auth-str"] = authStr;
            string up = NodeParser.GetStr(raw, "up");
            string down = NodeParser.GetStr(raw, "down");
            if (string.IsNullOrEmpty(up))
            {
                int upMbps = GetInt(raw, "up_mbps", 0);
                if (upMbps > 0) up = upMbps + " Mbps";
            }
            if (string.IsNullOrEmpty(down))
            {
                int downMbps = GetInt(raw, "down_mbps", 0);
                if (downMbps > 0) down = downMbps + " Mbps";
            }
            if (!string.IsNullOrEmpty(up)) m["up"] = up;
            if (!string.IsNullOrEmpty(down)) m["down"] = down;
            string obfs = NodeParser.GetStr(raw, "obfs");
            if (!string.IsNullOrEmpty(obfs)) m["obfs"] = obfs;
            ApplyTls(raw, m, "sni", false);
            m.Remove("tls");
            return m;
        }

        private static Dictionary<string, object> ConvertTuic(string name, Dictionary<string, object> raw, string server, int port)
        {
            string uuid = NodeParser.GetStr(raw, "uuid");
            if (string.IsNullOrEmpty(uuid)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "tuic" }, { "server", server }, { "port", port }, { "uuid", uuid }
            };
            string pwd = NodeParser.GetStr(raw, "password");
            if (!string.IsNullOrEmpty(pwd)) m["password"] = pwd;
            string cc = NodeParser.GetStr(raw, "congestion_control");
            if (!string.IsNullOrEmpty(cc)) m["congestion-controller"] = cc;
            string urm = NodeParser.GetStr(raw, "udp_relay_mode");
            if (!string.IsNullOrEmpty(urm)) m["udp-relay-mode"] = urm;
            if (GetBool(raw, "zero_rtt_handshake")) m["reduce-rtt"] = true;
            ApplyTls(raw, m, "sni", false);
            m.Remove("tls");
            return m;
        }

        private static Dictionary<string, object> ConvertAnyTls(string name, Dictionary<string, object> raw, string server, int port)
        {
            string pwd = NodeParser.GetStr(raw, "password");
            if (string.IsNullOrEmpty(pwd)) return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "anytls" }, { "server", server }, { "port", port },
                { "password", pwd }, { "udp", true }
            };
            ApplyTls(raw, m, "sni", false);
            m.Remove("tls");
            return m;
        }

        private static Dictionary<string, object> ConvertWireGuard(string name, Dictionary<string, object> raw)
        {
            string server = NodeParser.GetStr(raw, "server").Trim();
            int port = GetInt(raw, "server_port", 0);
            string pubKey = NodeParser.GetStr(raw, "peer_public_key");
            string psk = NodeParser.GetStr(raw, "pre_shared_key");
            object reservedObj = raw.ContainsKey("reserved") ? raw["reserved"] : null;

            var peers = raw.ContainsKey("peers") ? raw["peers"] as IList : null;
            if (peers != null && peers.Count > 0)
            {
                var p0 = peers[0] as Dictionary<string, object>;
                if (p0 != null)
                {
                    if (string.IsNullOrEmpty(server)) server = NodeParser.GetStr(p0, "address").Trim();
                    if (port <= 0) port = GetInt(p0, "port", 0);
                    if (string.IsNullOrEmpty(pubKey)) pubKey = NodeParser.GetStr(p0, "public_key");
                    if (string.IsNullOrEmpty(psk)) psk = NodeParser.GetStr(p0, "pre_shared_key");
                    if (reservedObj == null && p0.ContainsKey("reserved")) reservedObj = p0["reserved"];
                }
            }

            string privKey = NodeParser.GetStr(raw, "private_key");
            if (string.IsNullOrEmpty(server) || port <= 0 || string.IsNullOrEmpty(privKey) || string.IsNullOrEmpty(pubKey))
                return null;

            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "wireguard" }, { "server", server }, { "port", port },
                { "private-key", privKey }, { "public-key", pubKey }, { "udp", true }
            };

            object addrRaw = raw.ContainsKey("address") ? raw["address"] : (raw.ContainsKey("local_address") ? raw["local_address"] : null);
            var addrItems = new List<string>();
            if (addrRaw is string)
                addrItems.Add((string)addrRaw);
            else if (addrRaw is IList)
            {
                foreach (var a in (IList)addrRaw) addrItems.Add(Convert.ToString(a));
            }
            foreach (var aStr in addrItems)
            {
                string s = (aStr ?? "").Trim();
                int slash = s.IndexOf('/');
                if (slash > 0) s = s.Substring(0, slash);
                if (s.Contains(":")) { if (!m.ContainsKey("ipv6")) m["ipv6"] = s; }
                else if (!string.IsNullOrEmpty(s)) { if (!m.ContainsKey("ip")) m["ip"] = s; }
            }
            if (!m.ContainsKey("ip") && !m.ContainsKey("ipv6")) m["ip"] = "10.0.0.2";
            if (!string.IsNullOrEmpty(psk)) m["pre-shared-key"] = psk;
            if (reservedObj != null)
            {
                if (reservedObj is string)
                {
                    try
                    {
                        byte[] rb = Convert.FromBase64String(((string)reservedObj).Trim());
                        if (rb.Length == 3)
                            m["reserved"] = new List<object> { (int)rb[0], (int)rb[1], (int)rb[2] };
                    }
                    catch { }
                }
                else
                {
                    m["reserved"] = reservedObj;
                }
            }
            int mtu = GetInt(raw, "mtu", 0);
            if (mtu > 0) m["mtu"] = mtu;
            return m;
        }

        private static Dictionary<string, object> ConvertSocks(string name, Dictionary<string, object> raw, string server, int port)
        {
            string ver = NodeParser.GetStr(raw, "version").Trim().ToLowerInvariant();
            if (!string.IsNullOrEmpty(ver) && ver != "5") return null;
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "socks5" }, { "server", server }, { "port", port }, { "udp", true }
            };
            string user = NodeParser.GetStr(raw, "username");
            string pwd = NodeParser.GetStr(raw, "password");
            if (!string.IsNullOrEmpty(user)) m["username"] = user;
            if (!string.IsNullOrEmpty(pwd)) m["password"] = pwd;
            return m;
        }

        private static Dictionary<string, object> ConvertHttp(string name, Dictionary<string, object> raw, string server, int port)
        {
            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "http" }, { "server", server }, { "port", port }
            };
            string user = NodeParser.GetStr(raw, "username");
            string pwd = NodeParser.GetStr(raw, "password");
            if (!string.IsNullOrEmpty(user)) m["username"] = user;
            if (!string.IsNullOrEmpty(pwd)) m["password"] = pwd;
            ApplyTls(raw, m, "sni", false);
            return m;
        }

        private static Dictionary<string, object> ConvertSsh(string name, Dictionary<string, object> raw, string server, int port)
        {
            string pwd = NodeParser.GetStr(raw, "password");
            string pk = "";
            if (raw.ContainsKey("private_key") && raw["private_key"] != null)
            {
                if (raw["private_key"] is IList)
                {
                    var lines = new List<string>();
                    foreach (var ln in (IList)raw["private_key"]) lines.Add(Convert.ToString(ln));
                    pk = string.Join("\n", lines.ToArray());
                }
                else
                {
                    pk = Convert.ToString(raw["private_key"]);
                }
            }
            if (string.IsNullOrEmpty(pk)) pk = NodeParser.GetStr(raw, "private_key_path");
            if (string.IsNullOrEmpty(pwd) && string.IsNullOrEmpty(pk)) return null;

            var m = new Dictionary<string, object>
            {
                { "name", name }, { "type", "ssh" }, { "server", server }, { "port", port },
                { "username", NonEmpty(NodeParser.GetStr(raw, "user"), "root") }
            };
            if (!string.IsNullOrEmpty(pwd)) m["password"] = pwd;
            if (!string.IsNullOrEmpty(pk)) m["private-key"] = pk;
            string pp = NodeParser.GetStr(raw, "private_key_passphrase");
            if (!string.IsNullOrEmpty(pp)) m["private-key-passphrase"] = pp;
            if (raw.ContainsKey("host_key") && raw["host_key"] is IList) m["host-key"] = raw["host_key"];
            if (raw.ContainsKey("host_key_algorithms") && raw["host_key_algorithms"] is IList) m["host-key-algorithms"] = raw["host_key_algorithms"];
            return m;
        }

        private static Dictionary<string, object> ConvertSnell(string name, Dictionary<string, object> raw, string server, int port)
        {
            string psk = NodeParser.GetStr(raw, "psk");
            if (string.IsNullOrEmpty(psk)) return null;
            return new Dictionary<string, object>
            {
                { "name", name }, { "type", "snell" }, { "server", server }, { "port", port },
                { "psk", psk }, { "version", GetInt(raw, "version", 4) }
            };
        }

        private static void ApplyTls(Dictionary<string, object> raw, Dictionary<string, object> m, string sniKey, bool allowReality)
        {
            var tls = raw.ContainsKey("tls") ? raw["tls"] as Dictionary<string, object> : null;
            if (tls == null || !GetBool(tls, "enabled")) return;

            m["tls"] = true;
            string sni = NodeParser.GetStr(tls, "server_name");
            if (!string.IsNullOrEmpty(sni)) m[sniKey] = sni;
            if (GetBool(tls, "insecure")) m["skip-cert-verify"] = true;

            if (tls.ContainsKey("alpn") && tls["alpn"] != null)
            {
                var list = new List<object>();
                if (tls["alpn"] is string)
                {
                    string s = ((string)tls["alpn"]).Trim();
                    if (!string.IsNullOrEmpty(s)) list.Add(s);
                }
                else if (tls["alpn"] is IList)
                {
                    foreach (var a in (IList)tls["alpn"])
                    {
                        string s = Convert.ToString(a).Trim();
                        if (!string.IsNullOrEmpty(s)) list.Add(s);
                    }
                }
                if (list.Count > 0) m["alpn"] = list;
            }

            var utls = tls.ContainsKey("utls") ? tls["utls"] as Dictionary<string, object> : null;
            if (utls != null && GetBool(utls, "enabled"))
            {
                string fp = NodeParser.GetStr(utls, "fingerprint");
                if (!string.IsNullOrEmpty(fp)) m["client-fingerprint"] = fp;
            }

            if (allowReality)
            {
                var reality = tls.ContainsKey("reality") ? tls["reality"] as Dictionary<string, object> : null;
                if (reality != null && GetBool(reality, "enabled"))
                {
                    var rOpts = new Dictionary<string, object>();
                    string pbk = NodeParser.GetStr(reality, "public_key");
                    string sid = NodeParser.GetStr(reality, "short_id");
                    if (!string.IsNullOrEmpty(pbk)) rOpts["public-key"] = pbk;
                    if (!string.IsNullOrEmpty(sid)) rOpts["short-id"] = sid;
                    if (rOpts.Count > 0) m["reality-opts"] = rOpts;
                }
            }
        }

        private static void ApplyTransport(Dictionary<string, object> raw, Dictionary<string, object> m)
        {
            var tr = raw.ContainsKey("transport") ? raw["transport"] as Dictionary<string, object> : null;
            if (tr == null) return;
            string tType = NodeParser.GetStr(tr, "type").Trim().ToLowerInvariant();
            if (string.IsNullOrEmpty(tType) || tType == "tcp") return;

            if (tType == "ws" || tType == "httpupgrade")
            {
                m["network"] = "ws";
                var wsOpts = new Dictionary<string, object>();
                string path = NodeParser.GetStr(tr, "path");
                if (!string.IsNullOrEmpty(path)) wsOpts["path"] = path;
                var headers = tr.ContainsKey("headers") ? tr["headers"] as Dictionary<string, object> : null;
                Dictionary<string, object> hdrCopy = headers != null ? JsonHelper.DeepCloneDict(headers) : new Dictionary<string, object>();
                if (tType == "ws")
                {
                    int maxEd = GetInt(tr, "max_early_data", 0);
                    if (maxEd > 0)
                    {
                        wsOpts["max-early-data"] = maxEd;
                        string edHdr = NodeParser.GetStr(tr, "early_data_header_name");
                        if (!string.IsNullOrEmpty(edHdr)) wsOpts["early-data-header-name"] = edHdr;
                    }
                }
                if (tType == "httpupgrade")
                {
                    string hostStr = NodeParser.GetStr(tr, "host");
                    bool hasHostKey = false;
                    foreach (var hk in hdrCopy.Keys)
                    {
                        if (string.Equals(hk, "Host", StringComparison.OrdinalIgnoreCase)) { hasHostKey = true; break; }
                    }
                    if (!string.IsNullOrEmpty(hostStr) && !hasHostKey)
                        hdrCopy["Host"] = hostStr;
                    wsOpts["v2ray-http-upgrade"] = true;
                }
                if (hdrCopy.Count > 0) wsOpts["headers"] = hdrCopy;
                if (wsOpts.Count > 0) m["ws-opts"] = wsOpts;
            }
            else if (tType == "grpc")
            {
                m["network"] = "grpc";
                string sn = NodeParser.GetStr(tr, "service_name");
                if (!string.IsNullOrEmpty(sn))
                    m["grpc-opts"] = new Dictionary<string, object> { { "grpc-service-name", sn } };
            }
            else if (tType == "http")
            {
                m["network"] = "h2";
                var h2Opts = new Dictionary<string, object>();
                string path = NodeParser.GetStr(tr, "path");
                if (!string.IsNullOrEmpty(path)) h2Opts["path"] = path;
                if (tr.ContainsKey("host"))
                {
                    if (tr["host"] is IList) h2Opts["host"] = tr["host"];
                    else if (tr["host"] is string && !string.IsNullOrWhiteSpace((string)tr["host"]))
                        h2Opts["host"] = new List<object> { ((string)tr["host"]).Trim() };
                }
                if (h2Opts.Count > 0) m["h2-opts"] = h2Opts;
            }
        }

        private static int GetInt(Dictionary<string, object> d, string key, int defVal)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return defVal;
            int v;
            return int.TryParse(Convert.ToString(d[key], CultureInfo.InvariantCulture), out v) ? v : defVal;
        }

        private static bool GetBool(Dictionary<string, object> d, string key)
        {
            if (d == null || !d.ContainsKey(key) || d[key] == null) return false;
            if (d[key] is bool) return (bool)d[key];
            bool b;
            return bool.TryParse(Convert.ToString(d[key]), out b) && b;
        }

        private static string NonEmpty(string val, string fallback)
        {
            return string.IsNullOrWhiteSpace(val) ? fallback : val;
        }
    }
}
