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
        public static bool IsTemplateOrDummyNode(ParsedNode node, out string reason)
        {
            reason = "";
            if (node == null || node.Raw == null)
            {
                reason = "空节点";
                return true;
            }

            string tag = node.Tag ?? "";
            if (TemplateTagRegex.IsMatch(tag.Trim()))
            {
                reason = "匹配模板/信息节点名称";
                return true;
            }

            string host = GetStr(node.Raw, "server").Trim().Trim('[', ']');
            if (string.IsNullOrEmpty(host) && node.Raw.ContainsKey("peers"))
            {
                var peers = node.Raw["peers"] as IEnumerable;
                if (peers != null)
                {
                    foreach (var p in peers)
                    {
                        var pd = p as Dictionary<string, object>;
                        if (pd != null && !string.IsNullOrEmpty(GetStr(pd, "address")))
                        {
                            host = GetStr(pd, "address").Trim().Trim('[', ']');
                            break;
                        }
                    }
                }
            }

            if (!string.IsNullOrEmpty(host) && TemplateHostRegex.IsMatch(host))
            {
                reason = "占位/本地服务器地址 (" + host + ")";
                return true;
            }

            foreach (var secretKey in new[] { "uuid", "password", "psk", "auth_str" })
            {
                string val = GetStr(node.Raw, secretKey).Trim();
                if (!string.IsNullOrEmpty(val) && TemplateSecretRegex.IsMatch(val))
                {
                    reason = "占位密钥/UUID";
                    return true;
                }
            }

            return false;
        }

        public static Dictionary<string, object> MigrateLegacyWireGuardIfNeeded(Dictionary<string, object> wg)
        {
            if (wg == null) return wg;
            bool hasLegacyTop = wg.ContainsKey("server") || wg.ContainsKey("local_address") ||
                                wg.ContainsKey("system_interface") || wg.ContainsKey("interface_name");
            bool hasLegacyPeer = false;
            if (wg.ContainsKey("peers") && wg["peers"] is IEnumerable)
            {
                foreach (var p in (IEnumerable)wg["peers"])
                {
                    var pd = p as Dictionary<string, object>;
                    if (pd != null && (pd.ContainsKey("server") || pd.ContainsKey("server_port")))
                    {
                        hasLegacyPeer = true;
                        break;
                    }
                }
            }
            if (!hasLegacyTop && !hasLegacyPeer) return wg;

            var ep = new Dictionary<string, object>
            {
                { "type", "wireguard" },
                { "tag", GetStr(wg, "tag") },
                { "private_key", GetStr(wg, "private_key") }
            };

            if (wg.ContainsKey("local_address")) ep["address"] = wg["local_address"];
            else if (wg.ContainsKey("address")) ep["address"] = wg["address"];
            if (wg.ContainsKey("mtu")) ep["mtu"] = wg["mtu"];
            if (wg.ContainsKey("system_interface")) ep["system"] = wg["system_interface"];
            else if (wg.ContainsKey("system")) ep["system"] = wg["system"];
            if (wg.ContainsKey("interface_name")) ep["name"] = wg["interface_name"];
            else if (wg.ContainsKey("name")) ep["name"] = wg["name"];
            if (wg.ContainsKey("workers")) ep["workers"] = wg["workers"];
            if (wg.ContainsKey("listen_port")) ep["listen_port"] = wg["listen_port"];
            if (wg.ContainsKey("detour")) ep["detour"] = wg["detour"];
            if (wg.ContainsKey("domain_resolver")) ep["domain_resolver"] = wg["domain_resolver"];

            var newPeers = new List<object>();
            if (wg.ContainsKey("peers") && wg["peers"] is IEnumerable)
            {
                foreach (var p in (IEnumerable)wg["peers"])
                {
                    var pd = p as Dictionary<string, object>;
                    if (pd == null) continue;
                    var np = JsonHelper.DeepCloneDict(pd);
                    if (np.ContainsKey("server"))
                    {
                        if (!np.ContainsKey("address")) np["address"] = np["server"];
                        np.Remove("server");
                    }
                    if (np.ContainsKey("server_port"))
                    {
                        if (!np.ContainsKey("port")) np["port"] = np["server_port"];
                        np.Remove("server_port");
                    }
                    if (!np.ContainsKey("allowed_ips"))
                        np["allowed_ips"] = new List<object> { "0.0.0.0/0", "::/0" };
                    newPeers.Add(np);
                }
            }
            if (newPeers.Count == 0 && wg.ContainsKey("server"))
            {
                var peer = new Dictionary<string, object>
                {
                    { "address", GetStr(wg, "server") },
                    { "port", wg.ContainsKey("server_port") ? wg["server_port"] : 51820 },
                    { "public_key", GetStr(wg, "peer_public_key") },
                    { "allowed_ips", new List<object> { "0.0.0.0/0", "::/0" } }
                };
                if (wg.ContainsKey("pre_shared_key") && !string.IsNullOrEmpty(GetStr(wg, "pre_shared_key")))
                    peer["pre_shared_key"] = wg["pre_shared_key"];
                if (wg.ContainsKey("reserved"))
                    peer["reserved"] = wg["reserved"];
                newPeers.Add(peer);
            }

            if (newPeers.Count > 0) ep["peers"] = newPeers;
            return ep;
        }

        public static void SanitizeNodeFor114(Dictionary<string, object> node)
        {
            if (node == null) return;
            node.Remove("domain_strategy");
            string nType = GetStr(node, "type").Trim().ToLowerInvariant();
            if (node.ContainsKey("server") && node["server"] is string)
                node["server"] = ((string)node["server"]).Trim().Trim('[', ']');
            if (node.ContainsKey("peers") && node["peers"] is IEnumerable)
            {
                foreach (var pObj in (IEnumerable)node["peers"])
                {
                    var pd = pObj as Dictionary<string, object>;
                    if (pd != null && pd.ContainsKey("address") && pd["address"] is string)
                        pd["address"] = ((string)pd["address"]).Trim().Trim('[', ']');
                }
            }
            if (nType == "shadowsocks" && node.ContainsKey("plugin"))
            {
                string pl = GetStr(node, "plugin").Trim().ToLowerInvariant();
                if (pl == "obfs" || pl == "simple-obfs")
                    node["plugin"] = "obfs-local";
            }
            if (nType == "hysteria" || nType == "hysteria2" || nType == "tuic" || nType == "naive")
            {
                var tlsDict = node.ContainsKey("tls") ? node["tls"] as Dictionary<string, object> : null;
                if (tlsDict != null)
                {
                    tlsDict.Remove("utls");
                    tlsDict.Remove("reality");
                }
            }
            if (nType == "hysteria")
            {
                // sing-box 1.14.0 弃用的 Hysteria v1 旧流控字段（将于 1.16.0 移除）
                node.Remove("recv_window_conn");
                node.Remove("recv_window");
                node.Remove("recv_window_client");
                node.Remove("max_conn_client");
                node.Remove("disable_mtu_discovery");
            }
            // 仅保留安全的本地/直连 DNS 解析器（拒绝 DNS-FakeIP 和 DNS-Proxy 防止引导死循环或 NoTUN 校验失败）
            if (node.ContainsKey("domain_resolver"))
            {
                string drTag = "";
                var drDict = node["domain_resolver"] as Dictionary<string, object>;
                if (drDict != null)
                {
                    drTag = GetStr(drDict, "server");
                    string drStrat = GetStr(drDict, "strategy").ToLowerInvariant();
                    if (drStrat == "prefer_ipv4" || drStrat == "prefer_ipv6")
                        drDict.Remove("strategy");
                }
                else drTag = GetStr(node, "domain_resolver");
                if (drTag != "DNS-Direct" && drTag != "DNS-Local")
                    node.Remove("domain_resolver");
            }
            // Hysteria2 等协议中 server_ports 非空时与 server_port 互斥；若为空则移除 server_ports
            if (node.ContainsKey("server_ports"))
            {
                bool hasPorts = false;
                var spVal = node["server_ports"];
                var spStr = spVal as string;
                if (spStr != null) hasPorts = !string.IsNullOrWhiteSpace(spStr);
                else if (spVal is IEnumerable)
                {
                    foreach (var x in (IEnumerable)spVal)
                    {
                        if (!string.IsNullOrWhiteSpace(Convert.ToString(x))) { hasPorts = true; break; }
                    }
                }
                if (hasPorts) node.Remove("server_port");
                else node.Remove("server_ports");
            }

            if (!node.ContainsKey("tag") || string.IsNullOrWhiteSpace(GetStr(node, "tag")))
            {
                string type = GetStr(node, "type");
                string server = ExtractDisplayServer(node);
                node["tag"] = string.IsNullOrEmpty(server) ? type : string.Format("{0}-{1}", type, server);
            }
        }

        public static string ExtractDisplayServer(Dictionary<string, object> node)
        {
            string server = GetStr(node, "server");
            if (!string.IsNullOrEmpty(server))
            {
                string port = node.ContainsKey("server_port") && node["server_port"] != null
                    ? Convert.ToString(node["server_port"], CultureInfo.InvariantCulture)
                    : "";
                if (string.IsNullOrEmpty(port) && node.ContainsKey("server_ports") && node["server_ports"] != null)
                {
                    var spStr = node["server_ports"] as string;
                    if (!string.IsNullOrWhiteSpace(spStr)) port = spStr.Trim();
                    else if (node["server_ports"] is IEnumerable)
                    {
                        foreach (var sp in (IEnumerable)node["server_ports"])
                        {
                            string s = Convert.ToString(sp).Trim();
                            if (!string.IsNullOrEmpty(s)) { port = s; break; }
                        }
                    }
                }
                return string.IsNullOrEmpty(port) ? server : (server + ":" + port);
            }

            if (node.ContainsKey("peers"))
            {
                var peers = node["peers"] as IEnumerable;
                if (peers != null)
                {
                    foreach (var p in peers)
                    {
                        var pd = p as Dictionary<string, object>;
                        if (pd != null)
                        {
                            string addr = GetStr(pd, "address");
                            string port = pd.ContainsKey("port") && pd["port"] != null
                                ? Convert.ToString(pd["port"], CultureInfo.InvariantCulture)
                                : "";
                            if (!string.IsNullOrEmpty(addr))
                                return string.IsNullOrEmpty(port) ? addr : (addr + ":" + port);
                        }
                    }
                }
            }
            return "(endpoint)";
        }

        public static void DeduplicateTags(List<ParsedNode> nodes)
        {
            if (nodes == null) return;
            var used = new HashSet<string>(ReservedTags, StringComparer.OrdinalIgnoreCase);
            foreach (var n in nodes)
            {
                if (n == null || n.Raw == null) continue;
                string baseTag = string.IsNullOrWhiteSpace(n.Tag) ? (n.Type + "-Node") : n.Tag.Trim();
                string candidate = baseTag;
                int suffix = 2;
                while (used.Contains(candidate))
                {
                    candidate = string.Format("{0} #{1}", baseTag, suffix++);
                }
                used.Add(candidate);
                n.Tag = candidate;
                n.Raw["tag"] = candidate;
            }
        }

        /// <summary>
        /// 提取节点的真实主机与端口（含 Hysteria2 端口跳跃 server_ports 兜底，用于 TCP 握手延迟测试）
        /// </summary>
        public static bool TryGetHostPort(ParsedNode node, out string host, out int port)
        {
            host = "";
            port = 0;
            if (node == null || node.Raw == null) return false;

            string s = GetStr(node.Raw, "server").Trim().Trim('[', ']');
            if (!string.IsNullOrEmpty(s))
            {
                if (node.Raw.ContainsKey("server_port") && node.Raw["server_port"] != null &&
                    int.TryParse(Convert.ToString(node.Raw["server_port"], CultureInfo.InvariantCulture), out port) &&
                    port > 0 && port <= 65535)
                {
                    host = s;
                    return true;
                }
                if (node.Raw.ContainsKey("server_ports") && node.Raw["server_ports"] != null)
                {
                    string firstRange = node.Raw["server_ports"] as string;
                    if (firstRange == null && node.Raw["server_ports"] is IEnumerable)
                    {
                        foreach (var x in (IEnumerable)node.Raw["server_ports"])
                        {
                            string cand = Convert.ToString(x, CultureInfo.InvariantCulture);
                            if (!string.IsNullOrWhiteSpace(cand)) { firstRange = cand; break; }
                        }
                    }
                    if (!string.IsNullOrWhiteSpace(firstRange))
                    {
                        string startPart = firstRange.Trim().Split(new[] { ',', ':', '-' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                        if (!string.IsNullOrEmpty(startPart) && int.TryParse(startPart.Trim(), out port) && port > 0 && port <= 65535)
                        {
                            host = s;
                            return true;
                        }
                    }
                }
            }

            if (node.Raw.ContainsKey("peers"))
            {
                var peers = node.Raw["peers"] as IEnumerable;
                if (peers != null)
                {
                    foreach (var p in peers)
                    {
                        var pd = p as Dictionary<string, object>;
                        if (pd != null)
                        {
                            string addr = GetStr(pd, "address").Trim().Trim('[', ']');
                            if (!string.IsNullOrEmpty(addr) && pd.ContainsKey("port") && pd["port"] != null &&
                                int.TryParse(Convert.ToString(pd["port"], CultureInfo.InvariantCulture), out port) && port > 0 && port <= 65535)
                            {
                                host = addr;
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        }

        /// <summary>
        /// TCP 握手延迟测试（完整支持 IPv4 / IPv6 字面量与纯 IPv6 域名，超时安全释放套接字，单位 ms，超时或失败返回 -1）
        /// </summary>
        public static int TestTcpLatencyMs(string host, int port, int timeoutMs = 3000)
        {
            if (string.IsNullOrWhiteSpace(host) || port <= 0 || port > 65535) return -1;
            try
            {
                IPAddress ip;
                bool isIp = IPAddress.TryParse(host, out ip);
                System.Net.Sockets.TcpClient client = null;
                try
                {
                    if (isIp)
                    {
                        client = new System.Net.Sockets.TcpClient(ip.AddressFamily);
                    }
                    else
                    {
                        try
                        {
                            client = new System.Net.Sockets.TcpClient(System.Net.Sockets.AddressFamily.InterNetworkV6);
                            client.Client.DualMode = true;
                        }
                        catch
                        {
                            client = new System.Net.Sockets.TcpClient();
                        }
                    }

                    var sw = System.Diagnostics.Stopwatch.StartNew();
                    var connectTask = isIp ? client.ConnectAsync(ip, port) : client.ConnectAsync(host, port);
                    if (!connectTask.Wait(timeoutMs))
                    {
                        try { client.Close(); } catch { }
                        connectTask.ContinueWith(t => { var _ = t.Exception; });
                        return -1;
                    }
                    if (connectTask.IsFaulted || !client.Connected) return -1;
                    sw.Stop();
                    return Math.Max(1, (int)sw.ElapsedMilliseconds);
                }
                finally
                {
                    if (client != null) { try { client.Close(); } catch { } }
                }
            }
            catch
            {
                return -1;
            }
        }

        /// <summary>
        /// 计算节点唯一指纹（含协议、服务器:端口、完整认证、SNI/Reality、传输层 Path/Host），避免同 CDN IP 不同节点误去重
        /// </summary>
        public static string GetNodeFingerprint(ParsedNode n)
        {
            if (n == null || n.Raw == null) return "";
            string type = (n.Type ?? "").ToLowerInvariant();
            string server = ExtractDisplayServer(n.Raw).ToLowerInvariant();
            string uuid = GetStr(n.Raw, "uuid");
            string pwd = GetStr(n.Raw, "password");
            string user = !string.IsNullOrEmpty(GetStr(n.Raw, "username")) ? GetStr(n.Raw, "username") : GetStr(n.Raw, "user");
            string method = GetStr(n.Raw, "method").ToLowerInvariant();
            string pk = GetStr(n.Raw, "private_key");
            string psk = !string.IsNullOrEmpty(GetStr(n.Raw, "psk")) ? GetStr(n.Raw, "psk") : GetStr(n.Raw, "auth_str");

            string sni = "", pbk = "", sid = "", trType = "", trPath = "", trHost = "", serverPorts = "";
            var tls = n.Raw.ContainsKey("tls") ? n.Raw["tls"] as Dictionary<string, object> : null;
            if (tls != null)
            {
                sni = GetStr(tls, "server_name").ToLowerInvariant();
                var real = tls.ContainsKey("reality") ? tls["reality"] as Dictionary<string, object> : null;
                if (real != null)
                {
                    pbk = GetStr(real, "public_key");
                    sid = GetStr(real, "short_id");
                }
            }
            var tr = n.Raw.ContainsKey("transport") ? n.Raw["transport"] as Dictionary<string, object> : null;
            if (tr != null)
            {
                trType = GetStr(tr, "type").ToLowerInvariant();
                trPath = !string.IsNullOrEmpty(GetStr(tr, "path")) ? GetStr(tr, "path") : GetStr(tr, "service_name");
                if (tr.ContainsKey("host") && tr["host"] != null)
                {
                    var hs = tr["host"] as string;
                    if (hs != null) trHost = hs.ToLowerInvariant();
                    else if (tr["host"] is IEnumerable)
                    {
                        var hList = new List<string>();
                        foreach (var item in (IEnumerable)tr["host"]) hList.Add(Convert.ToString(item, CultureInfo.InvariantCulture).ToLowerInvariant());
                        trHost = string.Join(",", hList);
                    }
                }
                if (string.IsNullOrEmpty(trHost) && tr.ContainsKey("headers") && tr["headers"] is Dictionary<string, object>)
                    trHost = GetStrIgnoreCase((Dictionary<string, object>)tr["headers"], "Host").ToLowerInvariant();
            }
            if (n.Raw.ContainsKey("server_ports") && n.Raw["server_ports"] != null)
            {
                var spStr = n.Raw["server_ports"] as string;
                if (spStr != null) serverPorts = spStr;
                else if (n.Raw["server_ports"] is IEnumerable)
                {
                    var items = new List<string>();
                    foreach (var x in (IEnumerable)n.Raw["server_ports"]) items.Add(Convert.ToString(x));
                    serverPorts = string.Join(",", items);
                }
            }
            string flow = GetStr(n.Raw, "flow").ToLowerInvariant();
            string plugin = GetStr(n.Raw, "plugin").ToLowerInvariant();
            string pluginOpts = GetStr(n.Raw, "plugin_opts");
            string obfsPwd = "";
            if (n.Raw.ContainsKey("obfs") && n.Raw["obfs"] is Dictionary<string, object>)
                obfsPwd = GetStr((Dictionary<string, object>)n.Raw["obfs"], "password");
            return string.Join("|", new[] { type, server, serverPorts, user, uuid, pwd, method, flow, plugin, pluginOpts, obfsPwd, pk, psk, sni, pbk, sid, trType, trPath, trHost });
        }

    }
}
