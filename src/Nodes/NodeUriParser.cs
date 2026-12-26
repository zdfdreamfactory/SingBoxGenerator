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
        // ==================== 全协议分享链接解析器 ====================

        /// <summary>
        /// 修复 WireGuard Base64 私钥或密码中包含未转义 '/' 或 '@' 时导致 new Uri() 解析失败的 Bug（不误扫路径中的 '@'）
        /// </summary>
        private static bool IsValidHostPortToken(string seg)
        {
            if (string.IsNullOrWhiteSpace(seg)) return false;
            string s = seg.Trim();
            string host = s;
            if (s.StartsWith("["))
            {
                int br = s.IndexOf(']');
                if (br <= 1) return false;
                host = s.Substring(1, br - 1);
                if (br + 1 < s.Length)
                {
                    if (s[br + 1] != ':') return false;
                    int p;
                    if (!int.TryParse(s.Substring(br + 2), out p) || p <= 0 || p > 65535) return false;
                }
                IPAddress v6;
                return IPAddress.TryParse(host, out v6);
            }
            int col = s.LastIndexOf(':');
            if (col > 0 && s.IndexOf(':') == col)
            {
                int p;
                if (!int.TryParse(s.Substring(col + 1), out p) || p <= 0 || p > 65535) return false;
                host = s.Substring(0, col);
            }
            else if (s.IndexOf(':') >= 0) return false;

            if (string.IsNullOrEmpty(host)) return false;
            IPAddress ip;
            if (IPAddress.TryParse(host, out ip)) return true;
            if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)) return true;
            return host.IndexOf('.') > 0 && host.IndexOfAny(new[] { ' ', '\t', '@', '/' }) < 0;
        }

        private static string EscapeSlashInUserInfo(string link)
        {
            int schemeEnd = link.IndexOf("://", StringComparison.Ordinal);
            if (schemeEnd < 0) return link;
            int start = schemeEnd + 3;
            int qIdx = link.IndexOf('?', start);
            int hIdx = link.IndexOf('#', start);
            int limit = link.Length;
            if (qIdx >= 0 && qIdx < limit) limit = qIdx;
            if (hIdx >= 0 && hIdx < limit) limit = hIdx;
            if (limit <= start) return link;

            string scheme = link.Substring(0, schemeEnd).ToLowerInvariant();
            bool isHttpLike = scheme == "http" || scheme == "https";

            int firstAt = link.IndexOf('@', start, limit - start);
            if (firstAt < 0) return link;

            // 若 '/' 出现在第一个 '@' 之前，且其前是合法 host（无 userinfo，如 https://sub.example.com/user@domain/subscribe），不转义
            int firstSlash = link.IndexOf('/', start, limit - start);
            if (firstSlash > start && firstSlash < firstAt)
            {
                string beforeFirstSlash = link.Substring(start, firstSlash - start);
                if (IsValidHostPortToken(beforeFirstSlash))
                {
                    // 对 http(s) 或端口不是纯密码的场景，确认没有后续 "@validHost" 权威边界
                    int lastAtCheck = link.LastIndexOf('@', limit - 1, limit - start);
                    string afterLast = link.Substring(lastAtCheck + 1, limit - (lastAtCheck + 1));
                    int slashAfterLast = afterLast.IndexOf('/');
                    string hostAfterLast = slashAfterLast >= 0 ? afterLast.Substring(0, slashAfterLast) : afterLast;
                    if (isHttpLike || !IsValidHostPortToken(hostAfterLast))
                        return link;
                }
            }

            // 从右向左找最后一个 "@" 且其后紧跟合法 host[:port] 的位置作为权威边界
            int chosenAt = -1;
            int searchEnd = limit - 1;
            while (searchEnd >= start)
            {
                int at = link.LastIndexOf('@', searchEnd, searchEnd - start + 1);
                if (at <= start) break;
                string afterAt = link.Substring(at + 1, limit - (at + 1));
                int slashPos = afterAt.IndexOf('/');
                string cand = slashPos >= 0 ? afterAt.Substring(0, slashPos) : afterAt;
                if (IsValidHostPortToken(cand))
                {
                    chosenAt = at;
                    break;
                }
                searchEnd = at - 1;
            }
            if (chosenAt <= start) return link;

            string userInfo = link.Substring(start, chosenAt - start);
            if (userInfo.IndexOf('/') < 0 && userInfo.IndexOf('@') < 0) return link;

            return link.Substring(0, start) + userInfo.Replace("/", "%2F").Replace("@", "%40") + link.Substring(chosenAt);
        }

        private static Dictionary<string, object> ParseVless(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);
            string host = CleanHost(uri);
            string tag = DecodeFragment(uri.Fragment, host);
            string uuid = Uri.UnescapeDataString(uri.UserInfo);

            var node = new Dictionary<string, object>
            {
                { "type", "vless" },
                { "tag", tag },
                { "server", host },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "uuid", uuid }
            };

            string flow = GetQ(q, "flow");
            if (!string.IsNullOrEmpty(flow)) node["flow"] = flow;

            string security = GetQ(q, "security").ToLowerInvariant();
            if (security == "tls" || security == "reality")
            {
                node["tls"] = BuildTlsObject(q, security == "reality");
            }

            ApplyTransport(node, GetQ(q, "type"), GetQ(q, "path"), GetQ(q, "host"), GetQ(q, "serviceName"));
            return node;
        }

        private static Dictionary<string, object> ParseTrojan(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            bool trojanReality = string.Equals(GetQ(q, "security"), "reality", StringComparison.OrdinalIgnoreCase) ||
                                 !string.IsNullOrEmpty(GetQ(q, "pbk"));
            var node = new Dictionary<string, object>
            {
                { "type", "trojan" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "password", Uri.UnescapeDataString(uri.UserInfo) },
                { "tls", BuildTlsObject(q, trojanReality, true) }
            };

            ApplyTransport(node, GetQ(q, "type"), GetQ(q, "path"), GetQ(q, "host"), GetQ(q, "serviceName"));
            return node;
        }

        private static Dictionary<string, object> ParseShadowsocks(string link)
        {
            string rest = link.Substring(5);
            string fragment = "";
            int hashIdx = rest.IndexOf('#');
            if (hashIdx >= 0)
            {
                fragment = rest.Substring(hashIdx);
                rest = rest.Substring(0, hashIdx);
            }

            string queryStr = "";
            int qIdx = rest.IndexOf('?');
            if (qIdx >= 0)
            {
                queryStr = rest.Substring(qIdx);
                rest = rest.Substring(0, qIdx);
            }

            string method, password, host;
            int port;

            int atIdx = rest.LastIndexOf('@');
            if (atIdx >= 0)
            {
                string userInfo = Uri.UnescapeDataString(rest.Substring(0, atIdx));
                string hostPort = rest.Substring(atIdx + 1);
                if (!userInfo.Contains(":"))
                {
                    string dec = TryDecodeBase64(userInfo);
                    if (!string.IsNullOrEmpty(dec)) userInfo = dec;
                }
                int colon = userInfo.IndexOf(':');
                if (colon < 0) throw new FormatException("SS 认证信息缺少冒号");
                method = userInfo.Substring(0, colon);
                password = userInfo.Substring(colon + 1);
                SplitHostPort(hostPort, out host, out port);
            }
            else
            {
                string dec = TryDecodeBase64(rest);
                if (string.IsNullOrEmpty(dec)) throw new FormatException("SS Base64 解码失败");
                int decAt = dec.LastIndexOf('@');
                if (decAt < 0) throw new FormatException("SS 链接格式无效");
                string userInfo = dec.Substring(0, decAt);
                string hostPort = dec.Substring(decAt + 1);
                int colon = userInfo.IndexOf(':');
                if (colon < 0) throw new FormatException("SS 认证信息缺少冒号");
                method = userInfo.Substring(0, colon);
                password = userInfo.Substring(colon + 1);
                SplitHostPort(hostPort, out host, out port);
            }

            var ssNode = new Dictionary<string, object>
            {
                { "type", "shadowsocks" },
                { "tag", DecodeFragment(fragment, host) },
                { "server", host },
                { "server_port", port },
                { "method", method },
                { "password", password }
            };
            if (!string.IsNullOrEmpty(queryStr))
            {
                var q = ParseQuery(queryStr);
                string pluginRaw = GetQ(q, "plugin");
                if (!string.IsNullOrEmpty(pluginRaw))
                {
                    int semi = pluginRaw.IndexOf(';');
                    if (semi > 0)
                    {
                        ssNode["plugin"] = pluginRaw.Substring(0, semi).Trim();
                        string opts = pluginRaw.Substring(semi + 1).Trim();
                        if (!string.IsNullOrEmpty(opts)) ssNode["plugin_opts"] = opts;
                    }
                    else
                    {
                        ssNode["plugin"] = pluginRaw.Trim();
                    }
                }
            }
            return ssNode;
        }

        private static Dictionary<string, object> ParseVmess(string link)
        {
            string b64 = link.Substring(8).Trim();
            int hashIdx = b64.IndexOf('#');
            if (hashIdx >= 0) b64 = b64.Substring(0, hashIdx);

            string json = TryDecodeBase64(b64);
            if (string.IsNullOrEmpty(json)) throw new FormatException("VMess Base64 解码失败");
            var obj = JsonHelper.Parse(json) as Dictionary<string, object>;
            if (obj == null) throw new FormatException("VMess JSON 无效");

            string server = GetStr(obj, "add").Trim().Trim('[', ']');
            if (string.IsNullOrEmpty(server))
                throw new FormatException("VMess 服务器地址为空");
            int port;
            if (!int.TryParse(GetStr(obj, "port").Trim(), out port) || port <= 0 || port > 65535)
                throw new FormatException("VMess 端口无效");
            string tag = GetStr(obj, "ps");
            if (string.IsNullOrWhiteSpace(tag)) tag = "VMess-" + server;

            var node = new Dictionary<string, object>
            {
                { "type", "vmess" },
                { "tag", tag },
                { "server", server },
                { "server_port", port },
                { "uuid", GetStr(obj, "id") },
                { "security", string.IsNullOrEmpty(GetStr(obj, "scy")) ? "auto" : GetStr(obj, "scy") }
            };

            int aid;
            if (int.TryParse(GetStr(obj, "aid"), out aid) && aid > 0)
                node["alter_id"] = aid;

            string tlsFlag = GetStr(obj, "tls").Trim().ToLowerInvariant();
            if (tlsFlag == "tls" || tlsFlag == "true" || tlsFlag == "1")
            {
                var tls = new Dictionary<string, object> { { "enabled", true } };
                string sni = GetStr(obj, "sni");
                if (string.IsNullOrEmpty(sni))
                {
                    string hRaw = GetStr(obj, "host");
                    if (!string.IsNullOrEmpty(hRaw))
                    {
                        int comma = hRaw.IndexOf(',');
                        sni = (comma >= 0 ? hRaw.Substring(0, comma) : hRaw).Trim();
                    }
                }
                IPAddress sniIp;
                if (!string.IsNullOrEmpty(sni) && !IPAddress.TryParse(sni.Trim(), out sniIp))
                    tls["server_name"] = sni.Trim();
                string alpn = GetStr(obj, "alpn");
                if (!string.IsNullOrEmpty(alpn))
                {
                    var alpns = alpn.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(x => x.Trim())
                        .Where(x => !string.IsNullOrEmpty(x))
                        .Cast<object>()
                        .ToList();
                    if (alpns.Count > 0) tls["alpn"] = alpns;
                }
                string fp = GetStr(obj, "fp");
                if (!string.IsNullOrEmpty(fp))
                    tls["utls"] = new Dictionary<string, object> { { "enabled", true }, { "fingerprint", fp } };
                string insecure = GetStr(obj, "allowInsecure");
                if (string.IsNullOrEmpty(insecure)) insecure = GetStr(obj, "skip-cert-verify");
                if (insecure == "1" || string.Equals(insecure, "true", StringComparison.OrdinalIgnoreCase))
                    tls["insecure"] = true;
                node["tls"] = tls;
            }

            ApplyTransport(node, GetStr(obj, "net"), GetStr(obj, "path"), GetStr(obj, "host"), GetStr(obj, "path"));
            return node;
        }

        private static Dictionary<string, object> ParseHysteria2(string link)
        {
            string normalized = StartsWith(link, "hy2://") ? "hysteria2://" + link.Substring(6) : link;
            var uri = new Uri(EscapeSlashInUserInfo(normalized));
            var q = ParseQuery(uri.Query);

            var node = new Dictionary<string, object>
            {
                { "type", "hysteria2" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "password", Uri.UnescapeDataString(uri.UserInfo) }
            };

            string mport = GetQ(q, "mport");
            if (!string.IsNullOrEmpty(mport))
            {
                var ports = mport.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(p => p.Trim().Replace('-', ':'))
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Select(x => (object)(x.Contains(":") ? x : (x + ":" + x)))
                    .ToList();
                if (ports.Count > 0)
                {
                    node["server_ports"] = ports;
                    node.Remove("server_port");
                }
            }

            string obfs = GetQ(q, "obfs");
            string obfsPwd = GetQ(q, "obfs-password");
            if (string.Equals(obfs, "salamander", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(obfsPwd))
            {
                node["obfs"] = new Dictionary<string, object>
                {
                    { "type", "salamander" },
                    { "password", obfsPwd }
                };
            }

            node["tls"] = BuildTlsObject(q, false, false);
            return node;
        }

        private static Dictionary<string, object> ParseHysteria1(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            int upMbps = 100, downMbps = 100;
            int parsedUp, parsedDown;
            if (int.TryParse(GetQ(q, "upmbps"), out parsedUp) && parsedUp > 0) upMbps = parsedUp;
            if (int.TryParse(GetQ(q, "downmbps"), out parsedDown) && parsedDown > 0) downMbps = parsedDown;

            var node = new Dictionary<string, object>
            {
                { "type", "hysteria" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "up_mbps", upMbps },
                { "down_mbps", downMbps }
            };

            string auth = GetQ(q, "auth");
            if (!string.IsNullOrEmpty(auth)) node["auth_str"] = auth;
            string obfsParam = GetQ(q, "obfsParam");
            if (!string.IsNullOrEmpty(obfsParam)) node["obfs"] = obfsParam;

            node["tls"] = BuildTlsObject(q, false, false);
            return node;
        }

        private static Dictionary<string, object> ParseTuic(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);
            string userInfo = Uri.UnescapeDataString(uri.UserInfo);
            int colon = userInfo.IndexOf(':');
            string uuid = colon >= 0 ? userInfo.Substring(0, colon) : userInfo;
            string pwd = colon >= 0 ? userInfo.Substring(colon + 1) : "";

            var node = new Dictionary<string, object>
            {
                { "type", "tuic" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "uuid", uuid },
                { "password", pwd }
            };

            string cc = GetQ(q, "congestion_control");
            if (!string.IsNullOrEmpty(cc)) node["congestion_control"] = cc;
            string udpMode = GetQ(q, "udp_relay_mode");
            if (!string.IsNullOrEmpty(udpMode)) node["udp_relay_mode"] = udpMode;

            node["tls"] = BuildTlsObject(q, false, false);
            return node;
        }

        private static Dictionary<string, object> ParseAnyTls(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            var node = new Dictionary<string, object>
            {
                { "type", "anytls" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "password", Uri.UnescapeDataString(uri.UserInfo) }
            };

            string checkInterval = GetQ(q, "idle_session_check_interval");
            if (!string.IsNullOrEmpty(checkInterval)) node["idle_session_check_interval"] = checkInterval;
            string idleTimeout = GetQ(q, "idle_session_timeout");
            if (!string.IsNullOrEmpty(idleTimeout)) node["idle_session_timeout"] = idleTimeout;
            int minIdle;
            if (int.TryParse(GetQ(q, "min_idle_session"), out minIdle) && minIdle > 0)
                node["min_idle_session"] = minIdle;

            node["tls"] = BuildTlsObject(q, !string.IsNullOrEmpty(GetQ(q, "pbk")));
            return node;
        }

        private static Dictionary<string, object> ParseNaive(string link)
        {
            bool isQuic = StartsWith(link, "naive+quic://");
            string normalized = link;
            if (StartsWith(link, "naive+https://")) normalized = "https://" + link.Substring(14);
            else if (StartsWith(link, "naive+quic://")) normalized = "https://" + link.Substring(13);
            else if (StartsWith(link, "naive://")) normalized = "https://" + link.Substring(8);

            var uri = new Uri(EscapeSlashInUserInfo(normalized));
            var q = ParseQuery(uri.Query);

            string user, pwd;
            SplitUserPass(uri.UserInfo, out user, out pwd);

            var node = new Dictionary<string, object>
            {
                { "type", "naive" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "username", user },
                { "password", pwd },
                { "tls", BuildTlsObject(q, false, false) }
            };

            if (isQuic || GetQ(q, "quic") == "1" || string.Equals(GetQ(q, "quic"), "true", StringComparison.OrdinalIgnoreCase))
                node["quic"] = true;

            return node;
        }

        private static Dictionary<string, object> ParseSocks(string link)
        {
            string version = "5";
            if (StartsWith(link, "socks4a://")) version = "4a";
            else if (StartsWith(link, "socks4://")) version = "4";

            // 保留原始 scheme，避免改写为 http:// 后让省略端口的 URI 默认返回 80 而非 1080
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var node = new Dictionary<string, object>
            {
                { "type", "socks" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 1080 },
                { "version", version }
            };

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                string ui = uri.UserInfo;
                bool decodedFromBase64 = false;
                if (!ui.Contains(":"))
                {
                    string dec = TryDecodeBase64(Uri.UnescapeDataString(ui));
                    if (!string.IsNullOrEmpty(dec) && dec.Contains(":"))
                    {
                        ui = dec;
                        decodedFromBase64 = true;
                    }
                }
                string user, pwd;
                if (decodedFromBase64)
                {
                    int colon = ui.IndexOf(':');
                    user = colon >= 0 ? ui.Substring(0, colon) : ui;
                    pwd = colon >= 0 ? ui.Substring(colon + 1) : "";
                }
                else
                {
                    SplitUserPass(ui, out user, out pwd);
                }
                if (!string.IsNullOrEmpty(user)) node["username"] = user;
                if (!string.IsNullOrEmpty(pwd)) node["password"] = pwd;
            }

            return node;
        }

        private static Dictionary<string, object> ParseHttp(string link)
        {
            bool isHttps = StartsWith(link, "https://");
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            // 防止用户误把机场订阅链接粘贴进“解析文本”框被当成 HTTP 代理节点
            if (string.IsNullOrEmpty(uri.UserInfo) && (uri.AbsolutePath.Length > 1 || !string.IsNullOrEmpty(uri.Query)))
                throw new FormatException("检测到这像是订阅链接而非 HTTP 代理节点，请点击「拉取订阅」按钮导入。");

            var node = new Dictionary<string, object>
            {
                { "type", "http" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : (isHttps ? 443 : 80) }
            };

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                string user, pwd;
                SplitUserPass(uri.UserInfo, out user, out pwd);
                if (!string.IsNullOrEmpty(user)) node["username"] = user;
                if (!string.IsNullOrEmpty(pwd)) node["password"] = pwd;
            }

            if (isHttps)
            {
                node["tls"] = BuildTlsObject(q, false);
            }

            return node;
        }

        private static Dictionary<string, object> ParseSsh(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            string user, pwd;
            SplitUserPass(uri.UserInfo, out user, out pwd);

            var node = new Dictionary<string, object>
            {
                { "type", "ssh" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 22 },
                { "user", string.IsNullOrEmpty(user) ? "root" : user }
            };

            if (!string.IsNullOrEmpty(pwd)) node["password"] = pwd;
            return node;
        }

        private static Dictionary<string, object> ParseSnell(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            var node = new Dictionary<string, object>
            {
                { "type", "snell" },
                { "tag", DecodeFragment(uri.Fragment, CleanHost(uri)) },
                { "server", CleanHost(uri) },
                { "server_port", uri.Port > 0 ? uri.Port : 443 },
                { "psk", Uri.UnescapeDataString(uri.UserInfo) }
            };

            int ver;
            if (int.TryParse(GetQ(q, "version"), out ver) && ver > 0) node["version"] = ver;
            return node;
        }

        private static object ParseWireGuardReserved(string reserved)
        {
            if (string.IsNullOrWhiteSpace(reserved)) return null;
            var rList = new List<object>();
            foreach (var p in reserved.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int b;
                if (int.TryParse(p.Trim(), out b) && b >= 0 && b <= 255) rList.Add(b);
            }
            if (rList.Count == 3) return rList;
            try
            {
                byte[] raw = Convert.FromBase64String(reserved.Trim());
                if (raw.Length == 3) return reserved.Trim();
            }
            catch { }
            return null;
        }

        private static Dictionary<string, object> ParseWireGuard(string link)
        {
            var uri = new Uri(EscapeSlashInUserInfo(link));
            var q = ParseQuery(uri.Query);

            string addrRaw = GetQ(q, "address");
            if (string.IsNullOrEmpty(addrRaw)) addrRaw = "10.0.0.2/32";
            var addresses = addrRaw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(a => a.Trim())
                .Where(x => !string.IsNullOrEmpty(x))
                .Select(x => (object)(x.Contains("/") ? x : (x + (x.Contains(":") ? "/128" : "/32"))))
                .ToList();
            if (addresses.Count == 0) addresses.Add("10.0.0.2/32");

            string pubKey = GetQ(q, "publickey");
            if (string.IsNullOrEmpty(pubKey)) pubKey = GetQ(q, "public_key");

            var peer = new Dictionary<string, object>
            {
                { "address", CleanHost(uri) },
                { "port", uri.Port > 0 ? uri.Port : 51820 },
                { "public_key", pubKey },
                { "allowed_ips", new List<object> { "0.0.0.0/0", "::/0" } }
            };

            string psk = GetQ(q, "presharedkey");
            if (string.IsNullOrEmpty(psk)) psk = GetQ(q, "pre_shared_key");
            if (!string.IsNullOrEmpty(psk)) peer["pre_shared_key"] = psk;

            object resVal = ParseWireGuardReserved(GetQ(q, "reserved"));
            if (resVal != null) peer["reserved"] = resVal;

            var ep = new Dictionary<string, object>
            {
                { "type", "wireguard" },
                { "tag", DecodeFragment(uri.Fragment, "WG-" + CleanHost(uri)) },
                { "address", addresses },
                { "private_key", Uri.UnescapeDataString(uri.UserInfo) },
                { "peers", new List<object> { peer } }
            };

            int mtu;
            if (int.TryParse(GetQ(q, "mtu"), out mtu) && mtu > 0) ep["mtu"] = mtu;

            return ep;
        }

        private static Dictionary<string, object> BuildTlsObject(Dictionary<string, string> q, bool enableReality, bool allowUtls = true)
        {
            var tls = new Dictionary<string, object> { { "enabled", true } };

            string sni = GetQ(q, "sni");
            if (string.IsNullOrEmpty(sni)) sni = GetQ(q, "peer");
            IPAddress dummyIp;
            if (!string.IsNullOrEmpty(sni) && !IPAddress.TryParse(sni, out dummyIp))
                tls["server_name"] = sni;

            string insecure = GetQ(q, "insecure");
            if (string.IsNullOrEmpty(insecure)) insecure = GetQ(q, "allowInsecure");
            if (string.IsNullOrEmpty(insecure)) insecure = GetQ(q, "allow_insecure");
            if (insecure == "1" || string.Equals(insecure, "true", StringComparison.OrdinalIgnoreCase))
                tls["insecure"] = true;

            string alpn = GetQ(q, "alpn");
            if (!string.IsNullOrEmpty(alpn))
            {
                var alpns = alpn.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => x.Trim())
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Cast<object>()
                    .ToList();
                if (alpns.Count > 0) tls["alpn"] = alpns;
            }

            string fp = GetQ(q, "fp");
            if (string.IsNullOrEmpty(fp)) fp = GetQ(q, "fingerprint");
            if (allowUtls && !string.IsNullOrEmpty(fp))
            {
                tls["utls"] = new Dictionary<string, object>
                {
                    { "enabled", true },
                    { "fingerprint", fp }
                };
            }

            if (allowUtls && enableReality)
            {
                var reality = new Dictionary<string, object>
                {
                    { "enabled", true },
                    { "public_key", GetQ(q, "pbk") }
                };
                string sid = GetQ(q, "sid");
                if (!string.IsNullOrEmpty(sid)) reality["short_id"] = sid;
                tls["reality"] = reality;
                if (!tls.ContainsKey("utls"))
                {
                    tls["utls"] = new Dictionary<string, object>
                    {
                        { "enabled", true },
                        { "fingerprint", "chrome" }
                    };
                }
            }

            return tls;
        }

        private static void ApplyTransport(Dictionary<string, object> node, string net, string path, string host, string serviceName)
        {
            string t = (net ?? "").ToLowerInvariant();
            if (t == "ws")
            {
                var tr = new Dictionary<string, object> { { "type", "ws" } };
                if (!string.IsNullOrEmpty(path))
                {
                    string cleanPath = path;
                    int edIdx = cleanPath.IndexOf("?ed=", StringComparison.OrdinalIgnoreCase);
                    if (edIdx < 0) edIdx = cleanPath.IndexOf("&ed=", StringComparison.OrdinalIgnoreCase);
                    if (edIdx >= 0)
                    {
                        int valStart = edIdx + 4;
                        int valEnd = cleanPath.IndexOf('&', valStart);
                        string edStr = valEnd >= 0 ? cleanPath.Substring(valStart, valEnd - valStart) : cleanPath.Substring(valStart);
                        int edBytes;
                        if (int.TryParse(edStr, out edBytes) && edBytes > 0)
                        {
                            tr["max_early_data"] = edBytes;
                            tr["early_data_header_name"] = "Sec-WebSocket-Protocol";
                            if (cleanPath[edIdx] == '?' && valEnd >= 0)
                                cleanPath = cleanPath.Substring(0, edIdx) + (valEnd + 1 < cleanPath.Length ? ("?" + cleanPath.Substring(valEnd + 1)) : "");
                            else if (cleanPath[edIdx] == '?')
                                cleanPath = cleanPath.Substring(0, edIdx);
                            else if (valEnd >= 0)
                                cleanPath = cleanPath.Substring(0, edIdx) + cleanPath.Substring(valEnd);
                            else
                                cleanPath = cleanPath.Substring(0, edIdx);
                        }
                    }
                    if (!string.IsNullOrEmpty(cleanPath)) tr["path"] = cleanPath;
                }
                if (!string.IsNullOrEmpty(host))
                    tr["headers"] = new Dictionary<string, object> { { "Host", host } };
                node["transport"] = tr;
            }
            else if (t == "grpc")
            {
                var tr = new Dictionary<string, object> { { "type", "grpc" } };
                string sn = !string.IsNullOrEmpty(serviceName) ? serviceName : path;
                if (!string.IsNullOrEmpty(sn)) tr["service_name"] = sn.TrimStart('/');
                node["transport"] = tr;
            }
            else if (t == "httpupgrade")
            {
                var tr = new Dictionary<string, object> { { "type", "httpupgrade" } };
                if (!string.IsNullOrEmpty(path)) tr["path"] = path;
                if (!string.IsNullOrEmpty(host)) tr["host"] = host;
                node["transport"] = tr;
            }
            else if (t == "http" || t == "h2")
            {
                var tr = new Dictionary<string, object> { { "type", "http" } };
                if (!string.IsNullOrEmpty(path)) tr["path"] = path;
                if (!string.IsNullOrEmpty(host))
                {
                    var hosts = host.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(x => x.Trim())
                        .Where(x => !string.IsNullOrEmpty(x))
                        .Cast<object>()
                        .ToList();
                    if (hosts.Count > 0) tr["host"] = hosts;
                }
                node["transport"] = tr;
            }
        }

        private static void SplitUserPass(string userInfo, out string user, out string pwd)
        {
            string raw = userInfo ?? "";
            int colon = raw.IndexOf(':');
            if (colon >= 0)
            {
                user = Uri.UnescapeDataString(raw.Substring(0, colon));
                pwd = Uri.UnescapeDataString(raw.Substring(colon + 1));
            }
            else
            {
                user = Uri.UnescapeDataString(raw);
                pwd = "";
            }
        }

        private static void SplitHostPort(string hostPort, out string host, out int port)
        {
            hostPort = (hostPort ?? "").Trim().TrimEnd('/');
            if (string.IsNullOrEmpty(hostPort))
                throw new FormatException("服务器地址为空");

            if (hostPort.StartsWith("["))
            {
                int close = hostPort.IndexOf(']');
                if (close <= 1 || close + 2 >= hostPort.Length || hostPort[close + 1] != ':')
                    throw new FormatException("IPv6 服务器端口格式无效：" + hostPort);
                host = hostPort.Substring(1, close - 1);
                if (!int.TryParse(hostPort.Substring(close + 2), NumberStyles.Integer, CultureInfo.InvariantCulture, out port) || port <= 0 || port > 65535)
                    throw new FormatException("端口号无效：" + hostPort);
            }
            else
            {
                int colon = hostPort.LastIndexOf(':');
                if (colon <= 0 || colon + 1 >= hostPort.Length)
                    throw new FormatException("服务器端口格式无效：" + hostPort);
                host = hostPort.Substring(0, colon);
                if (!int.TryParse(hostPort.Substring(colon + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out port) || port <= 0 || port > 65535)
                    throw new FormatException("端口号无效：" + hostPort);
            }
        }

        private static Dictionary<string, string> ParseQuery(string query)
        {
            var dict = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(query)) return dict;
            string q = query.TrimStart('?');
            foreach (var part in q.Split(new[] { '&' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int eq = part.IndexOf('=');
                if (eq >= 0)
                {
                    string k = Uri.UnescapeDataString(part.Substring(0, eq));
                    string v = Uri.UnescapeDataString(part.Substring(eq + 1));
                    dict[k] = v;
                }
            }
            return dict;
        }

        private static string CleanHost(Uri uri)
        {
            string h = (uri.DnsSafeHost ?? "").Trim().Trim('[', ']');
            IPAddress ip;
            return IPAddress.TryParse(h, out ip) ? ip.ToString() : h;
        }

        private static string GetQ(Dictionary<string, string> q, string key)
        {
            string val;
            return q.TryGetValue(key, out val) ? val : "";
        }

        private static string DecodeFragment(string fragment, string fallback)
        {
            if (string.IsNullOrWhiteSpace(fragment)) return fallback;
            string raw = fragment.TrimStart('#');
            if (string.IsNullOrWhiteSpace(raw)) return fallback;
            try { return Uri.UnescapeDataString(raw); }
            catch { return raw; }
        }

        private static string TryDecodeBase64(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return null;
            try
            {
                string clean = Regex.Replace(input, @"\s+", "").Replace('-', '+').Replace('_', '/');
                int mod = clean.Length % 4;
                if (mod == 2) clean += "==";
                else if (mod == 3) clean += "=";
                else if (mod == 1) return null;
                byte[] bytes = Convert.FromBase64String(clean);
                return Encoding.UTF8.GetString(bytes);
            }
            catch
            {
                return null;
            }
        }

        public static string GetStr(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict != null && dict.TryGetValue(key, out val) && val != null)
                return Convert.ToString(val, CultureInfo.InvariantCulture);
            return "";
        }
    }
}
