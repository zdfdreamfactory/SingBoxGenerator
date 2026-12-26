using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace SingBoxMerger
{
    /// <summary>
    /// 局域网免管理员权限 HTTP 配置分享服务（使用 TcpListener，无需 netsh urlacl）
    /// </summary>
    public class LanShareServer : IDisposable
    {
        private TcpListener _listener;
        private Thread _thread;
        private volatile bool _running;
        private readonly string _token;
        private volatile string _currentFilePath;
        private int _downloadCount;
        private readonly SemaphoreSlim _connLimit = new SemaphoreSlim(16, 16);

        public int Port { get; private set; }
        public string Token { get { return _token; } }
        public int DownloadCount { get { return _downloadCount; } }

        public event Action<string, int> OnClientFetched;

        public LanShareServer()
        {
            byte[] buf = new byte[8];
            using (var rng = new System.Security.Cryptography.RNGCryptoServiceProvider())
                rng.GetBytes(buf);
            var sb = new StringBuilder(16);
            for (int i = 0; i < buf.Length; i++) sb.AppendFormat("{0:x2}", buf[i]);
            _token = sb.ToString();
        }

        public void SetServedFile(string filePath)
        {
            _currentFilePath = filePath;
        }

        public void Start()
        {
            _listener = new TcpListener(IPAddress.Any, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _running = true;
            _thread = new Thread(ListenLoop) { IsBackground = true };
            _thread.Start();
        }

        private void ListenLoop()
        {
            while (_running)
            {
                try
                {
                    var client = _listener.AcceptTcpClient();
                    if (!_connLimit.Wait(0))
                    {
                        try { client.Close(); } catch { }
                        continue;
                    }
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        try { HandleClient(client); }
                        finally { try { _connLimit.Release(); } catch { } }
                    });
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch
                {
                    if (!_running) break;
                    Thread.Sleep(50);
                }
            }
        }

        private void HandleClient(TcpClient client)
        {
            using (client)
            {
                try
                {
                    client.ReceiveTimeout = 5000;
                    client.SendTimeout = 10000;
                    using (var ns = client.GetStream())
                    {
                        // 有界块读取 HTTP 请求头（上限 8 KB + 5 秒总截止时间，防 slow-loris 占满 ThreadPool）
                        const int maxHeaderBytes = 8192;
                        const int totalDeadlineMs = 5000;
                        var hdrBuf = new byte[maxHeaderBytes];
                        int hdrLen = 0;
                        int headerEnd = -1;
                        var deadline = System.Diagnostics.Stopwatch.StartNew();
                        while (hdrLen < maxHeaderBytes)
                        {
                            int remaining = totalDeadlineMs - (int)deadline.ElapsedMilliseconds;
                            if (remaining <= 0) return;
                            ns.ReadTimeout = remaining;
                            int nRead = ns.Read(hdrBuf, hdrLen, maxHeaderBytes - hdrLen);
                            if (nRead <= 0) break;
                            int scanStart = Math.Max(0, hdrLen - 3);
                            hdrLen += nRead;
                            for (int i = scanStart; i < hdrLen; i++)
                            {
                                if (i + 3 < hdrLen &&
                                    hdrBuf[i] == '\r' && hdrBuf[i + 1] == '\n' &&
                                    hdrBuf[i + 2] == '\r' && hdrBuf[i + 3] == '\n')
                                { headerEnd = i + 4; break; }
                                if (i + 1 < hdrLen && hdrBuf[i] == '\n' && hdrBuf[i + 1] == '\n')
                                { headerEnd = i + 2; break; }
                            }
                            if (headerEnd > 0) break;
                        }
                        if (hdrLen == 0 || headerEnd <= 0) return;
                        string rawHdr = Encoding.ASCII.GetString(hdrBuf, 0, headerEnd);
                        int firstNl = rawHdr.IndexOf('\n');
                        string requestLine = (firstNl >= 0 ? rawHdr.Substring(0, firstNl) : rawHdr).Trim('\r', '\n');
                        if (string.IsNullOrEmpty(requestLine)) return;

                        var parts = requestLine.Split(' ');
                        string method = parts.Length > 0 ? parts[0] : "GET";
                        string reqPath = parts.Length > 1 ? parts[1] : "/";
                        if (reqPath.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                            reqPath.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                        {
                            Uri absUri;
                            if (Uri.TryCreate(reqPath, UriKind.Absolute, out absUri))
                                reqPath = absUri.AbsolutePath;
                        }

                        string expectedPrefix = "/" + _token + "/";
                        string filePath = _currentFilePath;
                        string fileName = !string.IsNullOrEmpty(filePath) ? Path.GetFileName(filePath) : "config.json";

                        if ((method == "GET" || method == "HEAD") &&
                            reqPath.StartsWith(expectedPrefix, StringComparison.OrdinalIgnoreCase) &&
                            !string.IsNullOrEmpty(filePath) && File.Exists(filePath))
                        {
                            byte[] body = File.ReadAllBytes(filePath);
                            string asciiFallback = new string((fileName ?? "config.json")
                                .Select(c => (c >= 0x20 && c < 0x7F && c != '"' && c != '\\' && c != ';') ? c : '_')
                                .ToArray());
                            bool isYaml = fileName.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                                          fileName.EndsWith(".yml", StringComparison.OrdinalIgnoreCase);
                            string contentType = isYaml ? "text/yaml; charset=utf-8" : "application/json; charset=utf-8";
                            string header =
                                "HTTP/1.1 200 OK\r\n" +
                                "Content-Type: " + contentType + "\r\n" +
                                "Content-Length: " + body.Length + "\r\n" +
                                "Content-Disposition: attachment; filename=\"" + asciiFallback + "\"; filename*=UTF-8''" + Uri.EscapeDataString(fileName ?? "config.json") + "\r\n" +
                                "Cache-Control: no-store\r\n" +
                                "Connection: close\r\n\r\n";
                            byte[] headerBytes = Encoding.ASCII.GetBytes(header);
                            ns.Write(headerBytes, 0, headerBytes.Length);
                            if (method == "GET") ns.Write(body, 0, body.Length);
                            ns.Flush();

                            if (method == "GET")
                            {
                                int cnt = Interlocked.Increment(ref _downloadCount);
                                string remoteIp = "手机";
                                try
                                {
                                    var ep = client.Client.RemoteEndPoint as IPEndPoint;
                                    if (ep != null) remoteIp = ep.Address.ToString();
                                }
                                catch { }
                                var cb = OnClientFetched;
                                if (cb != null) cb(remoteIp, cnt);
                            }
                        }
                        else
                        {
                            string resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                            byte[] respBytes = Encoding.ASCII.GetBytes(resp);
                            ns.Write(respBytes, 0, respBytes.Length);
                        }
                    }
                }
                catch { }
            }
        }

        public static List<string> GetLocalLanIps()
        {
            var preferred = new List<string>();
            var others = new List<string>();

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                        ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel) continue;
                    string desc = (ni.Description + " " + ni.Name).ToLowerInvariant();
                    if (desc.Contains("sing") || desc.Contains("wintun") || desc.Contains("tun") ||
                        desc.Contains("tap") || desc.Contains("vethernet") || desc.Contains("vmware") ||
                        desc.Contains("virtualbox") || desc.Contains("docker") || desc.Contains("wsl"))
                        continue;

                    foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                    {
                        if (ua.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                        string ip = ua.Address.ToString();
                        if (ip.StartsWith("127.") || ip.StartsWith("169.254.") ||
                            ip == "172.19.0.1" || ip == "172.19.0.2" ||
                            ip.StartsWith("198.18.") || ip.StartsWith("198.19.")) continue;

                        byte[] b = ua.Address.GetAddressBytes();
                        bool isRfc1918 = b[0] == 10 || (b[0] == 192 && b[1] == 168) || (b[0] == 172 && b[1] >= 16 && b[1] <= 31);
                        if (isRfc1918)
                            preferred.Add(ip);
                        else
                            others.Add(ip);
                    }
                }
            }
            catch { }

            var all = preferred.Concat(others).Distinct().ToList();
            if (all.Count == 0) all.Add("127.0.0.1");
            return all;
        }

        public void Dispose()
        {
            _running = false;
            try { if (_listener != null) _listener.Stop(); } catch { }
            try { _connLimit.Dispose(); } catch { }
        }
    }

}
