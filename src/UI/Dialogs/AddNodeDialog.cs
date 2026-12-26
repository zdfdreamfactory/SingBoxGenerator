using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SingBoxMerger
{
    public class AddNodeDialog : Window
    {
        public ParsedNode ResultNode { get; private set; }

        private ComboBox _cmbType;
        private TextBox _txtTag;
        private TextBox _txtServer;
        private TextBox _txtPort;

        private TextBlock _lblAuth1;
        private TextBox _txtAuth1;
        private TextBlock _lblAuth2;
        private TextBox _txtAuth2;
        private TextBlock _lblExtra;
        private TextBox _txtExtra;

        private CheckBox _chkTls;
        private CheckBox _chkInsecure;
        private TextBox _txtSni;
        private TextBox _txtFp;
        private TextBox _txtAlpn;

        private CheckBox _chkReality;
        private TextBox _txtRealityPbk;
        private TextBox _txtRealitySid;

        private ComboBox _cmbTransport;
        private TextBox _txtPath;
        private TextBox _txtHost;

        private TextBox _txtRawJson;
        private TabControl _tabs;
        private readonly ParsedNode _editingNode;
        private bool _isLoadingForm;
        private bool _formDirty;
        private bool _jsonDirty;

        private static readonly string[] ProtocolList = new[]
        {
            "vless", "anytls", "hysteria2", "trojan", "shadowsocks", "vmess",
            "tuic", "hysteria", "naive", "socks", "http", "ssh", "wireguard", "snell"
        };

        public AddNodeDialog(ParsedNode editingNode)
        {
            _editingNode = editingNode;
            Title = editingNode == null ? "手动添加代理节点" : ("编辑节点 - " + editingNode.Tag);
            Width = 540;
            Height = 640;
            MinWidth = 480;
            MinHeight = 560;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = UiTheme.BgWindow;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI Variable, Microsoft YaHei UI, Segoe UI");
            FontSize = 12.5;

            BuildUi();

            if (editingNode != null)
            {
                LoadNodeIntoForm(editingNode);
            }
            else
            {
                _isLoadingForm = true;
                try
                {
                    _cmbType.SelectedItem = "vless";
                    UpdateLabelsForProtocol("vless");
                }
                finally
                {
                    _isLoadingForm = false;
                    _formDirty = false;
                }
            }
        }

        private void BuildUi()
        {
            var root = new Grid { Margin = new Thickness(12) };
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            _tabs = new TabControl();

            // Tab 1: 可视化表单
            var formScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Padding = new Thickness(10) };
            var form = new StackPanel();

            _cmbType = new ComboBox { Margin = new Thickness(0, 2, 0, 8), Padding = new Thickness(6, 5, 6, 5) };
            foreach (var p in ProtocolList) _cmbType.Items.Add(p);
            _cmbType.SelectionChanged += (s, e) =>
            {
                string proto = _cmbType.SelectedItem as string;
                if (!string.IsNullOrEmpty(proto)) UpdateLabelsForProtocol(proto);
                if (!_isLoadingForm) _formDirty = true;
            };
            AddLabeledControl(form, "协议类型：", _cmbType);

            _txtTag = CreateInput("例如：US-01 / 日本-AnyTLS");
            AddLabeledControl(form, "节点名称 (Tag)：", _txtTag);

            // Server + Port row
            var spGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            spGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.4, GridUnitType.Star) });
            spGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            spGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var sStack = new StackPanel();
            sStack.Children.Add(CreateLabel("服务器地址 (域名或 IPv4/IPv6)："));
            _txtServer = CreateInput("node.domain.com");
            sStack.Children.Add(_txtServer);
            Grid.SetColumn(sStack, 0);
            spGrid.Children.Add(sStack);

            var pStack = new StackPanel();
            pStack.Children.Add(CreateLabel("端口："));
            _txtPort = CreateInput("443");
            _txtPort.Text = "443";
            pStack.Children.Add(_txtPort);
            Grid.SetColumn(pStack, 2);
            spGrid.Children.Add(pStack);
            form.Children.Add(spGrid);

            _lblAuth1 = CreateLabel("UUID / 密码：");
            form.Children.Add(_lblAuth1);
            _txtAuth1 = CreateInput("");
            _txtAuth1.Margin = new Thickness(0, 2, 0, 8);
            form.Children.Add(_txtAuth1);

            _lblAuth2 = CreateLabel("Flow / 加密方式 / 用户名（可选）：");
            form.Children.Add(_lblAuth2);
            _txtAuth2 = CreateInput("");
            _txtAuth2.Margin = new Thickness(0, 2, 0, 8);
            form.Children.Add(_txtAuth2);

            _lblExtra = CreateLabel("扩展参数（可选）：");
            form.Children.Add(_lblExtra);
            _txtExtra = CreateInput("");
            _txtExtra.Margin = new Thickness(0, 2, 0, 10);
            form.Children.Add(_txtExtra);

            // TLS Section
            form.Children.Add(new TextBlock
            {
                Text = "TLS / Reality 设置",
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 2, 0, 6)
            });

            var tlsRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 6) };
            _chkTls = new CheckBox { Content = "启用 TLS", IsChecked = true, Margin = new Thickness(0, 0, 16, 0) };
            _chkInsecure = new CheckBox { Content = "跳过证书校验 (insecure)", Margin = new Thickness(0, 0, 16, 0) };
            _chkReality = new CheckBox { Content = "启用 Reality" };
            RoutedEventHandler markDirty = (s, e) => { if (!_isLoadingForm) _formDirty = true; };
            _chkTls.Checked += markDirty; _chkTls.Unchecked += markDirty;
            _chkInsecure.Checked += markDirty; _chkInsecure.Unchecked += markDirty;
            _chkReality.Checked += markDirty; _chkReality.Unchecked += markDirty;
            tlsRow.Children.Add(_chkTls);
            tlsRow.Children.Add(_chkInsecure);
            tlsRow.Children.Add(_chkReality);
            form.Children.Add(tlsRow);

            var sniGrid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            sniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.4, GridUnitType.Star) });
            sniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            sniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            sniGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var c1 = new StackPanel();
            c1.Children.Add(CreateLabel("SNI (server_name)："));
            _txtSni = CreateInput("");
            c1.Children.Add(_txtSni);
            Grid.SetColumn(c1, 0);
            sniGrid.Children.Add(c1);

            var c2 = new StackPanel();
            c2.Children.Add(CreateLabel("uTLS 指纹 (如 chrome)："));
            _txtFp = CreateInput("chrome");
            c2.Children.Add(_txtFp);
            Grid.SetColumn(c2, 2);
            sniGrid.Children.Add(c2);

            var c3 = new StackPanel();
            c3.Children.Add(CreateLabel("ALPN (逗号分隔)："));
            _txtAlpn = CreateInput("h2,http/1.1");
            c3.Children.Add(_txtAlpn);
            Grid.SetColumn(c3, 4);
            sniGrid.Children.Add(c3);
            form.Children.Add(sniGrid);

            var realGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            realGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.8, GridUnitType.Star) });
            realGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            realGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var r1 = new StackPanel();
            r1.Children.Add(CreateLabel("Reality Public Key (pbk)："));
            _txtRealityPbk = CreateInput("");
            r1.Children.Add(_txtRealityPbk);
            Grid.SetColumn(r1, 0);
            realGrid.Children.Add(r1);

            var r2 = new StackPanel();
            r2.Children.Add(CreateLabel("Reality Short ID (sid)："));
            _txtRealitySid = CreateInput("");
            r2.Children.Add(_txtRealitySid);
            Grid.SetColumn(r2, 2);
            realGrid.Children.Add(r2);
            form.Children.Add(realGrid);

            // Transport Section
            form.Children.Add(new TextBlock
            {
                Text = "传输层设置 (VLESS / VMess / Trojan)",
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 2, 0, 6)
            });

            var trGrid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            trGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            trGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            trGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.3, GridUnitType.Star) });
            trGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            trGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.3, GridUnitType.Star) });

            var t1 = new StackPanel();
            t1.Children.Add(CreateLabel("传输类型："));
            _cmbTransport = new ComboBox { Padding = new Thickness(6, 4, 6, 4) };
            foreach (var tr in new[] { "none", "ws", "grpc", "httpupgrade" }) _cmbTransport.Items.Add(tr);
            _cmbTransport.SelectedIndex = 0;
            _cmbTransport.SelectionChanged += (s, e) => { if (!_isLoadingForm) _formDirty = true; };
            t1.Children.Add(_cmbTransport);
            Grid.SetColumn(t1, 0);
            trGrid.Children.Add(t1);

            var t2 = new StackPanel();
            t2.Children.Add(CreateLabel("Path / ServiceName："));
            _txtPath = CreateInput("/ws");
            t2.Children.Add(_txtPath);
            Grid.SetColumn(t2, 2);
            trGrid.Children.Add(t2);

            var t3 = new StackPanel();
            t3.Children.Add(CreateLabel("Host (可选)："));
            _txtHost = CreateInput("");
            t3.Children.Add(_txtHost);
            Grid.SetColumn(t3, 4);
            trGrid.Children.Add(t3);
            form.Children.Add(trGrid);

            formScroll.Content = form;
            _tabs.Items.Add(new TabItem { Header = "可视化表单", Content = formScroll });

            // Tab 2: 高级 JSON 编辑（支持完整自定义字段）
            var jsonGrid = new Grid { Margin = new Thickness(8) };
            jsonGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            jsonGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            var hint = new TextBlock
            {
                Text = "提示：也可直接粘贴或修改单个 sing-box 节点 JSON（点击「从表单同步」可预览当前表单生成的 JSON）",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 0, 0, 6),
                TextWrapping = TextWrapping.Wrap
            };
            Grid.SetRow(hint, 0);
            jsonGrid.Children.Add(hint);

            _txtRawJson = new TextBox
            {
                AcceptsReturn = true,
                AcceptsTab = true,
                TextWrapping = TextWrapping.NoWrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = UiTheme.MonoFont,
                FontSize = 12,
                Padding = new Thickness(8)
            };
            _txtRawJson.TextChanged += (s, e) => { if (!_isLoadingForm && _tabs.SelectedIndex == 1) _jsonDirty = true; };
            Grid.SetRow(_txtRawJson, 1);
            jsonGrid.Children.Add(_txtRawJson);
            _tabs.Items.Add(new TabItem { Header = "高级 JSON 编辑", Content = jsonGrid });

            _tabs.SelectionChanged += (s, e) =>
            {
                if (e.Source != _tabs) return;
                if (_tabs.SelectedIndex == 1 && (string.IsNullOrWhiteSpace(_txtRawJson.Text) || (_formDirty && !_jsonDirty)))
                {
                    try
                    {
                        bool ep;
                        var built = BuildNodeFromForm(out ep);
                        _isLoadingForm = true;
                        try { _txtRawJson.Text = JsonHelper.Format(built); }
                        finally { _isLoadingForm = false; }
                        _formDirty = false;
                        _jsonDirty = false;
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(this, "从表单同步 JSON 失败：" + ex.Message, "表单校验提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
            };

            Grid.SetRow(_tabs, 0);
            root.Children.Add(_tabs);

            // Bottom buttons
            var btnBar = new DockPanel { Margin = new Thickness(0, 10, 0, 0) };
            var btnCancel = new Button
            {
                Content = "取消",
                Padding = new Thickness(16, 7, 16, 7),
                Margin = new Thickness(8, 0, 0, 0),
                IsCancel = true
            };
            DockPanel.SetDock(btnCancel, Dock.Right);
            btnBar.Children.Add(btnCancel);

            var btnOk = new Button
            {
                Content = "保存节点",
                Padding = new Thickness(18, 7, 18, 7),
                Background = UiTheme.Accent,
                Foreground = UiTheme.AccentFg,
                BorderBrush = UiTheme.Accent,
                BorderThickness = new Thickness(1),
                FontWeight = FontWeights.SemiBold,
                IsDefault = true
            };
            btnOk.Click += OnSaveClick;
            DockPanel.SetDock(btnOk, Dock.Right);
            btnBar.Children.Add(btnOk);

            var btnSyncJson = new Button
            {
                Content = "将表单同步到 JSON 页",
                Padding = new Thickness(12, 7, 12, 7)
            };
            btnSyncJson.Click += (s, e) =>
            {
                try
                {
                    bool ep;
                    var built = BuildNodeFromForm(out ep);
                    _isLoadingForm = true;
                    try { _txtRawJson.Text = JsonHelper.Format(built); }
                    finally { _isLoadingForm = false; }
                    _formDirty = false;
                    _jsonDirty = false;
                    _tabs.SelectedIndex = 1;
                }
                catch (Exception ex)
                {
                    MessageBox.Show(this, ex.Message, "表单校验失败", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            };
            btnBar.Children.Add(btnSyncJson);

            Grid.SetRow(btnBar, 1);
            root.Children.Add(btnBar);

            Content = root;
        }

        private void UpdateTlsAndTransportLock(string proto)
        {
            if (_chkTls == null) return;
            bool mandatoryTls = proto == "anytls" || proto == "hysteria2" || proto == "hysteria" ||
                                proto == "trojan" || proto == "tuic" || proto == "naive";
            bool noTls = proto == "shadowsocks" || proto == "socks" || proto == "ssh" ||
                         proto == "wireguard" || proto == "snell";
            bool supportsReality = proto == "vless" || proto == "trojan" || proto == "vmess" || proto == "anytls";
            bool supportsUtls = !noTls && proto != "hysteria" && proto != "hysteria2" && proto != "tuic" && proto != "naive";
            bool supportsTransport = proto == "vless" || proto == "vmess" || proto == "trojan";

            if (mandatoryTls) { _chkTls.IsChecked = true; _chkTls.IsEnabled = false; }
            else if (noTls) { _chkTls.IsChecked = false; _chkTls.IsEnabled = false; }
            else { _chkTls.IsEnabled = true; }

            if (_chkReality != null)
            {
                _chkReality.IsEnabled = supportsReality;
                if (!supportsReality) _chkReality.IsChecked = false;
            }
            if (_txtRealityPbk != null) _txtRealityPbk.IsEnabled = supportsReality;
            if (_txtRealitySid != null) _txtRealitySid.IsEnabled = supportsReality;
            if (_txtFp != null) _txtFp.IsEnabled = supportsUtls;
            if (_cmbTransport != null) _cmbTransport.IsEnabled = supportsTransport;
            if (_txtPath != null) _txtPath.IsEnabled = supportsTransport;
            if (_txtHost != null) _txtHost.IsEnabled = supportsTransport;
        }

        private void UpdateLabelsForProtocol(string proto)
        {
            UpdateTlsAndTransportLock(proto);
            switch (proto)
            {
                case "vless":
                    _lblAuth1.Text = "UUID（必填）：";
                    _lblAuth2.Text = "Flow（可选，如 xtls-rprx-vision）：";
                    _lblExtra.Text = "扩展参数（留空即可）：";
                    _chkTls.IsChecked = true;
                    break;
                case "anytls":
                    _lblAuth1.Text = "密码 Password（必填）：";
                    _lblAuth2.Text = "空闲检测间隔（可选，默认 30s）：";
                    _lblExtra.Text = "最小空闲会话数 min_idle_session（可选数字）：";
                    _chkTls.IsChecked = true;
                    break;
                case "hysteria2":
                    _lblAuth1.Text = "密码 Password（必填）：";
                    _lblAuth2.Text = "混淆密码 obfs salamander（可选）：";
                    _lblExtra.Text = "端口跳跃 server_ports（可选，如 20000:30000）：";
                    _chkTls.IsChecked = true;
                    break;
                case "trojan":
                    _lblAuth1.Text = "密码 Password（必填）：";
                    _lblAuth2.Text = "扩展（留空即可）：";
                    _lblExtra.Text = "扩展（留空即可）：";
                    _chkTls.IsChecked = true;
                    break;
                case "shadowsocks":
                    _lblAuth1.Text = "密码 Password（必填）：";
                    _lblAuth2.Text = "加密方式 Method（如 aes-256-gcm / 2022-blake3-aes-128-gcm）：";
                    _lblExtra.Text = "插件（可选）：";
                    _chkTls.IsChecked = false;
                    break;
                case "vmess":
                    _lblAuth1.Text = "UUID（必填）：";
                    _lblAuth2.Text = "加密方式 Security（默认 auto）：";
                    _lblExtra.Text = "AlterId（可选，默认 0）：";
                    break;
                case "tuic":
                    _lblAuth1.Text = "UUID（必填）：";
                    _lblAuth2.Text = "密码 Password（可选）：";
                    _lblExtra.Text = "拥塞控制 congestion_control（如 bbr）：";
                    _chkTls.IsChecked = true;
                    break;
                case "hysteria":
                    _lblAuth1.Text = "认证密码 auth_str（可选）：";
                    _lblAuth2.Text = "上行/下行 Mbps（如 50,100）：";
                    _lblExtra.Text = "混淆密码 obfs（可选）：";
                    _chkTls.IsChecked = true;
                    break;
                case "naive":
                    _lblAuth1.Text = "密码 Password（必填）：";
                    _lblAuth2.Text = "用户名 Username（必填）：";
                    _lblExtra.Text = "输入 quic 开启 QUIC 模式（可选）：";
                    _chkTls.IsChecked = true;
                    break;
                case "socks":
                    _lblAuth1.Text = "密码 Password（可选）：";
                    _lblAuth2.Text = "用户名 Username（可选）：";
                    _lblExtra.Text = "版本（默认 5，可选 4 / 4a）：";
                    _chkTls.IsChecked = false;
                    break;
                case "http":
                    _lblAuth1.Text = "密码 Password（可选）：";
                    _lblAuth2.Text = "用户名 Username（可选）：";
                    _lblExtra.Text = "代理路径 Path（可选）：";
                    break;
                case "ssh":
                    _lblAuth1.Text = "密码 Password（或私钥密码）：";
                    _lblAuth2.Text = "用户名 User（默认 root）：";
                    _lblExtra.Text = "私钥路径 private_key_path（可选）：";
                    _chkTls.IsChecked = false;
                    break;
                case "wireguard":
                    _lblAuth1.Text = "本机私钥 private_key（Base64，必填）：";
                    _lblAuth2.Text = "对端公钥 peer public_key（Base64，必填）：";
                    _lblExtra.Text = "本机内网地址（逗号分隔，默认 10.0.0.2/32）：";
                    _chkTls.IsChecked = false;
                    break;
                case "snell":
                    _lblAuth1.Text = "PSK 密钥（必填）：";
                    _lblAuth2.Text = "Snell 版本（如 4，可选）：";
                    _lblExtra.Text = "扩展（留空即可）：";
                    _chkTls.IsChecked = false;
                    break;
            }
        }

        private void LoadNodeIntoForm(ParsedNode node)
        {
            _isLoadingForm = true;
            try
            {
                var raw = node.Raw;
                _txtRawJson.Text = JsonHelper.Format(raw);

                string type = NodeParser.GetStr(raw, "type").ToLowerInvariant();
                bool knownInForm = ProtocolList.Contains(type);
                if (knownInForm) _cmbType.SelectedItem = type;
                else _cmbType.SelectedIndex = 0;
                UpdateLabelsForProtocol(type);
                if (!knownInForm) _tabs.SelectedIndex = 1; // 表单未覆盖的协议直接切到高级 JSON 页，防止误覆盖

                _txtTag.Text = NodeParser.GetStr(raw, "tag");

                if (type == "wireguard")
                {
                    _txtAuth1.Text = NodeParser.GetStr(raw, "private_key");
                    _txtExtra.Text = JoinListable(raw.ContainsKey("address") ? raw["address"] : null);
                    if (raw.ContainsKey("peers") && raw["peers"] is IEnumerable)
                    {
                        foreach (var p in (IEnumerable)raw["peers"])
                        {
                            var pd = p as Dictionary<string, object>;
                            if (pd != null)
                            {
                                _txtServer.Text = NodeParser.GetStr(pd, "address");
                                _txtPort.Text = NodeParser.GetStr(pd, "port");
                                _txtAuth2.Text = NodeParser.GetStr(pd, "public_key");
                                break;
                            }
                        }
                    }
                }
                else
                {
                    _txtServer.Text = NodeParser.GetStr(raw, "server");
                    _txtPort.Text = NodeParser.GetStr(raw, "server_port");

                    if (type == "vless" || type == "vmess" || type == "tuic") _txtAuth1.Text = NodeParser.GetStr(raw, "uuid");
                    else if (type == "hysteria") _txtAuth1.Text = NodeParser.GetStr(raw, "auth_str");
                    else if (type == "snell") _txtAuth1.Text = NodeParser.GetStr(raw, "psk");
                    else _txtAuth1.Text = NodeParser.GetStr(raw, "password");

                    if (type == "vless") _txtAuth2.Text = NodeParser.GetStr(raw, "flow");
                    else if (type == "shadowsocks")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "method");
                        _txtExtra.Text = NodeParser.GetStr(raw, "plugin");
                    }
                    else if (type == "vmess")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "security");
                        _txtExtra.Text = NodeParser.GetStr(raw, "alter_id");
                    }
                    else if (type == "tuic")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "password");
                        _txtExtra.Text = NodeParser.GetStr(raw, "congestion_control");
                    }
                    else if (type == "ssh")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "user");
                        _txtExtra.Text = NodeParser.GetStr(raw, "private_key_path");
                    }
                    else if (type == "naive")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "username");
                        if (NodeParser.GetBool(raw, "quic", false)) _txtExtra.Text = "quic";
                    }
                    else if (type == "socks")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "username");
                        _txtExtra.Text = NodeParser.GetStr(raw, "version");
                    }
                    else if (type == "http")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "username");
                        _txtExtra.Text = NodeParser.GetStr(raw, "path");
                    }
                    else if (type == "anytls")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "idle_session_check_interval");
                        _txtExtra.Text = NodeParser.GetStr(raw, "min_idle_session");
                    }
                    else if (type == "hysteria2")
                    {
                        var obfs = raw.ContainsKey("obfs") ? raw["obfs"] as Dictionary<string, object> : null;
                        if (obfs != null) _txtAuth2.Text = NodeParser.GetStr(obfs, "password");
                        _txtExtra.Text = JoinListable(raw.ContainsKey("server_ports") ? raw["server_ports"] : null);
                    }
                    else if (type == "hysteria")
                    {
                        string up = NodeParser.GetStr(raw, "up_mbps");
                        string down = NodeParser.GetStr(raw, "down_mbps");
                        if (!string.IsNullOrEmpty(up) || !string.IsNullOrEmpty(down))
                            _txtAuth2.Text = up + "," + down;
                        _txtExtra.Text = NodeParser.GetStr(raw, "obfs");
                    }
                    else if (type == "snell")
                    {
                        _txtAuth2.Text = NodeParser.GetStr(raw, "version");
                    }

                    var tls = raw.ContainsKey("tls") ? raw["tls"] as Dictionary<string, object> : null;
                    if (tls != null && NodeParser.GetBool(tls, "enabled", false))
                    {
                        _chkTls.IsChecked = true;
                        _txtSni.Text = NodeParser.GetStr(tls, "server_name");
                        _chkInsecure.IsChecked = NodeParser.GetBool(tls, "insecure", false);
                        _txtAlpn.Text = JoinListable(tls.ContainsKey("alpn") ? tls["alpn"] : null);
                        var utls = tls.ContainsKey("utls") ? tls["utls"] as Dictionary<string, object> : null;
                        if (utls != null) _txtFp.Text = NodeParser.GetStr(utls, "fingerprint");

                        var real = tls.ContainsKey("reality") ? tls["reality"] as Dictionary<string, object> : null;
                        if (real != null && NodeParser.GetBool(real, "enabled", false))
                        {
                            _chkReality.IsChecked = true;
                            _txtRealityPbk.Text = NodeParser.GetStr(real, "public_key");
                            _txtRealitySid.Text = NodeParser.GetStr(real, "short_id");
                        }
                    }
                    else
                    {
                        _chkTls.IsChecked = false;
                    }

                    var tr = raw.ContainsKey("transport") ? raw["transport"] as Dictionary<string, object> : null;
                    if (tr != null)
                    {
                        string trType = NodeParser.GetStr(tr, "type").ToLowerInvariant();
                        if (_cmbTransport.Items.Contains(trType)) _cmbTransport.SelectedItem = trType;
                        if (trType == "grpc") _txtPath.Text = NodeParser.GetStr(tr, "service_name");
                        else _txtPath.Text = NodeParser.GetStr(tr, "path");
                        if (trType == "ws" && tr.ContainsKey("headers") && tr["headers"] is Dictionary<string, object>)
                            _txtHost.Text = NodeParser.GetStrIgnoreCase((Dictionary<string, object>)tr["headers"], "Host");
                        else
                            _txtHost.Text = JoinListable(tr.ContainsKey("host") ? tr["host"] : null);
                    }
                }
            }
            finally
            {
                _isLoadingForm = false;
                _formDirty = false;
            }
        }

        private Dictionary<string, object> BuildNodeFromForm(out bool isEndpoint)
        {
            string proto = (_cmbType.SelectedItem as string ?? "vless").ToLowerInvariant();
            isEndpoint = NodeParser.IsEndpointType(proto);

            string tag = _txtTag.Text.Trim();
            string server = _txtServer.Text.Trim().Trim('[', ']');
            if (string.IsNullOrEmpty(server)) throw new InvalidOperationException("请填写服务器地址。");

            string a1 = _txtAuth1.Text.Trim();
            string a2 = _txtAuth2.Text.Trim();
            string ex = _txtExtra.Text.Trim();

            var hy2PortsList = (proto == "hysteria2" && !string.IsNullOrEmpty(ex))
                ? ex.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(p => p.Trim().Replace('-', ':'))
                    .Where(x => !string.IsNullOrEmpty(x))
                    .Select(x => (object)(x.Contains(":") ? x : (x + ":" + x)))
                    .ToList()
                : new List<object>();
            bool hy2WithPortHopping = hy2PortsList.Count > 0;
            int port = 0;
            if (!hy2WithPortHopping)
            {
                if (!int.TryParse(_txtPort.Text.Trim(), out port) || port <= 0 || port > 65535)
                    throw new InvalidOperationException("请填写有效端口号 (1–65535)。");
            }
            else if (!string.IsNullOrWhiteSpace(_txtPort.Text))
            {
                int.TryParse(_txtPort.Text.Trim(), out port);
            }

            if (string.IsNullOrEmpty(tag)) tag = proto.ToUpperInvariant() + "-" + server;

            if (proto == "wireguard")
            {
                if (string.IsNullOrEmpty(a1) || string.IsNullOrEmpty(a2))
                    throw new InvalidOperationException("WireGuard 需填写本机私钥和 Peer 公钥。");
                string addrRaw = string.IsNullOrEmpty(ex) ? "10.0.0.2/32" : ex;
                var addrs = addrRaw.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                    .Select(x => x.Trim())
                    .Where(a => !string.IsNullOrEmpty(a))
                    .Select(a => (object)(a.Contains("/") ? a : (a + (a.Contains(":") ? "/128" : "/32"))))
                    .ToList();
                if (addrs.Count == 0) addrs.Add("10.0.0.2/32");
                var wg = (_editingNode != null && _editingNode.Raw != null &&
                          string.Equals(NodeParser.GetStr(_editingNode.Raw, "type"), "wireguard", StringComparison.OrdinalIgnoreCase))
                    ? JsonHelper.DeepCloneDict(_editingNode.Raw)
                    : new Dictionary<string, object>();
                wg["type"] = "wireguard";
                wg["tag"] = tag;
                wg["address"] = addrs;
                wg["private_key"] = a1;

                var existingPeers = wg.ContainsKey("peers") ? wg["peers"] as List<object> : null;
                if (existingPeers != null && existingPeers.Count > 0 && existingPeers[0] is Dictionary<string, object>)
                {
                    var p0 = (Dictionary<string, object>)existingPeers[0];
                    p0["address"] = server;
                    p0["port"] = port;
                    p0["public_key"] = a2;
                    if (!p0.ContainsKey("allowed_ips"))
                        p0["allowed_ips"] = new List<object> { "0.0.0.0/0", "::/0" };
                }
                else
                {
                    wg["peers"] = new List<object>
                    {
                        new Dictionary<string, object>
                        {
                            { "address", server },
                            { "port", port },
                            { "public_key", a2 },
                            { "allowed_ips", new List<object> { "0.0.0.0/0", "::/0" } }
                        }
                    };
                }
                return wg;
            }

            // 编辑同协议节点时保留原 JSON 中的高级未映射字段（如 multiplex/detour/hop_interval/ech 等）
            var node = (_editingNode != null && _editingNode.Raw != null &&
                        string.Equals(NodeParser.GetStr(_editingNode.Raw, "type"), proto, StringComparison.OrdinalIgnoreCase))
                ? JsonHelper.DeepCloneDict(_editingNode.Raw)
                : new Dictionary<string, object>();

            node["type"] = proto;
            node["tag"] = tag;
            node["server"] = server;
            if (hy2WithPortHopping) node.Remove("server_port");
            else node["server_port"] = port;

            switch (proto)
            {
                case "vless":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("VLESS 必须填写 UUID。");
                    node["uuid"] = a1;
                    if (!string.IsNullOrEmpty(a2)) node["flow"] = a2;
                    else node.Remove("flow");
                    break;
                case "anytls":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("AnyTLS 必须填写密码。");
                    node["password"] = a1;
                    if (!string.IsNullOrEmpty(a2)) node["idle_session_check_interval"] = a2;
                    else node.Remove("idle_session_check_interval");
                    int minIdle;
                    if (int.TryParse(ex, out minIdle) && minIdle > 0) node["min_idle_session"] = minIdle;
                    else node.Remove("min_idle_session");
                    break;
                case "hysteria2":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("Hysteria2 必须填写密码。");
                    node["password"] = a1;
                    if (!string.IsNullOrEmpty(a2))
                        node["obfs"] = new Dictionary<string, object> { { "type", "salamander" }, { "password", a2 } };
                    else
                        node.Remove("obfs");
                    if (hy2WithPortHopping)
                    {
                        node["server_ports"] = hy2PortsList;
                        node.Remove("server_port");
                    }
                    else
                    {
                        node.Remove("server_ports");
                    }
                    break;
                case "trojan":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("Trojan 必须填写密码。");
                    node["password"] = a1;
                    break;
                case "shadowsocks":
                    if (string.IsNullOrEmpty(a1) || string.IsNullOrEmpty(a2))
                        throw new InvalidOperationException("Shadowsocks 必须填写密码和加密方式 (Method)。");
                    node["method"] = a2;
                    node["password"] = a1;
                    if (!string.IsNullOrEmpty(ex)) node["plugin"] = ex;
                    else
                    {
                        node.Remove("plugin");
                        node.Remove("plugin_opts");
                    }
                    break;
                case "vmess":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("VMess 必须填写 UUID。");
                    node["uuid"] = a1;
                    node["security"] = string.IsNullOrEmpty(a2) ? "auto" : a2;
                    int aid;
                    if (int.TryParse(ex, out aid) && aid > 0) node["alter_id"] = aid;
                    else node.Remove("alter_id");
                    break;
                case "tuic":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("TUIC 必须填写 UUID。");
                    node["uuid"] = a1;
                    if (!string.IsNullOrEmpty(a2)) node["password"] = a2;
                    else node.Remove("password");
                    if (!string.IsNullOrEmpty(ex)) node["congestion_control"] = ex;
                    else node.Remove("congestion_control");
                    break;
                case "hysteria":
                    if (!string.IsNullOrEmpty(a1)) node["auth_str"] = a1;
                    else node.Remove("auth_str");
                    int up = 100, down = 100;
                    if (!string.IsNullOrEmpty(a2))
                    {
                        var sp = a2.Split(',');
                        int tUp, tDown;
                        if (sp.Length >= 1 && int.TryParse(sp[0].Trim(), out tUp) && tUp > 0) up = tUp;
                        if (sp.Length >= 2 && int.TryParse(sp[1].Trim(), out tDown) && tDown > 0) down = tDown;
                    }
                    node["up_mbps"] = up;
                    node["down_mbps"] = down;
                    if (!string.IsNullOrEmpty(ex)) node["obfs"] = ex;
                    else node.Remove("obfs");
                    break;
                case "naive":
                    if (string.IsNullOrEmpty(a1) || string.IsNullOrEmpty(a2))
                        throw new InvalidOperationException("Naive 必须填写用户名和密码。");
                    node["username"] = a2;
                    node["password"] = a1;
                    if (string.Equals(ex, "quic", StringComparison.OrdinalIgnoreCase)) node["quic"] = true;
                    else node.Remove("quic");
                    break;
                case "socks":
                    node["version"] = string.IsNullOrEmpty(ex) ? "5" : ex;
                    if (!string.IsNullOrEmpty(a2)) node["username"] = a2;
                    else node.Remove("username");
                    if (!string.IsNullOrEmpty(a1)) node["password"] = a1;
                    else node.Remove("password");
                    break;
                case "http":
                    if (!string.IsNullOrEmpty(a2)) node["username"] = a2;
                    else node.Remove("username");
                    if (!string.IsNullOrEmpty(a1)) node["password"] = a1;
                    else node.Remove("password");
                    if (!string.IsNullOrEmpty(ex)) node["path"] = ex;
                    else node.Remove("path");
                    break;
                case "ssh":
                    node["user"] = string.IsNullOrEmpty(a2) ? "root" : a2;
                    if (!string.IsNullOrEmpty(a1)) node["password"] = a1;
                    else node.Remove("password");
                    if (!string.IsNullOrEmpty(ex)) node["private_key_path"] = ex;
                    else node.Remove("private_key_path");
                    break;
                case "snell":
                    if (string.IsNullOrEmpty(a1)) throw new InvalidOperationException("Snell 必须填写 PSK。");
                    node["psk"] = a1;
                    int sVer;
                    if (int.TryParse(a2, out sVer) && sVer > 0) node["version"] = sVer;
                    else node.Remove("version");
                    break;
            }

            // TLS / Reality
            bool needTls = _chkTls.IsChecked == true || _chkReality.IsChecked == true ||
                           proto == "anytls" || proto == "hysteria2" || proto == "hysteria" ||
                           proto == "trojan" || proto == "tuic" || proto == "naive";
            if (needTls && proto != "shadowsocks" && proto != "socks" && proto != "ssh" && proto != "snell")
            {
                // 复用原 tls 字典以保留 ech/certificate/fragment 等高级嵌套字段
                var tls = (node.ContainsKey("tls") && node["tls"] is Dictionary<string, object>)
                    ? (Dictionary<string, object>)node["tls"]
                    : new Dictionary<string, object>();
                tls["enabled"] = true;

                string sni = _txtSni.Text.Trim();
                IPAddress ip;
                if (!string.IsNullOrEmpty(sni) && !IPAddress.TryParse(sni, out ip))
                    tls["server_name"] = sni;
                else
                    tls.Remove("server_name");

                if (_chkInsecure.IsChecked == true) tls["insecure"] = true;
                else tls.Remove("insecure");

                string alpn = _txtAlpn.Text.Trim();
                var alpns = string.IsNullOrEmpty(alpn)
                    ? new List<object>()
                    : alpn.Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(x => x.Trim())
                        .Where(x => !string.IsNullOrEmpty(x))
                        .Cast<object>()
                        .ToList();
                if (alpns.Count > 0) tls["alpn"] = alpns;
                else tls.Remove("alpn");

                // QUIC 类协议 (hysteria / hysteria2 / tuic) 与 naive 不支持 uTLS / Reality，避免写入导致 sing-box check 报错
                bool supportsUtlsAndReality = proto != "hysteria" && proto != "hysteria2" && proto != "tuic" && proto != "naive";

                string fp = _txtFp.Text.Trim();
                if (supportsUtlsAndReality && !string.IsNullOrEmpty(fp))
                    tls["utls"] = new Dictionary<string, object> { { "enabled", true }, { "fingerprint", fp } };
                else
                    tls.Remove("utls");

                if (supportsUtlsAndReality && _chkReality.IsChecked == true)
                {
                    string pbk = _txtRealityPbk.Text.Trim();
                    if (string.IsNullOrEmpty(pbk)) throw new InvalidOperationException("启用 Reality 时必须填写 Public Key (pbk)。");
                    var real = new Dictionary<string, object> { { "enabled", true }, { "public_key", pbk } };
                    if (!string.IsNullOrEmpty(_txtRealitySid.Text.Trim())) real["short_id"] = _txtRealitySid.Text.Trim();
                    tls["reality"] = real;
                    if (!tls.ContainsKey("utls"))
                        tls["utls"] = new Dictionary<string, object> { { "enabled", true }, { "fingerprint", "chrome" } };
                }
                else
                {
                    tls.Remove("reality");
                }

                node["tls"] = tls;
            }
            else
            {
                node.Remove("tls");
            }

            // Transport
            string trType = (_cmbTransport.SelectedItem as string ?? "none").ToLowerInvariant();
            if (trType != "none" && (proto == "vless" || proto == "vmess" || proto == "trojan"))
            {
                string path = _txtPath.Text.Trim();
                string host = _txtHost.Text.Trim();
                var existingTr = (node.ContainsKey("transport") && node["transport"] is Dictionary<string, object> &&
                                  string.Equals(NodeParser.GetStr((Dictionary<string, object>)node["transport"], "type"), trType, StringComparison.OrdinalIgnoreCase))
                    ? (Dictionary<string, object>)node["transport"]
                    : new Dictionary<string, object>();
                existingTr["type"] = trType;

                if (trType == "ws")
                {
                    if (!string.IsNullOrEmpty(path)) existingTr["path"] = path;
                    else existingTr.Remove("path");
                    var hdrs = (existingTr.ContainsKey("headers") && existingTr["headers"] is Dictionary<string, object>)
                        ? (Dictionary<string, object>)existingTr["headers"]
                        : new Dictionary<string, object>();
                    if (!string.IsNullOrEmpty(host))
                    {
                        hdrs["Host"] = host;
                        existingTr["headers"] = hdrs;
                    }
                    else
                    {
                        hdrs.Remove("Host");
                        hdrs.Remove("host");
                        if (hdrs.Count == 0) existingTr.Remove("headers");
                    }
                }
                else if (trType == "grpc")
                {
                    if (!string.IsNullOrEmpty(path)) existingTr["service_name"] = path.TrimStart('/');
                    else existingTr.Remove("service_name");
                }
                else if (trType == "httpupgrade")
                {
                    if (!string.IsNullOrEmpty(path)) existingTr["path"] = path;
                    else existingTr.Remove("path");
                    if (!string.IsNullOrEmpty(host)) existingTr["host"] = host;
                    else existingTr.Remove("host");
                }
                node["transport"] = existingTr;
            }
            else if (proto == "vless" || proto == "vmess" || proto == "trojan")
            {
                // 若原传输类型是表单未列出的 http/quic，保持原样避免误删
                var existingTr = node.ContainsKey("transport") ? node["transport"] as Dictionary<string, object> : null;
                string origTrType = existingTr != null ? NodeParser.GetStr(existingTr, "type").ToLowerInvariant() : "";
                if (string.IsNullOrEmpty(origTrType) || _cmbTransport.Items.Contains(origTrType))
                    node.Remove("transport");
            }

            return node;
        }

        private void OnSaveClick(object sender, RoutedEventArgs e)
        {
            string preservedSource = _editingNode != null && !string.IsNullOrEmpty(_editingNode.Source) ? _editingNode.Source : null;
            try
            {
                bool saveJson = (_tabs.SelectedIndex == 1);
                if (!saveJson && _jsonDirty)
                {
                    var choice = MessageBox.Show(
                        this,
                        "检测到「高级 JSON 编辑」页有未保存的修改。\r\n点击「是」保存 JSON 页内容；点击「否」仅保存表单页内容（放弃 JSON 修改）。",
                        "存在未同步的 JSON 修改",
                        MessageBoxButton.YesNoCancel,
                        MessageBoxImage.Question);
                    if (choice == MessageBoxResult.Cancel) return;
                    if (choice == MessageBoxResult.Yes) saveJson = true;
                }
                if (saveJson)
                {
                    var raw = JsonHelper.Parse(_txtRawJson.Text.Trim().TrimStart('\uFEFF')) as Dictionary<string, object>;
                    string jsonType = raw != null ? NodeParser.GetStr(raw, "type").Trim().ToLowerInvariant() : "";
                    if (raw == null || string.IsNullOrEmpty(jsonType))
                        throw new InvalidOperationException("JSON 必须是一个包含有效 type 字段的 sing-box 节点对象。");
                    if (NodeParser.IsNonProxyType(jsonType))
                        throw new InvalidOperationException("不支持将内置策略/控制类型（" + jsonType + "）作为代理节点保存。");
                    raw["type"] = jsonType;
                    if (jsonType == "wireguard")
                        raw = NodeParser.MigrateLegacyWireGuardIfNeeded(raw);
                    NodeParser.SanitizeNodeFor114(raw);
                    bool isEp = NodeParser.IsEndpointType(jsonType);
                    ResultNode = NodeParser.WrapNode(raw, preservedSource ?? "手动JSON", isEp);
                }
                else
                {
                    bool isEp;
                    var raw = BuildNodeFromForm(out isEp);
                    NodeParser.SanitizeNodeFor114(raw);
                    ResultNode = NodeParser.WrapNode(raw, preservedSource ?? "手动添加", isEp);
                }

                DialogResult = true;
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
        }

        private static string JoinListable(object val)
        {
            if (val == null) return "";
            var s = val as string;
            if (s != null) return s;
            var en = val as IEnumerable;
            if (en != null)
            {
                var list = new List<string>();
                foreach (var item in en) list.Add(Convert.ToString(item));
                return string.Join(",", list);
            }
            return Convert.ToString(val);
        }

        private static TextBlock CreateLabel(string text)
        {
            return new TextBlock
            {
                Text = text,
                Foreground = UiTheme.TextSecondary,
                FontSize = 11.5,
                Margin = new Thickness(0, 0, 0, 2)
            };
        }

        private TextBox CreateInput(string tooltip)
        {
            var tb = new TextBox
            {
                Padding = new Thickness(7, 5, 7, 5),
                BorderBrush = UiTheme.BorderInput,
                ToolTip = string.IsNullOrEmpty(tooltip) ? null : tooltip
            };
            tb.TextChanged += (s, e) => { if (!_isLoadingForm) _formDirty = true; };
            return tb;
        }

        private static void AddLabeledControl(StackPanel parent, string label, UIElement ctrl)
        {
            parent.Children.Add(CreateLabel(label));
            var fe = ctrl as FrameworkElement;
            if (fe != null) fe.Margin = new Thickness(0, 2, 0, 8);
            parent.Children.Add(ctrl);
        }
    }
}
