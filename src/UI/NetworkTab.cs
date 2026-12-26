using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SingBoxMerger
{
    /// <summary>
    /// 工作台 3 · 环境舱 (Runtime Environment)：Stitch 2x2 模块化网格
    /// DNS 引擎 · 协议栈与地址模式 (IPv6 / FakeIP / Hosts / 端口密钥) · 环境共存与内核旁路 · 外部控制面板 4 选卡
    /// </summary>
    internal class NetworkTab
    {
        private readonly Action _onChanged;
        private readonly Action _onPresetCustom;
        private Action<bool> _onFakeIpChanged;
        private bool _suppressEvents;

        // Card 1: DNS Engine
        private ComboBox _cmbDomesticDns;
        private ComboBox _cmbForeignDns;
        private ComboBox _cmbDnsProto;
        private TextBox _txtClientSubnet;
        private ComboBox _cmbRuleSource;
        private TextBox _txtMirrorPrefix;

        // Card 2: Stack & Addressing
        private ComboBox _cmbIpv6Mode;
        private Button _btnAddrRealIp;
        private Button _btnAddrFakeIp;
        private bool _currentFakeIp;
        private TextBox _txtCustomHosts;
        private TextBox _txtMixedPort;
        private TextBox _txtClashPort;
        private TextBox _txtClashSecret;
        private CheckBox _chkAllowLan;

        // Card 3: Coexistence, Platforms & Engine Tuning
        private TextBox _txtTrustedWifi;
        private CheckBox _chkEnterpriseVpn;
        private CheckBox _chkStunDirect;
        private CheckBox _chkBlockHttpDns;
        private CheckBox _chkTunExcludeCnIp;
        private CheckBox _chkTailscaleEp;
        private TextBox _txtTailscaleHost;
        private TextBox _txtTailscaleAuthKey;
        private CheckBox _chkWinEnh;
        private CheckBox _chkWinSysProxy;
        private CheckBox _chkSkipNaiveWin;
        private CheckBox _chkAndroidEnh;
        private TextBox _txtCustomAndroidPkgs;
        private CheckBox _chkIosEnh;
        private CheckBox _chkDropAds;
        private CheckBox _chkTlsFragment;
        private CheckBox _chkTfo;
        private CheckBox _chkMptcp;
        private CheckBox _chkMultiplex;

        // Card 4: External UI Dashboard
        private CheckBox _chkExternalUi;
        private ComboBox _cmbExternalUi;
        private TextBox _txtCustomUiUrl;
        private readonly List<UiCardRefs> _uiCards = new List<UiCardRefs>();

        private sealed class UiCardRefs
        {
            public ExternalUiKind Kind;
            public Border Frame;
            public TextBlock Title;
            public Border CheckPill;
        }

        public UIElement RootView { get; private set; }
        public string RuleSourceLabel { get { return Convert.ToString(_cmbRuleSource.SelectedItem); } }

        public NetworkTab(Action onChanged, Action onPresetCustom)
        {
            _onChanged = onChanged;
            _onPresetCustom = onPresetCustom;
            RootView = BuildView();
        }

        public void SetFakeIpCallback(Action<bool> onFakeIpChanged)
        {
            _onFakeIpChanged = onFakeIpChanged;
        }

        public void SyncFakeIp(bool enableFakeIp)
        {
            _currentFakeIp = enableFakeIp;
            UpdateAddressModePills();
        }

        private UIElement BuildView()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            var root = new StackPanel { Margin = new Thickness(0, 0, 6, 8) };

            // Row 1: DNS Engine | Stack & Addressing
            var row1 = new Grid { Margin = new Thickness(0, 0, 0, 14) };
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var cDns = BuildDnsCard();
            Grid.SetColumn(cDns, 0);
            row1.Children.Add(cDns);

            var cStack = BuildStackAndHostsCard();
            Grid.SetColumn(cStack, 2);
            row1.Children.Add(cStack);
            root.Children.Add(row1);

            // Row 2: Coexistence & Platforms | External UI Dashboard
            var row2 = new Grid();
            row2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            row2.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var cCoex = BuildCoexistenceCard();
            Grid.SetColumn(cCoex, 0);
            row2.Children.Add(cCoex);

            var cUi = BuildDashboardCard();
            Grid.SetColumn(cUi, 2);
            row2.Children.Add(cUi);
            root.Children.Add(row2);

            scroll.Content = root;
            return scroll;
        }

        private Border BuildDnsCard()
        {
            var card = UiTheme.CreateCard(16);
            var stack = new StackPanel();
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "DNS 引擎", "DNS ENGINE"));

            var protoRow = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            protoRow.Children.Add(UiTheme.CreateFieldLabel("上游 DNS 传输协议"));
            _cmbDnsProto = new ComboBox { Padding = new Thickness(8, 5, 8, 5), ToolTip = "对不支持 DoQ 的公网 DNS（1.1.1.1 / 8.8.8.8 / 9.9.9.9 / DNSPod 等）会自动回退至 h3 或 https" };
            _cmbDnsProto.Items.Add("DoH (HTTPS · 稳妥)");
            _cmbDnsProto.Items.Add("DoH3 (HTTP/3)");
            _cmbDnsProto.Items.Add("DoQ (QUIC)");
            _cmbDnsProto.SelectedIndex = 0;
            _cmbDnsProto.SelectionChanged += (s, e) => NotifyChanged();
            protoRow.Children.Add(_cmbDnsProto);
            stack.Children.Add(protoRow);

            var dnsPair = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            dnsPair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            dnsPair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            dnsPair.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var d1 = new StackPanel();
            d1.Children.Add(UiTheme.CreateFieldLabel("国内 DNS 上游"));
            _cmbDomesticDns = new ComboBox { IsEditable = true, Padding = new Thickness(6, 4, 6, 4) };
            foreach (var d in new[] { "223.5.5.5", "1.12.12.12", "120.53.53.53", "223.6.6.6" }) _cmbDomesticDns.Items.Add(d);
            _cmbDomesticDns.Text = "223.5.5.5";
            _cmbDomesticDns.LostFocus += (s, e) => NotifyChanged();
            _cmbDomesticDns.SelectionChanged += (s, e) => NotifyChanged();
            d1.Children.Add(_cmbDomesticDns);
            Grid.SetColumn(d1, 0);
            dnsPair.Children.Add(d1);

            var d2 = new StackPanel();
            d2.Children.Add(UiTheme.CreateFieldLabel("国外 DNS 上游"));
            _cmbForeignDns = new ComboBox { IsEditable = true, Padding = new Thickness(6, 4, 6, 4) };
            foreach (var d in new[] { "1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1" }) _cmbForeignDns.Items.Add(d);
            _cmbForeignDns.Text = "1.1.1.1";
            _cmbForeignDns.LostFocus += (s, e) => NotifyChanged();
            _cmbForeignDns.SelectionChanged += (s, e) => NotifyChanged();
            d2.Children.Add(_cmbForeignDns);
            Grid.SetColumn(d2, 2);
            dnsPair.Children.Add(d2);
            stack.Children.Add(dnsPair);

            var pEcs = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            pEcs.Children.Add(UiTheme.CreateFieldLabel("海外 ECS Client Subnet（仅 sing-box，可选）"));
            _txtClientSubnet = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft,
                ToolTip = "例如：1.1.1.0/24 或节点所在地区段，留空关闭"
            };
            _txtClientSubnet.LostFocus += (s, e) => NotifyChanged();
            pEcs.Children.Add(_txtClientSubnet);
            stack.Children.Add(pEcs);

            // RuleSet source & mirror
            var rsLeft = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            rsLeft.Children.Add(UiTheme.CreateFieldLabel("规则集仓库与线路"));
            _cmbRuleSource = new ComboBox { Padding = new Thickness(8, 5, 8, 5) };
            _cmbRuleSource.Items.Add("MetaCubeX 规则集 (GitHub 原链)");
            _cmbRuleSource.Items.Add("MetaCubeX 规则集 (jsDelivr CDN 加速)");
            _cmbRuleSource.Items.Add("SagerNet 官方规则集 (GitHub 原链)");
            _cmbRuleSource.Items.Add("SagerNet 官方规则集 (jsDelivr CDN 加速)");
            _cmbRuleSource.SelectedIndex = 1;
            _cmbRuleSource.SelectionChanged += (s, e) => NotifyChanged();
            rsLeft.Children.Add(_cmbRuleSource);
            stack.Children.Add(rsLeft);

            var rsRight = new StackPanel();
            rsRight.Children.Add(UiTheme.CreateFieldLabel("自定义 GitHub 镜像前缀（可选，加速规则集与面板下载）"));
            _txtMirrorPrefix = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft,
                ToolTip = "例如：https://ghfast.top/"
            };
            _txtMirrorPrefix.LostFocus += (s, e) => NotifyChanged();
            rsRight.Children.Add(_txtMirrorPrefix);
            stack.Children.Add(rsRight);

            card.Child = stack;
            return card;
        }

        private Border BuildStackAndHostsCard()
        {
            var card = UiTheme.CreateCard(16);
            var stack = new StackPanel();
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "协议栈与地址模式", "IP STACK & PORTS"));

            var v6Stack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            v6Stack.Children.Add(UiTheme.CreateFieldLabel("IPv6 策略"));
            _cmbIpv6Mode = new ComboBox { Padding = new Thickness(8, 5, 8, 5) };
            _cmbIpv6Mode.Items.Add("原生双栈（直连与代理均双栈）");
            _cmbIpv6Mode.Items.Add("本地 IPv4 优先（推荐：避开僵尸 IPv6，代理支持海外 IPv6）");
            _cmbIpv6Mode.SelectedIndex = 1;
            _cmbIpv6Mode.SelectionChanged += (s, e) =>
            {
                if (_suppressEvents) return;
                if (_onPresetCustom != null) _onPresetCustom();
                NotifyChanged();
            };
            v6Stack.Children.Add(_cmbIpv6Mode);
            stack.Children.Add(v6Stack);

            // 地址模式 segmented toggle (RealIP vs FakeIP)
            var addrStack = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            addrStack.Children.Add(UiTheme.CreateFieldLabel("TUN 地址模式（与规则台同步）"));
            var addrGrid = new Grid();
            addrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            addrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            addrGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnAddrRealIp = new Button
            {
                Content = "RealIP（真实解析 · 兼容稳妥）",
                Padding = new Thickness(8, 6, 8, 6),
                FontSize = 11.5,
                Cursor = Cursors.Hand
            };
            _btnAddrRealIp.Click += (s, e) => SetFakeIpFromUi(false);

            _btnAddrFakeIp = new Button
            {
                Content = "FakeIP（2001:2::/48 · 0-RTT）",
                Padding = new Thickness(8, 6, 8, 6),
                FontSize = 11.5,
                Cursor = Cursors.Hand
            };
            _btnAddrFakeIp.Click += (s, e) => SetFakeIpFromUi(true);
            Grid.SetColumn(_btnAddrRealIp, 0);
            Grid.SetColumn(_btnAddrFakeIp, 2);
            addrGrid.Children.Add(_btnAddrRealIp);
            addrGrid.Children.Add(_btnAddrFakeIp);
            addrStack.Children.Add(addrGrid);
            stack.Children.Add(addrStack);
            UpdateAddressModePills();

            var pHosts = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            pHosts.Children.Add(UiTheme.CreateFieldLabel("静态 Hosts 映射（host=ip，逗号分隔）"));
            _txtCustomHosts = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft,
                ToolTip = "例如：my-vps.com=1.2.3.4, nas.home.lan=192.168.1.10"
            };
            _txtCustomHosts.LostFocus += (s, e) => NotifyChanged();
            pHosts.Children.Add(_txtCustomHosts);
            stack.Children.Add(pHosts);

            // Ports & Secret
            var portGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            portGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            portGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            portGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            portGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            portGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var p1 = new StackPanel();
            p1.Children.Add(UiTheme.CreateFieldLabel("Mixed 端口"));
            _txtMixedPort = new TextBox { Text = "7890", FontFamily = UiTheme.MonoFont, Padding = new Thickness(7, 5, 7, 5) };
            _txtMixedPort.LostFocus += (s, e) => NotifyChanged();
            p1.Children.Add(_txtMixedPort);
            Grid.SetColumn(p1, 0);
            portGrid.Children.Add(p1);

            var p2 = new StackPanel();
            p2.Children.Add(UiTheme.CreateFieldLabel("API 端口"));
            _txtClashPort = new TextBox { Text = "9090", FontFamily = UiTheme.MonoFont, Padding = new Thickness(7, 5, 7, 5) };
            _txtClashPort.LostFocus += (s, e) => NotifyChanged();
            p2.Children.Add(_txtClashPort);
            Grid.SetColumn(p2, 2);
            portGrid.Children.Add(p2);

            _chkAllowLan = new CheckBox
            {
                Content = "允许局域网",
                ToolTip = "sing-box 仅 Windows 生效；Mihomo 同样生效",
                VerticalAlignment = VerticalAlignment.Bottom,
                Margin = new Thickness(0, 0, 0, 6)
            };
            _chkAllowLan.Click += (s, e) => NotifyChanged();
            Grid.SetColumn(_chkAllowLan, 4);
            portGrid.Children.Add(_chkAllowLan);
            stack.Children.Add(portGrid);

            var secStack = new StackPanel();
            secStack.Children.Add(UiTheme.CreateFieldLabel("API 密钥（持久化到 settings.json，面板鉴权用）"));
            var secRow = new DockPanel();
            var btnResetSecret = CreateMiniBtn("重置密钥", () =>
            {
                _txtClashSecret.Text = GeneratorOptions.GenerateDefaultSecret();
                NotifyChanged();
            });
            btnResetSecret.Margin = new Thickness(6, 0, 0, 0);
            DockPanel.SetDock(btnResetSecret, Dock.Right);
            secRow.Children.Add(btnResetSecret);
            _txtClashSecret = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft
            };
            _txtClashSecret.LostFocus += (s, e) =>
            {
                if (string.IsNullOrWhiteSpace(_txtClashSecret.Text))
                    _txtClashSecret.Text = GeneratorOptions.GenerateDefaultSecret();
                NotifyChanged();
            };
            secRow.Children.Add(_txtClashSecret);
            secStack.Children.Add(secRow);
            stack.Children.Add(secStack);

            card.Child = stack;
            return card;
        }

        private void SetFakeIpFromUi(bool enableFakeIp)
        {
            _currentFakeIp = enableFakeIp;
            UpdateAddressModePills();
            if (_suppressEvents) return;
            if (_onFakeIpChanged != null) _onFakeIpChanged(enableFakeIp);
            if (_onPresetCustom != null) _onPresetCustom();
            NotifyChanged();
        }

        private void UpdateAddressModePills()
        {
            StyleToggleBtn(_btnAddrRealIp, !_currentFakeIp);
            StyleToggleBtn(_btnAddrFakeIp, _currentFakeIp);
        }

        private static void StyleToggleBtn(Button btn, bool active)
        {
            if (btn == null) return;
            btn.Background = active ? UiTheme.Accent : UiTheme.BgSoft;
            btn.Foreground = active ? UiTheme.AccentFg : UiTheme.TextSecondary;
            btn.BorderBrush = active ? UiTheme.Accent : UiTheme.BorderLight;
            btn.FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
        }

        private Border BuildCoexistenceCard()
        {
            var card = UiTheme.CreateCard(16);
            var stack = new StackPanel();
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "环境共存与内核旁路", "COEXISTENCE"));

            var pWifi = new StackPanel { Margin = new Thickness(0, 0, 0, 10) };
            pWifi.Children.Add(UiTheme.CreateFieldLabel("可信 Wi-Fi 自动直连（仅 sing-box，SSID 逗号分隔）"));
            _txtTrustedWifi = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft,
                ToolTip = "例如：Home-WiFi, Office-5G（仅 sing-box 生效；会自动保留 Tailscale、自定义 Hosts 与局域网解析，并同时接管 DNS）"
            };
            _txtTrustedWifi.LostFocus += (s, e) => NotifyChanged();
            pWifi.Children.Add(_txtTrustedWifi);
            stack.Children.Add(pWifi);

            _chkEnterpriseVpn = AddPlatCheck(stack, "企业 VPN 旁路（排除 10.0.0.0/8，仅 Win TUN）", false);
            _chkStunDirect = AddPlatCheck(stack, "全局 STUN 强制直连（仅 sing-box；关闭即按国内外自动分流，推荐关闭）", false);
            _chkStunDirect.ToolTip = "关闭时：国内 STUN / 微信与 QQ 语音自动直连，海外 WebRTC STUN 走代理不泄露本地 IP；开启后会把全部国内外 STUN 一刀切直连。";
            _chkBlockHttpDns = AddPlatCheck(stack, "屏蔽国内 App HTTPDNS 旁路（防绕过分流 DNS 与去广告，默认关闭）", false);
            _chkBlockHttpDns.ToolTip = "拦截常见 HTTPDNS 域名与专用 IP（不伤 223.5.5.5/119.29.29.29 等常规 DNS），迫使 App 回退系统 DNS，显著提升移动端去广告与分流效果";
            _chkTunExcludeCnIp = AddPlatCheck(stack, "TUN 内核绕过国内 IP（route_exclude_address_set，Win/Android RealIP）", false);

            var tsBox = new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(10, 8, 10, 8),
                Margin = new Thickness(0, 2, 0, 10)
            };
            var tsStack = new StackPanel();
            _chkTailscaleEp = new CheckBox { Content = "原生 Tailscale Endpoint (100.64/10 → ts-ep)", Margin = new Thickness(0, 0, 0, 6) };
            _chkTailscaleEp.Click += (s, e) => NotifyChanged();
            tsStack.Children.Add(_chkTailscaleEp);
            var tsInputs = new Grid();
            tsInputs.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.75, GridUnitType.Star) });
            tsInputs.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            tsInputs.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });
            var th = new StackPanel();
            th.Children.Add(UiTheme.CreateFieldLabel("Hostname"));
            _txtTailscaleHost = new TextBox { Text = "sing-box", FontFamily = UiTheme.MonoFont, FontSize = 11, Padding = new Thickness(6, 3, 6, 3) };
            _txtTailscaleHost.LostFocus += (s, e) => NotifyChanged();
            th.Children.Add(_txtTailscaleHost);
            Grid.SetColumn(th, 0);
            tsInputs.Children.Add(th);
            var ta = new StackPanel();
            ta.Children.Add(UiTheme.CreateFieldLabel("AuthKey（可选）"));
            _txtTailscaleAuthKey = new TextBox { FontFamily = UiTheme.MonoFont, FontSize = 11, Padding = new Thickness(6, 3, 6, 3), ToolTip = "留空则在首次启动时按日志链接登录认证" };
            _txtTailscaleAuthKey.LostFocus += (s, e) => NotifyChanged();
            ta.Children.Add(_txtTailscaleAuthKey);
            Grid.SetColumn(ta, 2);
            tsInputs.Children.Add(ta);
            tsStack.Children.Add(tsInputs);
            tsBox.Child = tsStack;
            stack.Children.Add(tsBox);

            // 折叠区：三平台增强 & sing-box 1.14+ 内核微调
            var exp = new Expander
            {
                Header = new TextBlock
                {
                    Text = "平台增强与内核微调（Windows / Android / iOS / TCP / Mux）",
                    FontSize = 12,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = UiTheme.TextPrimary
                },
                IsExpanded = false,
                Margin = new Thickness(0, 2, 0, 0)
            };
            var adv = new StackPanel { Margin = new Thickness(2, 8, 2, 2) };
            _chkWinEnh = AddPlatCheck(adv, "Windows：国内常用软件 + BT/网盘直连", true);
            _chkWinSysProxy = AddPlatCheck(adv, "Windows NoTUN：自动开启系统代理", true);
            _chkSkipNaiveWin = AddPlatCheck(adv, "Windows：自动跳过 naive 节点", true);
            _chkAndroidEnh = AddPlatCheck(adv, "Android：内置国内常用 App 绕过 TUN + FCM RealIP", true);
            adv.Children.Add(UiTheme.CreateFieldLabel("Android 追加绕过包名（逗号分隔）"));
            _txtCustomAndroidPkgs = new TextBox { FontFamily = UiTheme.MonoFont, FontSize = 11, Padding = new Thickness(6, 4, 6, 4), Margin = new Thickness(0, 0, 0, 8) };
            _txtCustomAndroidPkgs.LostFocus += (s, e) => NotifyChanged();
            adv.Children.Add(_txtCustomAndroidPkgs);
            _chkIosEnh = AddPlatCheck(adv, "iOS：APNs 推送直连 + 屏蔽 iCloud 专用代理 / Apple DoH 旁路", true);

            var fineWrap = new WrapPanel { Margin = new Thickness(0, 4, 0, 0) };
            _chkDropAds = AddInlineCheck(fineWrap, "广告静默丢包 (drop)");
            _chkTlsFragment = AddInlineCheck(fineWrap, "TLS Fragment");
            _chkTfo = AddInlineCheck(fineWrap, "TCP Fast Open");
            _chkMptcp = AddInlineCheck(fineWrap, "MPTCP");
            _chkMultiplex = AddInlineCheck(fineWrap, "H2Mux");
            adv.Children.Add(fineWrap);
            exp.Content = adv;
            stack.Children.Add(exp);

            card.Child = stack;
            return card;
        }

        private Border BuildDashboardCard()
        {
            var card = UiTheme.CreateCard(16);
            var stack = new StackPanel();

            _chkExternalUi = new CheckBox
            {
                Content = "启用内置面板",
                IsChecked = true,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 11.5
            };
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "外部控制面板", "EXTERNAL UI", _chkExternalUi));

            // 4 Stitch-style selectable dashboard cards (2x2)
            var cardsGrid = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            cardsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            cardsGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(10) });
            cardsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var c0 = CreateUiOptionCard(ExternalUiKind.Zashboard, "Zashboard", "经典设计 · 默认推荐", "Clash API");
            var c1 = CreateUiOptionCard(ExternalUiKind.Metacubexd, "Metacubexd", "MetaCubeX 官方面板", "Clash API");
            var c2 = CreateUiOptionCard(ExternalUiKind.SingDeck, "SingDeck", "1.14 原生 API · 现代", "Native API");
            var c3 = CreateUiOptionCard(ExternalUiKind.ExternalApiOnly, "Native API Only", "仅暴露接口 · 配外部端", "Headless");

            Grid.SetRow(c0, 0); Grid.SetColumn(c0, 0); cardsGrid.Children.Add(c0);
            Grid.SetRow(c1, 0); Grid.SetColumn(c1, 2); cardsGrid.Children.Add(c1);
            Grid.SetRow(c2, 2); Grid.SetColumn(c2, 0); cardsGrid.Children.Add(c2);
            Grid.SetRow(c3, 2); Grid.SetColumn(c3, 2); cardsGrid.Children.Add(c3);
            stack.Children.Add(cardsGrid);

            // Full 8-option dropdown for extended panels & Custom URL
            stack.Children.Add(UiTheme.CreateFieldLabel("全部面板选项（含续更版 / Yacd / 自定义 ZIP URL）"));
            _cmbExternalUi = new ComboBox { Padding = new Thickness(7, 5, 7, 5), Margin = new Thickness(0, 0, 0, 8) };
            _cmbExternalUi.Items.Add("sing-box-dashboard (SagerNet 原生 API)");
            _cmbExternalUi.Items.Add("metacubexd (MetaCubeX 官方)");
            _cmbExternalUi.Items.Add("Yacd-meta (极简朴素)");
            _cmbExternalUi.Items.Add("Zashboard (经典设计·默认)");
            _cmbExternalUi.Items.Add("Zashboard 社区续更版 (Starfie1d)");
            _cmbExternalUi.Items.Add("外部独立面板 (Neko Master / singboard / Zee-Dashboard)");
            _cmbExternalUi.Items.Add("自定义面板 URL (静态 ZIP)");
            _cmbExternalUi.Items.Add("SingDeck (1.14 原生 API · 现代设计)");
            _cmbExternalUi.SelectedIndex = (int)ExternalUiKind.Zashboard;
            stack.Children.Add(_cmbExternalUi);

            _txtCustomUiUrl = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                Background = UiTheme.BgSoft,
                Visibility = Visibility.Collapsed,
                ToolTip = "填写静态面板 ZIP 地址（如 https://.../dist.zip），仅选「自定义面板 URL」时生效"
            };
            _txtCustomUiUrl.LostFocus += (s, e) => NotifyChanged();
            stack.Children.Add(_txtCustomUiUrl);

            _chkExternalUi.Checked += (s, e) => { UpdateUiCardStates(); NotifyChanged(); };
            _chkExternalUi.Unchecked += (s, e) => { UpdateUiCardStates(); NotifyChanged(); };
            _cmbExternalUi.SelectionChanged += (s, e) => { UpdateUiCardStates(); NotifyChanged(); };
            UpdateUiCardStates();

            card.Child = stack;
            return card;
        }

        private Button CreateUiOptionCard(ExternalUiKind kind, string title, string desc, string apiTag)
        {
            var checkPill = new Border
            {
                Background = UiTheme.Accent,
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(6, 1, 6, 1),
                Visibility = Visibility.Collapsed,
                Child = new TextBlock { Text = "已选", FontSize = 10, Foreground = UiTheme.AccentFg, FontWeight = FontWeights.SemiBold }
            };
            var head = new DockPanel { Margin = new Thickness(0, 0, 0, 4) };
            DockPanel.SetDock(checkPill, Dock.Right);
            head.Children.Add(checkPill);
            var titleTb = new TextBlock
            {
                Text = title,
                FontSize = 12.5,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            head.Children.Add(titleTb);

            var sp = new StackPanel();
            sp.Children.Add(head);
            sp.Children.Add(new TextBlock { Text = desc, FontSize = 11, Foreground = UiTheme.TextMuted, TextWrapping = TextWrapping.Wrap });
            sp.Children.Add(new TextBlock { Text = apiTag, FontFamily = UiTheme.MonoFont, FontSize = 10, Foreground = UiTheme.TextSecondary, Margin = new Thickness(0, 5, 0, 0) });

            var frame = new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(11, 9, 11, 9),
                Child = sp
            };

            var captured = kind;
            var btn = new Button
            {
                Content = frame,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(0),
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Stretch,
                Cursor = Cursors.Hand
            };
            btn.Click += (s, e) =>
            {
                _chkExternalUi.IsChecked = true;
                _cmbExternalUi.SelectedIndex = (int)captured;
                UpdateUiCardStates();
                NotifyChanged();
            };

            _uiCards.Add(new UiCardRefs { Kind = kind, Frame = frame, Title = titleTb, CheckPill = checkPill });
            return btn;
        }

        private void UpdateUiCardStates()
        {
            bool enabled = _chkExternalUi != null && _chkExternalUi.IsChecked == true;
            if (_cmbExternalUi != null) _cmbExternalUi.IsEnabled = enabled;
            ExternalUiKind cur = (ExternalUiKind)Math.Max(0, _cmbExternalUi != null ? _cmbExternalUi.SelectedIndex : 3);
            if (_txtCustomUiUrl != null)
            {
                _txtCustomUiUrl.Visibility = (enabled && cur == ExternalUiKind.CustomUrl)
                    ? Visibility.Visible
                    : Visibility.Collapsed;
            }
            for (int i = 0; i < _uiCards.Count; i++)
            {
                var c = _uiCards[i];
                bool selected = enabled && c.Kind == cur;
                c.Frame.Opacity = enabled ? 1.0 : 0.45;
                c.Frame.Background = selected ? UiTheme.AccentSoftBg : UiTheme.BgSoft;
                c.Frame.BorderBrush = selected ? UiTheme.Accent : UiTheme.BorderLight;
                c.Frame.BorderThickness = new Thickness(selected ? 1.5 : 1);
                c.Title.Foreground = selected ? UiTheme.Accent : UiTheme.TextPrimary;
                c.CheckPill.Visibility = selected ? Visibility.Visible : Visibility.Collapsed;
            }
        }

        private CheckBox AddPlatCheck(StackPanel parent, string text, bool isChecked)
        {
            var cb = UiTheme.CreateCheck(text, isChecked);
            cb.Margin = new Thickness(0, 0, 0, 7);
            cb.Click += (s, e) => NotifyChanged();
            parent.Children.Add(cb);
            return cb;
        }

        private CheckBox AddInlineCheck(WrapPanel parent, string text)
        {
            var cb = new CheckBox { Content = text, Margin = new Thickness(0, 0, 12, 6), FontSize = 11.5 };
            cb.Click += (s, e) => NotifyChanged();
            parent.Children.Add(cb);
            return cb;
        }

        private static Button CreateMiniBtn(string text, Action onClick)
        {
            var btn = new Button
            {
                Content = text,
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                Foreground = UiTheme.TextPrimary,
                FontSize = 11,
                Padding = new Thickness(9, 4, 9, 4),
                Cursor = Cursors.Hand,
                VerticalAlignment = VerticalAlignment.Center
            };
            btn.Click += (s, e) => { if (onClick != null) onClick(); };
            return btn;
        }

        private void NotifyChanged()
        {
            if (_suppressEvents) return;
            if (_onChanged != null) _onChanged();
        }

        public void ApplyFromOptions(GeneratorOptions o)
        {
            bool prev = _suppressEvents;
            _suppressEvents = true;
            try
            {
                _cmbIpv6Mode.SelectedIndex = (int)o.Ipv6;
                _currentFakeIp = o.EnableFakeIp;
                UpdateAddressModePills();
                _cmbDomesticDns.Text = string.IsNullOrWhiteSpace(o.DomesticDns) ? "223.5.5.5" : o.DomesticDns;
                _cmbForeignDns.Text = string.IsNullOrWhiteSpace(o.ForeignDns) ? "1.1.1.1" : o.ForeignDns;
                _cmbDnsProto.SelectedIndex = (int)o.DnsProtocol;
                _txtClientSubnet.Text = o.DnsClientSubnet ?? "";
                _txtCustomHosts.Text = o.CustomHosts ?? "";
                _txtTrustedWifi.Text = o.TrustedWifiSsids ?? "";

                _cmbRuleSource.SelectedIndex = (int)o.RuleSource;
                _txtMirrorPrefix.Text = o.MirrorPrefix ?? "";
                _txtMixedPort.Text = (o.MixedPort > 0 ? o.MixedPort : 7890).ToString();
                _txtClashPort.Text = (o.ClashApiPort > 0 ? o.ClashApiPort : 9090).ToString();
                _txtClashSecret.Text = string.IsNullOrWhiteSpace(o.ClashApiSecret) ? GeneratorOptions.GenerateDefaultSecret() : o.ClashApiSecret.Trim();
                _chkAllowLan.IsChecked = o.AllowLan;
                _chkExternalUi.IsChecked = o.EnableExternalUi;
                _cmbExternalUi.SelectedIndex = Math.Max(0, Math.Min(7, (int)o.ExternalUi));
                _txtCustomUiUrl.Text = o.CustomExternalUiUrl ?? "";
                UpdateUiCardStates();

                _chkWinEnh.IsChecked = o.EnableWindowsEnhancements;
                _chkWinSysProxy.IsChecked = o.EnableWinSystemProxyForNoTun;
                _chkSkipNaiveWin.IsChecked = o.SkipNaiveOnWindows;
                _chkAndroidEnh.IsChecked = o.EnableAndroidEnhancements;
                _txtCustomAndroidPkgs.Text = o.CustomAndroidExcludePackages ?? "";
                _chkIosEnh.IsChecked = o.EnableIosEnhancements;
                _chkEnterpriseVpn.IsChecked = o.EnableEnterpriseVpnBypass;

                _chkDropAds.IsChecked = o.UseDropForAds;
                _chkTlsFragment.IsChecked = o.EnableTlsFragment;
                _chkTfo.IsChecked = o.EnableTcpFastOpen;
                _chkMptcp.IsChecked = o.EnableTcpMultiPath;
                _chkMultiplex.IsChecked = o.EnableMultiplex;
                _chkStunDirect.IsChecked = o.EnableStunDirect;
                _chkBlockHttpDns.IsChecked = o.EnableBlockHttpDns;
                _chkTunExcludeCnIp.IsChecked = o.EnableTunExcludeCnIp;
                _chkTailscaleEp.IsChecked = o.EnableTailscaleEndpoint;
                _txtTailscaleHost.Text = string.IsNullOrWhiteSpace(o.TailscaleHostname) ? "sing-box" : o.TailscaleHostname;
                _txtTailscaleAuthKey.Text = o.TailscaleAuthKey ?? "";
            }
            finally
            {
                _suppressEvents = prev;
            }
        }

        public void WriteToOptions(GeneratorOptions o)
        {
            int mixedPort = 7890, clashPort = 9090;
            int.TryParse((_txtMixedPort.Text ?? "").Trim(), out mixedPort);
            int.TryParse((_txtClashPort.Text ?? "").Trim(), out clashPort);
            if (mixedPort <= 0 || mixedPort > 65535)
            {
                mixedPort = 7890;
                _txtMixedPort.Text = "7890";
            }
            if (clashPort <= 0 || clashPort > 65535)
            {
                clashPort = 9090;
                _txtClashPort.Text = "9090";
            }
            string clashSecret = (_txtClashSecret.Text ?? "").Trim();
            if (string.IsNullOrEmpty(clashSecret))
            {
                clashSecret = GeneratorOptions.GenerateDefaultSecret();
                _txtClashSecret.Text = clashSecret;
            }

            string domDns = (_cmbDomesticDns.Text ?? "").Trim();
            if (string.IsNullOrEmpty(domDns)) { domDns = "223.5.5.5"; _cmbDomesticDns.Text = domDns; }
            string forDns = (_cmbForeignDns.Text ?? "").Trim();
            if (string.IsNullOrEmpty(forDns)) { forDns = "1.1.1.1"; _cmbForeignDns.Text = forDns; }

            o.Ipv6 = (Ipv6Mode)Math.Max(0, _cmbIpv6Mode.SelectedIndex);
            o.DomesticDns = domDns;
            o.ForeignDns = forDns;
            o.DnsProtocol = (DnsUpstreamProtocol)Math.Max(0, _cmbDnsProto.SelectedIndex);
            o.DnsClientSubnet = (_txtClientSubnet.Text ?? "").Trim();
            o.CustomHosts = (_txtCustomHosts.Text ?? "").Trim();
            o.TrustedWifiSsids = (_txtTrustedWifi.Text ?? "").Trim();

            o.RuleSource = (RuleSetSource)Math.Max(0, _cmbRuleSource.SelectedIndex);
            o.MirrorPrefix = (_txtMirrorPrefix.Text ?? "").Trim();
            o.MixedPort = mixedPort;
            o.ClashApiPort = clashPort;
            o.ClashApiSecret = clashSecret;
            o.AllowLan = _chkAllowLan.IsChecked == true;
            o.EnableExternalUi = _chkExternalUi.IsChecked == true;
            o.ExternalUi = (ExternalUiKind)Math.Max(0, _cmbExternalUi.SelectedIndex);
            o.CustomExternalUiUrl = (_txtCustomUiUrl.Text ?? "").Trim();

            o.EnableWindowsEnhancements = _chkWinEnh.IsChecked == true;
            o.EnableWinSystemProxyForNoTun = _chkWinSysProxy.IsChecked == true;
            o.SkipNaiveOnWindows = _chkSkipNaiveWin.IsChecked == true;
            o.EnableAndroidEnhancements = _chkAndroidEnh.IsChecked == true;
            o.CustomAndroidExcludePackages = (_txtCustomAndroidPkgs.Text ?? "").Trim();
            o.EnableIosEnhancements = _chkIosEnh.IsChecked == true;
            o.EnableEnterpriseVpnBypass = _chkEnterpriseVpn.IsChecked == true;

            o.UseDropForAds = _chkDropAds.IsChecked == true;
            o.EnableTlsFragment = _chkTlsFragment.IsChecked == true;
            o.EnableTcpFastOpen = _chkTfo.IsChecked == true;
            o.EnableTcpMultiPath = _chkMptcp.IsChecked == true;
            o.EnableMultiplex = _chkMultiplex.IsChecked == true;
            o.EnableStunDirect = _chkStunDirect.IsChecked == true;
            o.EnableBlockHttpDns = _chkBlockHttpDns.IsChecked == true;
            o.EnableTunExcludeCnIp = _chkTunExcludeCnIp.IsChecked == true;
            o.EnableTailscaleEndpoint = _chkTailscaleEp.IsChecked == true;
            o.TailscaleHostname = string.IsNullOrWhiteSpace(_txtTailscaleHost.Text) ? "sing-box" : _txtTailscaleHost.Text.Trim();
            o.TailscaleAuthKey = (_txtTailscaleAuthKey.Text ?? "").Trim();
        }
    }
}
