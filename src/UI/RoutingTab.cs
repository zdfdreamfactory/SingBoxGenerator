using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace SingBoxMerger
{
    /// <summary>
    /// 02 · ROUTING / 分流策略：场景预设、核心策略、全部功能模块开关与自定义域名规则
    /// </summary>
    internal class RoutingTab
    {
        private readonly Action _onChanged;
        private readonly Action<PresetKind> _onPresetSelected;
        private readonly Action _onRoutingModeChanged;
        private Action<bool, bool> _onHygieneChanged;
        private Action<bool> _onFakeIpChanged;
        private Action _onPresetVisualChanged;
        private bool _suppressEvents;

        private Button _btnPresetMin;
        private Button _btnPresetBal;
        private Button _btnPresetGeek;
        private TextBlock _lblPresetDesc;
        private PresetKind _currentPreset = PresetKind.BalancedAll;

        private ComboBox _cmbRoutingMode;
        private ComboBox _cmbAdBlockMode;
        private CheckBox _chkFakeIp;
        private CheckBox _chkAutoFoldSingleNode;

        private CheckBox _chkAi;
        private CheckBox _chkFinance;
        private CheckBox _chkExcludeHk;
        private CheckBox _chkMediaTg;
        private CheckBox _chkGameSteam;
        private CheckBox _chkSpeedtest;
        private CheckBox _chkRegionGroups;
        private CheckBox _chkExtraCnDirect;
        private CheckBox _chkAntiQuicDot;
        private CheckBox _chkStripDummy;

        private TextBox _txtCustomDirect;
        private TextBox _txtCustomProxy;
        private TextBox _txtCustomBlock;

        public UIElement RootView { get; private set; }
        public PresetKind CurrentPreset { get { return _currentPreset; } }
        public bool AutoStripDummy { get { return _chkStripDummy.IsChecked == true; } }
        public RoutingMode CurrentRoutingMode
        {
            get { return (RoutingMode)Math.Max(0, _cmbRoutingMode != null ? _cmbRoutingMode.SelectedIndex : 0); }
        }

        public RoutingTab(Action onChanged, Action<PresetKind> onPresetSelected, Action onRoutingModeChanged)
        {
            _onChanged = onChanged;
            _onPresetSelected = onPresetSelected;
            _onRoutingModeChanged = onRoutingModeChanged;
            RootView = BuildView();
            UpdatePresetHighlight();
        }

        public void SetSyncCallbacks(Action<bool, bool> onHygieneChanged, Action<bool> onFakeIpChanged, Action onPresetVisualChanged)
        {
            _onHygieneChanged = onHygieneChanged;
            _onFakeIpChanged = onFakeIpChanged;
            _onPresetVisualChanged = onPresetVisualChanged;
        }

        public void SetHygieneToggles(bool stripDummy, bool autoFold)
        {
            bool prev = _suppressEvents;
            _suppressEvents = true;
            try
            {
                if (_chkStripDummy != null) _chkStripDummy.IsChecked = stripDummy;
                if (_chkAutoFoldSingleNode != null) _chkAutoFoldSingleNode.IsChecked = autoFold;
            }
            finally
            {
                _suppressEvents = prev;
            }
            NotifyChanged();
        }

        public void SetFakeIp(bool enableFakeIp)
        {
            bool prev = _suppressEvents;
            _suppressEvents = true;
            try
            {
                if (_chkFakeIp != null) _chkFakeIp.IsChecked = enableFakeIp;
            }
            finally
            {
                _suppressEvents = prev;
            }
            MarkCustomAndNotify();
        }

        public void SetRoutingMode(RoutingMode mode)
        {
            if (_cmbRoutingMode == null) return;
            _cmbRoutingMode.SelectedIndex = (int)mode;
        }

        public void SetAdBlockMode(AdBlockMode mode)
        {
            if (_cmbAdBlockMode == null) return;
            _cmbAdBlockMode.SelectedIndex = (int)mode;
        }

        public bool CurrentFakeIp { get { return _chkFakeIp != null && _chkFakeIp.IsChecked == true; } }
        public bool CurrentAutoFold { get { return _chkAutoFoldSingleNode == null || _chkAutoFoldSingleNode.IsChecked == true; } }
        public AdBlockMode CurrentAdBlockMode { get { return (AdBlockMode)Math.Max(0, _cmbAdBlockMode != null ? _cmbAdBlockMode.SelectedIndex : 3); } }

        private UIElement BuildView()
        {
            var scroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };
            var root = new StackPanel { Margin = new Thickness(0, 0, 4, 4) };

            // 仅作为规则台「业务模块与 S1 自定义域名」内嵌页签的单一父容器
            // （预设条已提升至规则台顶部栏，确保每个控件只有唯一视觉父级）
            root.Children.Add(BuildCorePolicyCard());
            root.Children.Add(BuildModulesCard());
            root.Children.Add(BuildCustomDomainsCard());

            scroll.Content = root;
            return scroll;
        }

        private Border BuildPresetsCard()
        {
            var card = UiTheme.CreateCard(16);
            card.Margin = new Thickness(0, 0, 0, 12);
            var stack = new StackPanel();

            stack.Children.Add(UiTheme.CreateSectionHeader("01", "一键场景预设", "PRESETS"));

            var grid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            _btnPresetMin = CreatePresetTile("01", "LITE", "极简稳妥", "精简规则 · 低内存省心", PresetKind.MinimalSafe);
            _btnPresetBal = CreatePresetTile("02", "BALANCED", "全能均衡（推荐）", "Win/Android Balanced · iOS Lite", PresetKind.BalancedAll);
            _btnPresetGeek = CreatePresetTile("03", "FULL", "极客精细", "游戏/测速/FakeIP 全开", PresetKind.GeekFine);

            Grid.SetColumn(_btnPresetMin, 0);
            Grid.SetColumn(_btnPresetBal, 2);
            Grid.SetColumn(_btnPresetGeek, 4);
            grid.Children.Add(_btnPresetMin);
            grid.Children.Add(_btnPresetBal);
            grid.Children.Add(_btnPresetGeek);
            stack.Children.Add(grid);

            _lblPresetDesc = new TextBlock
            {
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap
            };
            stack.Children.Add(_lblPresetDesc);

            card.Child = stack;
            return card;
        }

        private Button CreatePresetTile(string num, string tag, string title, string sub, PresetKind kind)
        {
            var topBar = new Border
            {
                Height = 3,
                Background = UiTheme.BorderLight
            };
            var inner = new StackPanel { Margin = new Thickness(12, 8, 12, 10) };
            var head = new DockPanel { Margin = new Thickness(0, 0, 0, 4) };
            var tagTb = new TextBlock
            {
                Text = tag,
                FontFamily = UiTheme.MonoFont,
                FontSize = 10,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(tagTb, Dock.Right);
            head.Children.Add(tagTb);
            head.Children.Add(new TextBlock
            {
                Text = num,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.Accent,
                VerticalAlignment = VerticalAlignment.Center
            });

            var titleTb = new TextBlock
            {
                Text = title,
                FontSize = 13.5,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 2)
            };
            var subTb = new TextBlock
            {
                Text = sub,
                FontSize = 11,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap
            };

            inner.Children.Add(head);
            inner.Children.Add(titleTb);
            inner.Children.Add(subTb);

            var sp = new StackPanel();
            sp.Children.Add(topBar);
            sp.Children.Add(inner);

            var btn = new Button
            {
                Content = sp,
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(0),
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Top,
                Cursor = Cursors.Hand
            };
            btn.Click += (s, e) =>
            {
                if (_onPresetSelected != null) _onPresetSelected(kind);
            };
            return btn;
        }

        private Border BuildCorePolicyCard()
        {
            var card = UiTheme.CreateCard(16);
            card.Margin = new Thickness(0, 0, 0, 12);
            var stack = new StackPanel();

            stack.Children.Add(UiTheme.CreateSectionHeader("01", "核心分流策略", "CORE POLICY"));

            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(18) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var rmStack = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            rmStack.Children.Add(UiTheme.CreateFieldLabel("分流模式（兜底策略）"));
            _cmbRoutingMode = new ComboBox { Padding = new Thickness(8, 5, 8, 5) };
            _cmbRoutingMode.Items.Add("白名单（国内直连，其余代理 · 默认）");
            _cmbRoutingMode.Items.Add("黑名单省流（海外代理，其余直连）");
            _cmbRoutingMode.SelectedIndex = 0;
            _cmbRoutingMode.SelectionChanged += (s, e) =>
            {
                if (_suppressEvents) return;
                if (_onRoutingModeChanged != null) _onRoutingModeChanged();
                NotifyChanged();
            };
            rmStack.Children.Add(_cmbRoutingMode);
            Grid.SetRow(rmStack, 0);
            Grid.SetColumn(rmStack, 0);
            g.Children.Add(rmStack);

            var adStack = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
            adStack.Children.Add(UiTheme.CreateFieldLabel("去广告模式"));
            _cmbAdBlockMode = new ComboBox { Padding = new Thickness(8, 5, 8, 5) };
            _cmbAdBlockMode.Items.Add("关闭");
            _cmbAdBlockMode.Items.Add("轻量内联（Top SDK · 零内存）");
            _cmbAdBlockMode.Items.Add("全量规则集（GeoSite-Ads）");
            _cmbAdBlockMode.Items.Add("按档位自动（Lite=内联 · Balanced/Full=全量）");
            _cmbAdBlockMode.SelectedIndex = 3;
            _cmbAdBlockMode.SelectionChanged += (s, e) => MarkCustomAndNotify();
            adStack.Children.Add(_cmbAdBlockMode);
            Grid.SetRow(adStack, 0);
            Grid.SetColumn(adStack, 2);
            g.Children.Add(adStack);

            _chkFakeIp = UiTheme.CreateCheck("TUN 启用 FakeIP（IPv6 池用 RFC 5180 2001:2::/48）", false);
            _chkFakeIp.ToolTip = "RealIP（默认）兼容性最稳；FakeIP 零等待解析但部分直连诊断工具会看到 198.18.x.x 虚拟地址";
            _chkFakeIp.Margin = new Thickness(0, 2, 0, 2);
            _chkFakeIp.Click += (s, e) =>
            {
                if (_suppressEvents) return;
                if (_onFakeIpChanged != null) _onFakeIpChanged(_chkFakeIp.IsChecked == true);
                MarkCustomAndNotify();
            };
            Grid.SetRow(_chkFakeIp, 1);
            Grid.SetColumn(_chkFakeIp, 0);
            g.Children.Add(_chkFakeIp);

            _chkAutoFoldSingleNode = UiTheme.CreateCheck("单节点自动折叠（仅 1 个节点时省去多余策略组与细分规则集）", true);
            _chkAutoFoldSingleNode.Margin = new Thickness(0, 2, 0, 2);
            _chkAutoFoldSingleNode.Click += (s, e) =>
            {
                if (_suppressEvents) return;
                if (_onHygieneChanged != null) _onHygieneChanged(_chkStripDummy.IsChecked == true, _chkAutoFoldSingleNode.IsChecked == true);
                MarkCustomAndNotify();
            };
            Grid.SetRow(_chkAutoFoldSingleNode, 1);
            Grid.SetColumn(_chkAutoFoldSingleNode, 2);
            g.Children.Add(_chkAutoFoldSingleNode);

            stack.Children.Add(g);
            card.Child = stack;
            return card;
        }

        private Border BuildModulesCard()
        {
            var card = UiTheme.CreateCard(16);
            card.Margin = new Thickness(0, 0, 0, 12);
            var stack = new StackPanel();

            stack.Children.Add(UiTheme.CreateSectionHeader("02", "分流与安全模块", "MODULES"));

            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(24) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var left = new StackPanel();
            _chkAi = AddModuleCheck(left, "AI 专区（含 Apple Intelligence & AI 编程工具）", true);
            _chkFinance = AddModuleCheck(left, "Finance 海外金融组（PayPal / Stripe / Wise 等内联）", true);
            _chkExcludeHk = AddModuleCheck(left, "AI / Finance 自动排除 HK / MO / CN / RU / IR 节点", true);
            _chkMediaTg = AddModuleCheck(left, "Media 流媒体（YT / NF / D+ / TT）& Telegram 专区（Balanced 及以上生效）", true);
            _chkGameSteam = AddModuleCheck(left, "Game 游戏与 Steam 分流（Full 档生效；国区 CDN 全档默认直连）", false);
            Grid.SetColumn(left, 0);
            g.Children.Add(left);

            var right = new StackPanel();
            _chkSpeedtest = AddModuleCheck(right, "Speedtest 测速独立组（默认直连可一键切代理）", false);
            _chkRegionGroups = AddModuleCheck(right, "按地区生成测速组（HK / JP / SG / TW / US / EU）", true);
            _chkExtraCnDirect = AddModuleCheck(right, "用 DustinWin 完整 cn 替代 GeoSite-CN（Full 档 / 非 iOS）", false);
            _chkAntiQuicDot = AddModuleCheck(right, "Win / iOS / Mihomo 封锁 DoT(853) + YouTube / Google QUIC 降级", true);
            _chkAntiQuicDot.ToolTip = "提示：浏览器若开启「安全 DNS (DoH)」需手动关闭，否则会走 443 端口绕过分流 DNS 与去广告";
            _chkStripDummy = UiTheme.CreateCheck("自动剔除模板 / 示例 / 剩余流量信息假节点", true);
            _chkStripDummy.Margin = new Thickness(0, 0, 0, 8);
            _chkStripDummy.Click += (s, e) =>
            {
                if (_suppressEvents) return;
                if (_onHygieneChanged != null) _onHygieneChanged(_chkStripDummy.IsChecked == true, _chkAutoFoldSingleNode.IsChecked == true);
                NotifyChanged();
            };
            right.Children.Add(_chkStripDummy);
            Grid.SetColumn(right, 2);
            g.Children.Add(right);

            stack.Children.Add(g);
            card.Child = stack;
            return card;
        }

        private Border BuildCustomDomainsCard()
        {
            var card = UiTheme.CreateCard(16);
            var stack = new StackPanel();

            stack.Children.Add(UiTheme.CreateSectionHeader("03", "自定义域名规则", "CUSTOM DOMAINS · COMMA SEPARATED"));

            var g = new Grid();
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var cDir = new StackPanel();
            cDir.Children.Add(MakeColoredLabel("DIRECT · 强制直连", UiTheme.GreenText));
            _txtCustomDirect = MakeMonoBox("例如：nas.home.cn, company.internal");
            cDir.Children.Add(_txtCustomDirect);
            Grid.SetColumn(cDir, 0);
            g.Children.Add(cDir);

            var cPro = new StackPanel();
            cPro.Children.Add(MakeColoredLabel("PROXY · 强制代理", UiTheme.Accent));
            _txtCustomProxy = MakeMonoBox("例如：my-blog.org, docs.dev");
            cPro.Children.Add(_txtCustomProxy);
            Grid.SetColumn(cPro, 2);
            g.Children.Add(cPro);

            var cBlk = new StackPanel();
            cBlk.Children.Add(MakeColoredLabel("REJECT · 强制拦截", UiTheme.RedText));
            _txtCustomBlock = MakeMonoBox("例如：telemetry.bad.com");
            cBlk.Children.Add(_txtCustomBlock);
            Grid.SetColumn(cBlk, 4);
            g.Children.Add(cBlk);

            stack.Children.Add(g);
            card.Child = stack;
            return card;
        }

        private static TextBlock MakeColoredLabel(string text, System.Windows.Media.Brush fg)
        {
            return new TextBlock
            {
                Text = text,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = fg,
                Margin = new Thickness(0, 0, 0, 4)
            };
        }

        private TextBox MakeMonoBox(string tooltip)
        {
            var tb = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 6, 8, 6),
                ToolTip = tooltip
            };
            tb.LostFocus += (s, e) => NotifyChanged();
            return tb;
        }

        private CheckBox AddModuleCheck(StackPanel parent, string text, bool isChecked)
        {
            var cb = UiTheme.CreateCheck(text, isChecked);
            cb.Margin = new Thickness(0, 0, 0, 8);
            cb.Click += (s, e) => MarkCustomAndNotify();
            parent.Children.Add(cb);
            return cb;
        }

        public void MarkCustom()
        {
            if (_suppressEvents) return;
            _currentPreset = PresetKind.Custom;
            UpdatePresetHighlight();
        }

        private void MarkCustomAndNotify()
        {
            if (_suppressEvents) return;
            _currentPreset = PresetKind.Custom;
            UpdatePresetHighlight();
            NotifyChanged();
        }

        private void NotifyChanged()
        {
            if (_suppressEvents) return;
            if (_onChanged != null) _onChanged();
        }

        private void UpdatePresetHighlight()
        {
            StylePresetTile(_btnPresetMin, _currentPreset == PresetKind.MinimalSafe);
            StylePresetTile(_btnPresetBal, _currentPreset == PresetKind.BalancedAll);
            StylePresetTile(_btnPresetGeek, _currentPreset == PresetKind.GeekFine);
            if (_lblPresetDesc != null)
                _lblPresetDesc.Text = "当前方案：" + PresetManager.GetPresetTitle(_currentPreset) + " — " + PresetManager.GetPresetDescription(_currentPreset);
            if (_onPresetVisualChanged != null) _onPresetVisualChanged();
        }

        private static void StylePresetTile(Button btn, bool active)
        {
            if (btn == null) return;
            btn.Background = active ? UiTheme.AccentSoftBg : UiTheme.BgCard;
            btn.BorderBrush = active ? UiTheme.Accent : UiTheme.BorderLight;
            btn.BorderThickness = new Thickness(1);
            var sp = btn.Content as StackPanel;
            if (sp != null && sp.Children.Count >= 2)
            {
                var bar = sp.Children[0] as Border;
                if (bar != null) bar.Background = active ? UiTheme.Accent : UiTheme.BorderLight;
                var inner = sp.Children[1] as StackPanel;
                if (inner != null && inner.Children.Count >= 2)
                {
                    var head = inner.Children[0] as DockPanel;
                    if (head != null && head.Children.Count > 0)
                    {
                        var tagTb = head.Children[0] as TextBlock;
                        if (tagTb != null) tagTb.Foreground = active ? UiTheme.Accent : UiTheme.TextMuted;
                    }
                    var titleTb = inner.Children[1] as TextBlock;
                    if (titleTb != null) titleTb.Foreground = active ? UiTheme.Accent : UiTheme.TextPrimary;
                }
            }
        }

        public void ApplyFromOptions(GeneratorOptions o)
        {
            bool prev = _suppressEvents;
            _suppressEvents = true;
            try
            {
                _currentPreset = o.Preset;
                _cmbRoutingMode.SelectedIndex = (int)o.Routing;
                _cmbAdBlockMode.SelectedIndex = (int)o.AdBlock;
                _chkFakeIp.IsChecked = o.EnableFakeIp;
                _chkAutoFoldSingleNode.IsChecked = o.AutoFoldSingleNode;

                _chkAi.IsChecked = o.EnableAiGroup;
                _chkFinance.IsChecked = o.EnableFinanceGroup;
                _chkExcludeHk.IsChecked = o.ExcludeHkForAiAndFinance;
                _chkMediaTg.IsChecked = o.EnableMediaAndTelegram;
                _chkGameSteam.IsChecked = o.EnableGameAndSteam;
                _chkSpeedtest.IsChecked = o.EnableSpeedtestGroup;
                _chkRegionGroups.IsChecked = o.EnableRegionGroups;
                _chkExtraCnDirect.IsChecked = o.EnableExtraCnDirectRuleSet;
                _chkAntiQuicDot.IsChecked = o.EnableAntiQuicAndDot;
                _chkStripDummy.IsChecked = o.StripTemplateNodes;

                _txtCustomDirect.Text = o.CustomDirectDomains ?? "";
                _txtCustomProxy.Text = o.CustomProxyDomains ?? "";
                _txtCustomBlock.Text = o.CustomBlockDomains ?? "";
                UpdatePresetHighlight();
            }
            finally
            {
                _suppressEvents = prev;
            }
        }

        public void WriteToOptions(GeneratorOptions o)
        {
            o.Preset = _currentPreset;
            o.Routing = CurrentRoutingMode;
            o.AdBlock = (AdBlockMode)Math.Max(0, _cmbAdBlockMode.SelectedIndex);
            o.EnableFakeIp = _chkFakeIp.IsChecked == true;
            o.AutoFoldSingleNode = _chkAutoFoldSingleNode.IsChecked == true;

            o.EnableAiGroup = _chkAi.IsChecked == true;
            o.EnableFinanceGroup = _chkFinance.IsChecked == true;
            o.ExcludeHkForAiAndFinance = _chkExcludeHk.IsChecked == true;
            o.EnableMediaAndTelegram = _chkMediaTg.IsChecked == true;
            o.EnableGameAndSteam = _chkGameSteam.IsChecked == true;
            o.EnableSpeedtestGroup = _chkSpeedtest.IsChecked == true;
            o.EnableRegionGroups = _chkRegionGroups.IsChecked == true;
            o.EnableExtraCnDirectRuleSet = _chkExtraCnDirect.IsChecked == true;
            o.EnableAntiQuicAndDot = _chkAntiQuicDot.IsChecked == true;
            o.StripTemplateNodes = _chkStripDummy.IsChecked == true;

            o.CustomDirectDomains = (_txtCustomDirect.Text ?? "").Trim();
            o.CustomProxyDomains = (_txtCustomProxy.Text ?? "").Trim();
            o.CustomBlockDomains = (_txtCustomBlock.Text ?? "").Trim();
        }
    }
}
