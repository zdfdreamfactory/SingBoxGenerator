using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SingBoxMerger
{
    /// <summary>
    /// Tab ② 分流蓝图：7 层流水线可视化 + 全部规则手动编辑（启停/改去向/改DNS/改匹配项/新增自定义）+ 实时域名/IP 分流模拟器
    /// </summary>
    internal partial class BlueprintTab
    {
        private readonly Window _owner;
        private readonly Func<GeneratorOptions> _getOptions;
        private readonly Func<string> _getSingBoxPath;
        private readonly Func<PlatformTarget, bool, GeneratorOptions, int> _getEligibleNodeCount;
        private readonly Func<List<OutputTargetSpec>> _getSelectedTargets;
        private readonly RuleOverrideSet _overrides;
        private readonly Action _onOverridesChanged;
        private readonly Func<bool> _isClosing;
        private readonly Action<bool> _setModalOpen;
        private readonly string _appDir;

        private ComboBox _cmbPreviewTarget;
        private ComboBox _cmbPreviewTier;
        private CheckBox _chkPreviewTun;
        private ScrollViewer _leftScroll;
        private readonly Dictionary<RuleLayer, bool> _layerExpanded = new Dictionary<RuleLayer, bool>();
        private Button _btnResetAll;
        private Button _btnSyncSrs;
        private bool _isSyncingSrs;
        private int _simSerial;
        private TextBlock _lblStats;
        private StackPanel _layersPanel;

        private Button _btnWbPresetMin;
        private Button _btnWbPresetBal;
        private Button _btnWbPresetGeek;
        private Button _btnWbTabRules;
        private Button _btnWbTabModules;
        private FrameworkElement _wbRulesPane;
        private FrameworkElement _wbModulesPane;
        private RoutingTab _routingTab;
        private Action<PresetKind> _onPresetSelected;

        private TextBox _txtTestDomain;
        private Border _resultCard;
        private Border _simTargetBadge;
        private TextBlock _simTargetBadgeText;
        private TextBlock _lblSimHeadline;
        private TextBlock _lblSimLayer;
        private TextBlock _lblSimDns;
        private TextBlock _lblSimDetail;
        private TextBlock _lblSimRemoteSets;

        private CompiledPipeline _simPipeline;
        private CompiledPipeline _baselinePipeline;

        public UIElement RootView { get; private set; }

        public BlueprintTab(
            Window owner,
            Func<GeneratorOptions> getOptions,
            Func<string> getSingBoxPath,
            Func<PlatformTarget, bool, GeneratorOptions, int> getEligibleNodeCount,
            Func<List<OutputTargetSpec>> getSelectedTargets,
            RuleOverrideSet overrides,
            Action onOverridesChanged,
            Func<bool> isClosing,
            Action<bool> setModalOpen,
            string appDir,
            RoutingTab routingTab = null,
            Action<PresetKind> onPresetSelected = null)
        {
            _owner = owner;
            _getOptions = getOptions;
            _getSingBoxPath = getSingBoxPath;
            _getEligibleNodeCount = getEligibleNodeCount;
            _getSelectedTargets = getSelectedTargets;
            _overrides = overrides;
            _onOverridesChanged = onOverridesChanged;
            _isClosing = isClosing;
            _setModalOpen = setModalOpen;
            _appDir = appDir;
            _routingTab = routingTab;
            _onPresetSelected = onPresetSelected;
            RootView = BuildView();
            SyncPresetPills();
        }

        public void SyncPresetPills()
        {
            if (_routingTab == null) return;
            var cur = _routingTab.CurrentPreset;
            StyleSegPill(_btnWbPresetMin, cur == PresetKind.MinimalSafe);
            StyleSegPill(_btnWbPresetBal, cur == PresetKind.BalancedAll);
            StyleSegPill(_btnWbPresetGeek, cur == PresetKind.GeekFine);
        }

        private static void StyleSegPill(Button btn, bool active)
        {
            if (btn == null) return;
            btn.Background = active ? UiTheme.Accent : UiTheme.BgSoft;
            btn.Foreground = active ? UiTheme.AccentFg : UiTheme.TextSecondary;
            btn.BorderBrush = active ? UiTheme.Accent : UiTheme.BorderLight;
            btn.FontWeight = active ? FontWeights.SemiBold : FontWeights.Normal;
        }

        private void SwitchWorkbenchPane(bool showModules)
        {
            if (_wbRulesPane == null || _wbModulesPane == null) return;
            _wbRulesPane.Visibility = showModules ? Visibility.Collapsed : Visibility.Visible;
            _wbModulesPane.Visibility = showModules ? Visibility.Visible : Visibility.Collapsed;
            StyleSegPill(_btnWbTabRules, !showModules);
            StyleSegPill(_btnWbTabModules, showModules);
            if (!showModules) RefreshBlueprint();
        }

        private UIElement BuildView()
        {
            var outer = new Grid();
            outer.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(12) });
            outer.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // ==================== 顶栏：场景预设 + 预览目标 + 统计胶囊 ====================
            var topCard = UiTheme.CreateCard(12);
            var topStack = new StackPanel();

            var topBar = new WrapPanel { VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 0, 4) };
            topBar.Children.Add(new TextBlock
            {
                Text = "场景预设：",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 6, 2)
            });
            _btnWbPresetMin = CreateTopPresetPill("精简 Lite", PresetKind.MinimalSafe);
            _btnWbPresetBal = CreateTopPresetPill("均衡 Balanced", PresetKind.BalancedAll);
            _btnWbPresetGeek = CreateTopPresetPill("全能 Full", PresetKind.GeekFine);
            topBar.Children.Add(_btnWbPresetMin);
            topBar.Children.Add(_btnWbPresetBal);
            topBar.Children.Add(_btnWbPresetGeek);

            topBar.Children.Add(new Border
            {
                Width = 1,
                Height = 18,
                Background = UiTheme.BorderLight,
                Margin = new Thickness(8, 2, 12, 2),
                VerticalAlignment = VerticalAlignment.Center
            });

            topBar.Children.Add(new TextBlock
            {
                Text = "预览目标：",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 6, 2)
            });
            _cmbPreviewTarget = new ComboBox { Width = 178, Padding = new Thickness(6, 3, 6, 3), Margin = new Thickness(0, 2, 6, 2) };
            _cmbPreviewTarget.Items.Add("Windows (sing-box)");
            _cmbPreviewTarget.Items.Add("Android (sing-box)");
            _cmbPreviewTarget.Items.Add("iOS (sing-box)");
            _cmbPreviewTarget.Items.Add("Mihomo Windows (YAML)");
            _cmbPreviewTarget.Items.Add("Mihomo Android (YAML)");
            _cmbPreviewTarget.Items.Add("Mihomo iOS (YAML)");
            _cmbPreviewTarget.SelectedIndex = 0;
            _cmbPreviewTarget.SelectionChanged += (s, e) => RefreshBlueprint();
            topBar.Children.Add(_cmbPreviewTarget);

            _cmbPreviewTier = new ComboBox { Width = 122, Padding = new Thickness(6, 3, 6, 3), Margin = new Thickness(0, 2, 8, 2), ToolTip = "选择要预览的档位（自动模式会匹配输出矩阵中该平台已勾选的档位）" };
            _cmbPreviewTier.Items.Add("档位：自动");
            _cmbPreviewTier.Items.Add("Lite (精简)");
            _cmbPreviewTier.Items.Add("Balanced (均衡)");
            _cmbPreviewTier.Items.Add("Full (全能)");
            _cmbPreviewTier.SelectedIndex = 0;
            _cmbPreviewTier.SelectionChanged += (s, e) => RefreshBlueprint();
            topBar.Children.Add(_cmbPreviewTier);

            _chkPreviewTun = new CheckBox
            {
                Content = "TUN",
                IsChecked = true,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 2, 10, 2)
            };
            _chkPreviewTun.Click += (s, e) => RefreshBlueprint();
            topBar.Children.Add(_chkPreviewTun);

            var btnRefresh = UiTheme.CreateSecondaryButton("刷新");
            btnRefresh.Padding = new Thickness(9, 3, 9, 3);
            btnRefresh.FontSize = 11.5;
            btnRefresh.Margin = new Thickness(0, 2, 0, 2);
            btnRefresh.Click += (s, e) => RefreshBlueprint();
            topBar.Children.Add(btnRefresh);
            topStack.Children.Add(topBar);

            _lblStats = new TextBlock
            {
                Foreground = UiTheme.Accent,
                FontFamily = UiTheme.MonoFont,
                FontWeight = FontWeights.SemiBold,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            };
            topStack.Children.Add(_lblStats);
            topCard.Child = topStack;
            Grid.SetRow(topCard, 0);
            outer.Children.Add(topCard);

            // ==================== 主体两栏：左 规则/模块切换卡 (1.38*) + 右 实时 3 段模拟器 (0.92*) ====================
            var body = new Grid();
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.38, GridUnitType.Star) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.92, GridUnitType.Star) });

            var leftCard = UiTheme.CreateCard(12);
            var leftGrid = new Grid();
            leftGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            leftGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var tabSwitchBar = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
            var tabPills = new StackPanel { Orientation = Orientation.Horizontal };
            _btnWbTabRules = new Button
            {
                Content = "5 层 RuleIR 流水线 (S0–S4)",
                Padding = new Thickness(12, 5, 12, 5),
                FontSize = 12,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 0, 6, 0),
                Cursor = Cursors.Hand
            };
            _btnWbTabRules.Click += (s, e) => SwitchWorkbenchPane(false);
            _btnWbTabModules = new Button
            {
                Content = "业务模块与 S1 自定义域名",
                Padding = new Thickness(12, 5, 12, 5),
                FontSize = 12,
                BorderThickness = new Thickness(1),
                Cursor = Cursors.Hand
            };
            _btnWbTabModules.Click += (s, e) => SwitchWorkbenchPane(true);
            tabPills.Children.Add(_btnWbTabRules);
            tabPills.Children.Add(_btnWbTabModules);
            tabSwitchBar.Children.Add(tabPills);
            Grid.SetRow(tabSwitchBar, 0);
            leftGrid.Children.Add(tabSwitchBar);

            // View A: RuleIR 流水线与覆写
            var rulesGrid = new Grid();
            rulesGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rulesGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var editBar = new WrapPanel { Margin = new Thickness(0, 0, 0, 8) };
            var btnAddRule = UiTheme.CreatePrimaryButton("+ 新增规则");
            btnAddRule.Padding = new Thickness(10, 4, 10, 4);
            btnAddRule.FontSize = 11.5;
            btnAddRule.Margin = new Thickness(0, 0, 6, 4);
            btnAddRule.Click += (s, e) => OnAddCustomRule();

            var btnAndroidPkgs = UiTheme.CreateSecondaryButton("Android 包名");
            btnAndroidPkgs.Padding = new Thickness(9, 4, 9, 4);
            btnAndroidPkgs.FontSize = 11.5;
            btnAndroidPkgs.Margin = new Thickness(0, 0, 6, 4);
            btnAndroidPkgs.Click += (s, e) => OnEditAndroidPackages();

            _btnResetAll = UiTheme.CreateSecondaryButton("恢复默认");
            _btnResetAll.Padding = new Thickness(9, 4, 9, 4);
            _btnResetAll.FontSize = 11.5;
            _btnResetAll.Margin = new Thickness(0, 0, 6, 4);
            _btnResetAll.Click += (s, e) => OnResetAllOverrides();

            var btnExportOv = UiTheme.CreateSecondaryButton("导出规则");
            btnExportOv.Padding = new Thickness(8, 4, 8, 4);
            btnExportOv.FontSize = 11.5;
            btnExportOv.Margin = new Thickness(0, 0, 5, 4);
            btnExportOv.Click += (s, e) => OnExportOverrides();

            var btnImportOv = UiTheme.CreateSecondaryButton("导入规则");
            btnImportOv.Padding = new Thickness(8, 4, 8, 4);
            btnImportOv.FontSize = 11.5;
            btnImportOv.Margin = new Thickness(0, 0, 6, 4);
            btnImportOv.Click += (s, e) => OnImportOverrides();

            _btnSyncSrs = UiTheme.CreateSecondaryButton("同步 .srs");
            _btnSyncSrs.Padding = new Thickness(8, 4, 8, 4);
            _btnSyncSrs.FontSize = 11.5;
            _btnSyncSrs.Margin = new Thickness(0, 0, 5, 4);
            _btnSyncSrs.ToolTip = "下载当前档位所需远程 .srs 到 rulesets 目录，使域名模拟器可调用 sing-box 离线精确匹配";
            _btnSyncSrs.Click += (s, e) => OnSyncLocalRuleSets();

            var btnExportCatalog = UiTheme.CreateSecondaryButton("导出词典");
            btnExportCatalog.Padding = new Thickness(8, 4, 8, 4);
            btnExportCatalog.FontSize = 11.5;
            btnExportCatalog.Margin = new Thickness(0, 0, 0, 4);
            btnExportCatalog.ToolTip = "导出外置规则词典 rules-catalog.json（置于程序同目录可免重编热加载域名/进程/包名）";
            btnExportCatalog.Click += (s, e) => OnExportCatalog();

            editBar.Children.Add(btnAddRule);
            editBar.Children.Add(btnAndroidPkgs);
            editBar.Children.Add(_btnResetAll);
            editBar.Children.Add(btnExportOv);
            editBar.Children.Add(btnImportOv);
            editBar.Children.Add(_btnSyncSrs);
            editBar.Children.Add(btnExportCatalog);
            Grid.SetRow(editBar, 0);
            rulesGrid.Children.Add(editBar);

            _leftScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            _layersPanel = new StackPanel { Margin = new Thickness(0, 0, 8, 0) };
            _leftScroll.Content = _layersPanel;
            Grid.SetRow(_leftScroll, 1);
            rulesGrid.Children.Add(_leftScroll);
            _wbRulesPane = rulesGrid;
            Grid.SetRow(_wbRulesPane, 1);
            leftGrid.Children.Add(_wbRulesPane);

            // View B: 业务模块与 S1 自定义域名（直接挂载 RoutingTab.RootView 作为唯一父级）
            if (_routingTab != null)
            {
                _wbModulesPane = _routingTab.RootView as FrameworkElement;
                if (_wbModulesPane != null)
                {
                    _wbModulesPane.Visibility = Visibility.Collapsed;
                    Grid.SetRow(_wbModulesPane, 1);
                    leftGrid.Children.Add(_wbModulesPane);
                }
            }

            leftCard.Child = leftGrid;
            Grid.SetColumn(leftCard, 0);
            body.Children.Add(leftCard);

            var rightCard = BuildSimulatorCard();
            Grid.SetColumn(rightCard, 2);
            body.Children.Add(rightCard);

            Grid.SetRow(body, 2);
            outer.Children.Add(body);

            StyleSegPill(_btnWbTabRules, true);
            StyleSegPill(_btnWbTabModules, false);
            return outer;
        }

        private Button CreateTopPresetPill(string label, PresetKind kind)
        {
            var btn = new Button
            {
                Content = label,
                Padding = new Thickness(10, 3, 10, 3),
                FontSize = 11.5,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 2, 5, 2),
                Cursor = Cursors.Hand
            };
            btn.Click += (s, e) =>
            {
                if (_onPresetSelected != null) _onPresetSelected(kind);
                SyncPresetPills();
            };
            return btn;
        }

        public void RefreshBlueprint()
        {
            var opts = _getOptions();
            PlatformTarget plat = PlatformTarget.Windows;
            bool isMihomo = false;
            switch (_cmbPreviewTarget.SelectedIndex)
            {
                case 1: plat = PlatformTarget.Android; break;
                case 2: plat = PlatformTarget.iOS; break;
                case 3: plat = PlatformTarget.Windows; isMihomo = true; break;
                case 4: plat = PlatformTarget.Android; isMihomo = true; break;
                case 5: plat = PlatformTarget.iOS; isMihomo = true; break;
                default: plat = PlatformTarget.Windows; break;
            }
            bool tun = _chkPreviewTun.IsChecked == true;

            // 支持手动切换档位预览，或按输出矩阵自动匹配对应平台档位
            if (_cmbPreviewTier != null && _cmbPreviewTier.SelectedIndex > 0)
            {
                RuleProfileTier forced = (RuleProfileTier)(_cmbPreviewTier.SelectedIndex - 1);
                opts = opts.Clone();
                opts.DefaultProfile = forced;
                opts.IosProfile = forced;
            }
            else if (_getSelectedTargets != null)
            {
                var targets = _getSelectedTargets();
                var matched = targets.FirstOrDefault(t => t.IsMihomo == isMihomo && t.Platform == plat && t.EnableTun == tun)
                              ?? targets.FirstOrDefault(t => t.IsMihomo == isMihomo && t.Platform == plat);
                if (matched != null)
                {
                    opts = opts.Clone();
                    opts.DefaultProfile = matched.Tier;
                    opts.IosProfile = matched.Tier;
                }
            }

            double prevScroll = _leftScroll != null ? _leftScroll.VerticalOffset : 0;
            int nodeCount = _getEligibleNodeCount != null ? _getEligibleNodeCount(plat, isMihomo, opts) : -1;

            // UI 视图包含被禁用的规则（方便重新启用），模拟器只用激活规则，基线用于精确清除脏标记
            var uiPipeline = RulePipeline.Build(plat, isMihomo, tun, opts, true, nodeCount);
            _simPipeline = RulePipeline.Build(plat, isMihomo, tun, opts, false, nodeCount);
            _baselinePipeline = RulePipeline.BuildBaseline(plat, isMihomo, tun, opts, nodeCount);

            int ovCount = _overrides.GetTotalOverrideCount();
            _btnResetAll.IsEnabled = ovCount > 0;
            _btnResetAll.Content = ovCount > 0
                ? string.Format("恢复全部默认 ({0} 项已改)", ovCount)
                : "恢复全部默认";

            _lblStats.Text = string.Format("档位：{0}{1}  |  远程规则集：{2} 个  |  激活：{3} 条  |  IPv6：{4}",
                PresetManager.GetTierDisplayName(_simPipeline.EffectiveTier),
                _simPipeline.SingleNodeFolded ? " (单节点折叠)" : "",
                _simPipeline.RequiredRuleSets.Count,
                _simPipeline.Rules.Count,
                opts.Ipv6 == Ipv6Mode.NativeDualStack ? "原生双栈" : "本地 IPv4 优先");

            _layersPanel.Children.Clear();
            var layers = new[]
            {
                RuleLayer.S0_System, RuleLayer.S1_User, RuleLayer.S2_Block,
                RuleLayer.S3_Service, RuleLayer.S4_Region
            };

            foreach (var layer in layers)
            {
                var layerRules = uiPipeline.Rules.Where(r => r.Layer == layer).ToList();
                int activeCount = layerRules.Count(r => !r.IsDisabled);
                var layerBox = new Border
                {
                    Background = UiTheme.BgSoft,
                    BorderBrush = UiTheme.BorderLight,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(2),
                    Padding = new Thickness(10, 8, 10, 8),
                    Margin = new Thickness(0, 0, 0, 8)
                };

                var headerDock = new DockPanel();
                var countBadge = UiTheme.CreateBadge(
                    activeCount == layerRules.Count
                        ? (activeCount + " 条")
                        : string.Format("{0} / {1} 条", activeCount, layerRules.Count),
                    UiTheme.AccentSoftBg, UiTheme.AccentIndigo);
                DockPanel.SetDock(countBadge, Dock.Right);
                headerDock.Children.Add(countBadge);

                var titleStack = new StackPanel();
                titleStack.Children.Add(new TextBlock
                {
                    Text = RuleSpec.GetLayerTitle(layer),
                    FontWeight = FontWeights.Bold,
                    FontSize = 13,
                    Foreground = UiTheme.TextPrimary
                });
                titleStack.Children.Add(new TextBlock
                {
                    Text = RuleSpec.GetLayerDescription(layer),
                    FontSize = 11,
                    Foreground = UiTheme.TextMuted
                });
                headerDock.Children.Add(titleStack);

                bool defaultExpanded = (layer == RuleLayer.S1_User || layer == RuleLayer.S2_Block || layer == RuleLayer.S3_Service);
                bool savedExpanded;
                bool isExp = _layerExpanded.TryGetValue(layer, out savedExpanded) ? savedExpanded : defaultExpanded;
                RuleLayer capturedLayer = layer;
                var exp = new Expander
                {
                    Header = headerDock,
                    IsExpanded = isExp,
                    HorizontalContentAlignment = HorizontalAlignment.Stretch
                };
                exp.Expanded += (s, e) => _layerExpanded[capturedLayer] = true;
                exp.Collapsed += (s, e) => _layerExpanded[capturedLayer] = false;

                var itemsPanel = new StackPanel { Margin = new Thickness(4, 6, 0, 2) };
                if (layerRules.Count == 0)
                {
                    itemsPanel.Children.Add(new TextBlock
                    {
                        Text = "（当前配置下此层无规则，点击上方「+ 新增规则」可添加）",
                        Foreground = UiTheme.TextMuted,
                        FontSize = 11.5
                    });
                }
                else
                {
                    foreach (var r in layerRules)
                    {
                        itemsPanel.Children.Add(BuildRuleRow(r));
                    }
                }
                exp.Content = itemsPanel;
                layerBox.Child = exp;
                _layersPanel.Children.Add(layerBox);
            }

            string finalTgt = string.IsNullOrEmpty(_simPipeline.FinalTarget) ? "Proxy" : _simPipeline.FinalTarget;
            bool finalIsDirect = string.Equals(finalTgt, "Direct", StringComparison.OrdinalIgnoreCase);
            var finalCard = new Border
            {
                Background = finalIsDirect ? UiTheme.GreenSoftBg : UiTheme.AccentSoftBg,
                BorderBrush = finalIsDirect ? UiTheme.GreenText : UiTheme.AccentIndigo,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(10, 8, 10, 8)
            };
            finalCard.Child = new TextBlock
            {
                Text = finalIsDirect
                    ? "Final 兜底层（黑名单省流模式）：未命中 S0~S4 任何规则的流量默认走 Direct（国内 DoH）"
                    : "Final 兜底层（白名单模式）：未命中 S0~S4 任何规则的流量统一走 Proxy（海外 DoH / FakeIP）",
                FontWeight = FontWeights.SemiBold,
                FontSize = 12,
                Foreground = finalIsDirect ? UiTheme.GreenText : UiTheme.AccentIndigo
            };
            _layersPanel.Children.Add(finalCard);
            if (_leftScroll != null && prevScroll > 0)
                _leftScroll.ScrollToVerticalOffset(prevScroll);

            RunSimulation();
        }

        private UIElement BuildRuleRow(RuleSpec r)
        {
            RuleSpec captured = r;
            bool isCoreAction = r.Action == RuleAction.Sniff || r.Action == RuleAction.HijackDns || r.Action == RuleAction.Resolve;

            var row = new DockPanel
            {
                Margin = new Thickness(0, 3, 0, 3),
                Opacity = r.IsDisabled ? 0.55 : 1.0
            };

            // 右侧：编辑按钮 + 目标徽章
            var rightPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            string targetLabel = !string.IsNullOrEmpty(r.Target) ? r.Target : r.Action.ToString();
            var targetBadge = UiTheme.CreateBadge(targetLabel, UiTheme.GetTargetBg(targetLabel), UiTheme.GetTargetFg(targetLabel));
            targetBadge.Margin = new Thickness(6, 0, 6, 0);
            rightPanel.Children.Add(targetBadge);

            if (!isCoreAction)
            {
                var btnEdit = UiTheme.CreateTinyLinkButton("编辑");
                btnEdit.FontSize = 11.5;
                btnEdit.Click += (s, e) => OnEditRule(captured);
                rightPanel.Children.Add(btnEdit);
            }
            DockPanel.SetDock(rightPanel, Dock.Right);
            row.Children.Add(rightPanel);

            // 左侧：启停勾选框
            var chk = new CheckBox
            {
                IsChecked = !r.IsDisabled,
                IsEnabled = !isCoreAction,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 6, 0),
                ToolTip = isCoreAction ? "系统核心步骤不可禁用" : "勾选启用 / 取消勾选禁用此规则"
            };
            chk.Click += (s, e) => OnToggleRuleEnabled(captured, chk.IsChecked == true);
            DockPanel.SetDock(chk, Dock.Left);
            row.Children.Add(chk);

            // 中间：摘要 + 数量 + 修改/自定义标记
            var mid = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            mid.Children.Add(new TextBlock
            {
                Text = r.Summary,
                FontSize = 11.5,
                Foreground = r.IsDisabled ? UiTheme.TextMuted : UiTheme.TextPrimary,
                TextDecorations = r.IsDisabled ? TextDecorations.Strikethrough : null,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 5, 0)
            });

            int itemCount = r.GetEditableItems().Count;
            if (itemCount > 0 && r.DetectEditableItemKind() != "none")
            {
                mid.Children.Add(new TextBlock
                {
                    Text = string.Format("[{0} 项]", itemCount),
                    FontSize = 10.5,
                    Foreground = UiTheme.TextMuted,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 4, 0)
                });
            }

            if (r.IsCustomUserRule)
            {
                var customBadge = UiTheme.CreateBadge("自定义", UiTheme.AccentSoftBg, UiTheme.AccentIndigo);
                customBadge.Margin = new Thickness(0, 0, 4, 0);
                mid.Children.Add(customBadge);
            }
            else if (r.IsModified)
            {
                var modBadge = UiTheme.CreateBadge("已修改", UiTheme.AmberSoftBg, UiTheme.AmberText);
                modBadge.Margin = new Thickness(0, 0, 4, 0);
                mid.Children.Add(modBadge);
            }

            row.Children.Add(mid);
            return row;
        }

        private void OnToggleRuleEnabled(RuleSpec rule, bool enabled)
        {
            if (rule.IsCustomUserRule)
            {
                var cr = _overrides.CustomRules.FirstOrDefault(x => x.Id == rule.Id);
                if (cr != null) cr.Enabled = enabled;
            }
            else
            {
                var entry = _overrides.GetOrCreateEntry(rule.Id);
                entry.Enabled = enabled ? (bool?)null : false;
                _overrides.SetEntry(entry);
            }
            NotifyOverridesChanged();
            RefreshBlueprint();
        }

        private void OnEditRule(RuleSpec rule)
        {
            RuleOverrideEntry ovEntry = null;
            CustomUserRule customRule = null;
            if (rule.IsCustomUserRule)
                customRule = _overrides.CustomRules.FirstOrDefault(x => x.Id == rule.Id);
            else
                _overrides.RuleOverrides.TryGetValue(rule.Id, out ovEntry);

            RuleSpec baseRule = _baselinePipeline != null
                ? _baselinePipeline.Rules.FirstOrDefault(x => x.Id == rule.Id)
                : null;
            var opts = _getOptions();
            var dlg = new RuleEditorDialog(rule, baseRule, ovEntry, customRule, opts.RuleSource) { Owner = _owner };
            _setModalOpen(true);
            bool? shown;
            try { shown = dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
            if (shown != true) return;

            if (rule.IsCustomUserRule)
            {
                if (dlg.Outcome == RuleEditorOutcome.DeleteCustom)
                {
                    _overrides.CustomRules.RemoveAll(x => x.Id == rule.Id);
                }
                else if (dlg.Outcome == RuleEditorOutcome.Save && dlg.ResultCustomRule != null)
                {
                    int idx = _overrides.CustomRules.FindIndex(x => x.Id == rule.Id);
                    if (idx >= 0) _overrides.CustomRules[idx] = dlg.ResultCustomRule;
                }
            }
            else
            {
                if (dlg.Outcome == RuleEditorOutcome.ResetDefault)
                    _overrides.ResetRule(rule.Id);
                else if (dlg.Outcome == RuleEditorOutcome.Save && dlg.ResultOverride != null)
                    _overrides.SetEntry(dlg.ResultOverride);
            }

            NotifyOverridesChanged();
            RefreshBlueprint();
        }

        private void OnAddCustomRule()
        {
            string newId = _overrides.NextCustomRuleId();
            var dlg = new RuleEditorDialog(newId) { Owner = _owner };
            _setModalOpen(true);
            bool? shown;
            try { shown = dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
            if (shown != true || dlg.Outcome != RuleEditorOutcome.Save || dlg.ResultCustomRule == null)
                return;

            _overrides.CustomRules.Add(dlg.ResultCustomRule);
            NotifyOverridesChanged();
            RefreshBlueprint();
        }

        private void OnEditAndroidPackages()
        {
            bool isOv = _overrides.AndroidExcludePackagesOverride != null;
            var current = isOv
                ? new List<string>(_overrides.AndroidExcludePackagesOverride)
                : new List<string>(RuleCatalog.AndroidExcludePackages);

            var dlg = new RuleEditorDialog(current, isOv) { Owner = _owner };
            _setModalOpen(true);
            bool? shown;
            try { shown = dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
            if (shown != true) return;

            if (dlg.Outcome == RuleEditorOutcome.ResetDefault)
                _overrides.AndroidExcludePackagesOverride = null;
            else if (dlg.Outcome == RuleEditorOutcome.Save && dlg.ResultPackages != null)
                _overrides.AndroidExcludePackagesOverride = dlg.ResultPackages;

            NotifyOverridesChanged();
            RefreshBlueprint();
        }

        private void OnResetAllOverrides()
        {
            int cnt = _overrides.GetTotalOverrideCount();
            if (cnt == 0) return;
            var confirm = MessageBox.Show(
                string.Format("确定要清除全部 {0} 项手动规则修改并恢复内置默认吗？此操作不可撤销。", cnt),
                "确认恢复默认规则", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;

            _overrides.ResetAll();
            NotifyOverridesChanged();
            RefreshBlueprint();
        }

        private void OnExportCatalog()
        {
            string defaultPath = Path.Combine(_appDir, "rules-catalog.json");
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "导出外置规则词典 (rules-catalog.json)",
                Filter = "JSON 文件 (*.json)|*.json",
                FileName = "rules-catalog.json",
                InitialDirectory = _appDir
            };
            if (dlg.ShowDialog() != true) return;
            try
            {
                RuleCatalog.ExportCatalogTemplate(dlg.FileName);
                MessageBox.Show(
                    "已导出规则词典模板到：\r\n" + dlg.FileName +
                    "\r\n\r\n将其保留在程序同目录并命名为 rules-catalog.json，下次启动即可免重新编译热加载你修改的域名/进程/包名。",
                    "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("导出失败：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnExportOverrides()
        {
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "导出手动规则方案 (rule-overrides.json)",
                Filter = "JSON 文件 (*.json)|*.json",
                FileName = string.Format("rule-overrides-{0:yyyyMMdd}.json", DateTime.Now),
                InitialDirectory = _appDir
            };
            if (dlg.ShowDialog() != true) return;
            try
            {
                _overrides.SaveToFile(dlg.FileName);
                MessageBox.Show("已导出规则方案到：\r\n" + dlg.FileName, "导出成功", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("导出失败：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnImportOverrides()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Title = "导入手动规则方案 (rule-overrides.json)",
                Filter = "JSON 文件 (*.json)|*.json|所有文件 (*.*)|*.*",
                InitialDirectory = _appDir
            };
            if (dlg.ShowDialog() != true) return;
            try
            {
                RuleOverrideSet loaded;
                string err;
                if (!RuleOverrideSet.TryLoadFromFile(dlg.FileName, out loaded, out err))
                {
                    MessageBox.Show("导入失败（原有规则未被清空）：\r\n" + err, "文件无效", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }
                _overrides.ResetAll();
                foreach (var kv in loaded.RuleOverrides) _overrides.RuleOverrides[kv.Key] = kv.Value;
                foreach (var cr in loaded.CustomRules) _overrides.CustomRules.Add(cr);
                _overrides.AndroidExcludePackagesOverride = loaded.AndroidExcludePackagesOverride;
                NotifyOverridesChanged();
                RefreshBlueprint();
                MessageBox.Show(string.Format("已导入 {0} 项规则修改/自定义规则。", _overrides.GetTotalOverrideCount()),
                    "导入成功", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("导入失败：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OnSyncLocalRuleSets()
        {
            if (_isSyncingSrs || _simPipeline == null) return;
            var opts = _getOptions();
            var sets = new List<RuleSetDef>(_simPipeline.RequiredRuleSets);
            if (sets.Count == 0) return;

            string dir = Path.Combine(_appDir, "rulesets");
            try { Directory.CreateDirectory(dir); }
            catch (Exception ex)
            {
                MessageBox.Show("无法创建 rulesets 目录：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            _isSyncingSrs = true;
            _btnSyncSrs.IsEnabled = false;
            _btnSyncSrs.Content = "正在同步 .srs…";

            System.Threading.ThreadPool.QueueUserWorkItem(_ =>
            {
                int ok = 0, fail = 0;
                string firstErr = "";
                try
                {
                    System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12 | (System.Net.SecurityProtocolType)12288;
                }
                catch
                {
                    System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12;
                }

                foreach (var def in sets)
                {
                    if (_isClosing()) return;
                    string tmp = null;
                    try
                    {
                        string url = RuleCatalog.BuildSingBoxRuleSetUrl(def, opts.RuleSource, opts.MirrorPrefix);
                        string dst = Path.Combine(dir, def.Tag + ".srs");
                        tmp = dst + ".tmp";
                        var req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create(url);
                        req.Timeout = 15000;
                        req.ReadWriteTimeout = 15000;
                        req.UserAgent = "sing-box/1.14.9";
                        using (var resp = (System.Net.HttpWebResponse)req.GetResponse())
                        using (var rs = resp.GetResponseStream())
                        using (var ms = new MemoryStream())
                        {
                            rs.CopyTo(ms);
                            byte[] data = ms.ToArray();
                            if (data.Length < 4 || data[0] == (byte)'<')
                                throw new InvalidDataException("返回内容不是有效的二进制 .srs 文件");
                            File.WriteAllBytes(tmp, data);
                        }
                        if (File.Exists(dst)) File.Replace(tmp, dst, null);
                        else File.Move(tmp, dst);
                        tmp = null;
                        ok++;
                    }
                    catch (Exception ex)
                    {
                        fail++;
                        if (string.IsNullOrEmpty(firstErr)) firstErr = def.Tag + ": " + ex.Message;
                    }
                    finally
                    {
                        if (!string.IsNullOrEmpty(tmp) && File.Exists(tmp))
                        {
                            try { File.Delete(tmp); } catch { }
                        }
                    }
                }

                _owner.Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_isClosing()) return;
                    _isSyncingSrs = false;
                    _btnSyncSrs.IsEnabled = true;
                    _btnSyncSrs.Content = "同步本地 .srs 缓存";
                    RunSimulation();
                    string msg = fail == 0
                        ? string.Format("同步完成！已缓存 {0} 个 .srs 文件到 rulesets 目录，域名模拟器现已支持真实离线匹配。", ok)
                        : string.Format("同步结束：成功 {0} 个，失败 {1} 个。\r\n首个错误：{2}", ok, fail, firstErr);
                    MessageBox.Show(msg, fail == 0 ? "同步成功" : "部分失败",
                        MessageBoxButton.OK, fail == 0 ? MessageBoxImage.Information : MessageBoxImage.Warning);
                }));
            });
        }

        private void NotifyOverridesChanged()
        {
            if (_onOverridesChanged != null) _onOverridesChanged();
        }

    }
}
