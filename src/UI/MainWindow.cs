using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SingBoxMerger
{
    public partial class MainWindow : Window
    {
        private readonly ObservableCollection<ParsedNode> _nodes = new ObservableCollection<ParsedNode>();
        private readonly string _appDir;
        private readonly string _savedNodesPath;
        private readonly string _settingsPath;
        private readonly string _overridesPath;
        private RuleOverrideSet _overrides = new RuleOverrideSet();
        private bool _overridesLoadFailed;
        private bool _overridesDirty;
        private List<string> _lastGeneratedFiles = new List<string>();

        private Border _pageHost;
        private TextBlock _lblPageTitle;
        private TextBlock _lblPageSubtitle;
        private TextBlock _lblNodeNavBadge;
        private Border _nodeNavBadgeBorder;
        private TextBlock _lblRuleNavBadge;
        private Border _ruleNavBadgeBorder;
        private TextBlock _lblThemeName;
        private TextBlock _lblPipelineStage;
        private readonly List<Border> _pipelineSegments = new List<Border>();
        private readonly List<NavItemRefs> _navItems = new List<NavItemRefs>();
        private readonly List<ThemeSwatchRefs> _themeSwatches = new List<ThemeSwatchRefs>();
        private int _currentPageIndex;

        private sealed class NavItemRefs
        {
            public Button Button;
            public System.Windows.Shapes.Path Icon;
            public TextBlock Title;
        }

        private sealed class ThemeSwatchRefs
        {
            public SwissThemeKind Kind;
            public Button Button;
            public Border Frame;
        }

        private NodesTab _nodesTab;
        private RoutingTab _routingTab;
        private NetworkTab _networkTab;
        private BlueprintTab _blueprintTab;
        private OutputTab _outputTab;
        private Button _btnQuickGen;
        private Button _btnQuickQr;
        private TextBlock _lblStatus;

        private bool _isGenerating;
        private bool _isClosing;
        private bool _isModalOpen;
        private readonly bool _suppressSaveOnClose;
        private string _startupCatalogStatus;
        private string _startupOverridesErr;

        public static string GetAppVersion()
        {
            var attr = Attribute.GetCustomAttribute(
                Assembly.GetExecutingAssembly(),
                typeof(AssemblyInformationalVersionAttribute)) as AssemblyInformationalVersionAttribute;
            if (attr != null && !string.IsNullOrWhiteSpace(attr.InformationalVersion))
                return attr.InformationalVersion;
            var v = Assembly.GetExecutingAssembly().GetName().Version;
            return v != null ? string.Format("{0}.{1}.{2}", v.Major, v.Minor, v.Build) : "5.4.0";
        }

        private static ImageSource LoadAppIcon()
        {
            try
            {
                string exePath = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    using (var ico = System.Drawing.Icon.ExtractAssociatedIcon(exePath))
                    {
                        if (ico != null)
                        {
                            var bmp = System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(
                                ico.Handle,
                                Int32Rect.Empty,
                                System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
                            bmp.Freeze();
                            return bmp;
                        }
                    }
                }
            }
            catch { }
            return null;
        }

        public MainWindow() : this(false) { }

        internal MainWindow(bool suppressSaveOnClose)
        {
            _suppressSaveOnClose = suppressSaveOnClose;
            _appDir = AppDomain.CurrentDomain.BaseDirectory;
            RuleCatalog.LoadExternalCatalogIfPresent(_appDir, out _startupCatalogStatus);
            _savedNodesPath = Path.Combine(_appDir, "nodes-saved.json");
            _settingsPath = Path.Combine(_appDir, "settings.json");
            _overridesPath = Path.Combine(_appDir, "rule-overrides.json");
            if (File.Exists(_overridesPath))
            {
                RuleOverrideSet loadedOv;
                if (RuleOverrideSet.TryLoadFromFile(_overridesPath, out loadedOv, out _startupOverridesErr))
                {
                    _overrides = loadedOv;
                }
                else
                {
                    _overridesLoadFailed = true;
                    _overrides = new RuleOverrideSet();
                    try
                    {
                        if (!_suppressSaveOnClose)
                        {
                            string bak = _overridesPath + ".corrupt." + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".bak";
                            File.Copy(_overridesPath, bak, true);
                        }
                    }
                    catch { }
                }
            }

            Title = string.Format("SingBoxGenerator  ·  v{0}", GetAppVersion());
            var appIcon = LoadAppIcon();
            if (appIcon != null) Icon = appIcon;

            Width = 1260;
            Height = 840;
            MinWidth = 1000;
            MinHeight = 700;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgWindow;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI Variable, Microsoft YaHei UI, Segoe UI");
            FontSize = 12.5;
            AllowDrop = true;
            TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
            TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

            _nodes.CollectionChanged += (s, e) => UpdateNodeNavBadge();

            DragOver += OnWindowDragOver;
            Drop += OnWindowDrop;
            PreviewKeyDown += OnMainPreviewKeyDown;
            Closing += (s, e) =>
            {
                _isClosing = true;
                if (_outputTab != null) _outputTab.DisposeSyncResources();
                if (!_suppressSaveOnClose)
                {
                    SaveSettingsSilent();
                    if (!_overridesLoadFailed || _overridesDirty)
                        SaveOverridesSilent();
                }
            };

            BuildUi();
            LoadSettingsAndNodes();
            _outputTab.UpdateOutputPreview();
            _outputTab.RefreshSyncFiles(_lastGeneratedFiles);
            _blueprintTab.RefreshBlueprint();
            _nodesTab.RefreshGroupPreview();
            if (!string.IsNullOrEmpty(_startupCatalogStatus))
                AppendLog("[外置词典] " + _startupCatalogStatus);
            if (_overridesLoadFailed && !string.IsNullOrEmpty(_startupOverridesErr))
                AppendLog("[警告] rule-overrides.json 读取失败（已备份并回退默认）：" + _startupOverridesErr);
            AppendLog(string.Format("就绪 (v{0}) · Stitch 4 工作台 (Sage Slate Studio) · sing-box 1.14/1.15+ & Mihomo 1.19+ 共享同一份分流 IR。", GetAppVersion()));
        }

        private void OnMainPreviewKeyDown(object sender, KeyEventArgs e)
        {
            var mods = Keyboard.Modifiers;
            if ((mods == ModifierKeys.None && e.Key == Key.F5) || (mods == ModifierKeys.Control && e.Key == Key.G))
            {
                e.Handled = true;
                SwitchPage(3);
                ExecuteGenerate(true);
                return;
            }
            if (mods == ModifierKeys.Control)
            {
                if (e.Key == Key.D1) { SwitchPage(0); e.Handled = true; }
                else if (e.Key == Key.D2) { SwitchPage(1); e.Handled = true; }
                else if (e.Key == Key.D3) { SwitchPage(2); e.Handled = true; }
                else if (e.Key == Key.D4 || e.Key == Key.D5) { SwitchPage(3); e.Handled = true; }
                else if (e.Key == Key.F && _currentPageIndex == 0) { _nodesTab.FocusSearchBox(); e.Handled = true; }
            }
        }

        private void BuildUi()
        {
            // 1. 初始化 4 大工作台视图（Nodes / RuleIR Workbench / Runtime Env / Release Room）
            _nodesTab = new NodesTab(
                this, _nodes, _appDir, AppendLog, SaveNodesSilent, SaveSettingsSilent,
                () => _routingTab != null && _routingTab.AutoStripDummy,
                () => _isClosing,
                v => _isModalOpen = v,
                () => _isModalOpen);

            _routingTab = new RoutingTab(
                () =>
                {
                    if (_blueprintTab != null) _blueprintTab.RefreshBlueprint();
                    if (_nodesTab != null) _nodesTab.RefreshGroupPreview();
                },
                ApplyPresetFromUi,
                () =>
                {
                    if (_outputTab != null) _outputTab.UpdateOutputPreview();
                });

            _networkTab = new NetworkTab(
                () =>
                {
                    if (_currentPageIndex == 1 && _blueprintTab != null) _blueprintTab.RefreshBlueprint();
                },
                () =>
                {
                    if (_routingTab != null) _routingTab.MarkCustom();
                    if (_blueprintTab != null) _blueprintTab.SyncPresetPills();
                });

            _outputTab = new OutputTab(
                _appDir,
                ExecuteGenerate,
                OpenQrShareDialog,
                OpenOutputDirectory,
                () => _routingTab != null ? _routingTab.CurrentRoutingMode : RoutingMode.WhitelistProxy,
                () =>
                {
                    if (_routingTab != null) _routingTab.MarkCustom();
                    if (_blueprintTab != null)
                    {
                        _blueprintTab.SyncPresetPills();
                        if (_currentPageIndex == 1) _blueprintTab.RefreshBlueprint();
                    }
                });

            _blueprintTab = new BlueprintTab(
                this,
                CollectOptionsWithOverrides,
                () => _outputTab.SingBoxPath,
                CountEligibleNodesForTarget,
                () => _outputTab.GetSelectedOutputTargets(),
                _overrides,
                () => { _overridesDirty = true; SaveOverridesSilent(); UpdateRuleNavBadge(); },
                () => _isClosing,
                v => _isModalOpen = v,
                _appDir,
                _routingTab,
                ApplyPresetFromUi);

            // 双向同步钩子：节点池清洗开关 <-> 规则台模块，环境舱 FakeIP <-> 规则台 FakeIP
            _nodesTab.SetWorkbenchHooks(
                CollectOptionsWithOverrides,
                (strip, fold) => _routingTab.SetHygieneToggles(strip, fold));
            _routingTab.SetSyncCallbacks(
                (strip, fold) => _nodesTab.SyncHygieneToggles(strip, fold),
                fakeIp => _networkTab.SyncFakeIp(fakeIp),
                () => { if (_blueprintTab != null) _blueprintTab.SyncPresetPills(); });
            _networkTab.SetFakeIpCallback(fakeIp => _routingTab.SetFakeIp(fakeIp));

            // 2. Stitch 4 工作台外壳：左固定导航轨 212px，右 54px 顶部状态栏 + 弹性画布
            var shellGrid = new Grid();
            shellGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(222) });
            shellGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var sidebar = new Border
            {
                Background = UiTheme.BgSidebar,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(0, 0, 1, 0),
                Padding = new Thickness(14, 16, 14, 14)
            };
            var sideGrid = new Grid();
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // brand
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // 4 nav items
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // pipeline progress
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // theme switcher
            sideGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // kernel tag & status

            // Brand mark (32x32 rounded primary badge + title)
            var brandRow = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(2, 0, 2, 18) };
            brandRow.Children.Add(new Border
            {
                Width = 32,
                Height = 32,
                CornerRadius = new CornerRadius(8),
                Background = UiTheme.Accent,
                Margin = new Thickness(0, 0, 10, 0),
                Child = new System.Windows.Shapes.Path
                {
                    Data = Geometry.Parse("M 8,2 L 14,5.5 L 14,12.5 L 8,16 L 2,12.5 L 2,5.5 Z M 8,6 L 11,7.8 L 8,9.6 L 5,7.8 Z"),
                    Stroke = UiTheme.AccentFg,
                    StrokeThickness = 1.4,
                    Fill = Brushes.Transparent,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center,
                    Width = 16,
                    Height = 18,
                    Stretch = Stretch.Uniform
                }
            });
            var brandText = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            brandText.Children.Add(new TextBlock
            {
                Text = "SingBoxGenerator",
                FontSize = 13,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary
            });
            brandText.Children.Add(new TextBlock
            {
                Text = string.Format("双核配置编译器 · v{0}", GetAppVersion()),
                FontSize = 10.5,
                Foreground = UiTheme.TextMuted,
                Margin = new Thickness(0, 1, 0, 0)
            });
            brandRow.Children.Add(brandText);
            Grid.SetRow(brandRow, 0);
            sideGrid.Children.Add(brandRow);

            // 4-Workspace Navigation Rail
            var navPanel = new StackPanel();
            navPanel.Children.Add(CreateNavItem(0, "节点池", "M 8,2 A 2,2 0 1 0 8,6 A 2,2 0 1 0 8,2 M 2,12 A 2,2 0 1 0 2,16 A 2,2 0 1 0 2,12 M 14,12 A 2,2 0 1 0 14,16 A 2,2 0 1 0 14,12 M 8,6 L 8,9 M 8,9 L 3.5,12.5 M 8,9 L 12.5,12.5", true, false));
            navPanel.Children.Add(CreateNavItem(1, "规则台", "M 2,4 L 7,4 M 2,9 L 14,9 M 2,14 L 10,14 M 10,2 L 10,6 L 14,4 Z", false, true));
            navPanel.Children.Add(CreateNavItem(2, "环境舱", "M 2,4 L 14,4 L 14,7.5 L 2,7.5 Z M 2,10.5 L 14,10.5 L 14,14 L 2,14 Z M 4.5,5.8 L 5.5,5.8 M 4.5,12.3 L 5.5,12.3", false, false));
            navPanel.Children.Add(CreateNavItem(3, "发行室", "M 2,14 L 6,10 M 14,2 C 10,2 6.5,4.5 5,8.5 L 7.5,11 C 11.5,9.5 14,6 14,2 Z M 9.5,5.5 A 1,1 0 1 0 9.5,7.5", false, false));
            Grid.SetRow(navPanel, 1);
            sideGrid.Children.Add(navPanel);

            // Compiler Pipeline Stage Progress (Stitch NodePool footer)
            var stageBorder = new Border
            {
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(2, 12, 2, 10)
            };
            var stageStack = new StackPanel();
            stageStack.Children.Add(new TextBlock
            {
                Text = "编译管线阶段",
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextMuted,
                Margin = new Thickness(0, 0, 0, 6)
            });
            var segGrid = new Grid { Margin = new Thickness(0, 0, 0, 5) };
            for (int i = 0; i < 4; i++)
            {
                if (i > 0) segGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
                segGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                var seg = new Border { Height = 5, CornerRadius = new CornerRadius(2.5), Background = UiTheme.BorderLight };
                Grid.SetColumn(seg, i * 2);
                segGrid.Children.Add(seg);
                _pipelineSegments.Add(seg);
            }
            stageStack.Children.Add(segGrid);
            _lblPipelineStage = new TextBlock
            {
                Text = "1 / 4 导入与清洗",
                FontSize = 11,
                Foreground = UiTheme.TextSecondary
            };
            stageStack.Children.Add(_lblPipelineStage);
            stageBorder.Child = stageStack;
            Grid.SetRow(stageBorder, 2);
            sideGrid.Children.Add(stageBorder);

            // Theme Switcher Panel
            var themePanel = BuildThemeSwitcher();
            Grid.SetRow(themePanel, 3);
            sideGrid.Children.Add(themePanel);

            // Dual-Kernel Badge & Status
            var footerStack = new StackPanel { Margin = new Thickness(0, 8, 0, 0) };
            footerStack.Children.Add(new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(6, 5, 6, 5),
                Margin = new Thickness(0, 0, 0, 8),
                Child = new TextBlock
                {
                    Text = "sing-box 1.15+ · Mihomo 1.19+",
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 9,
                    Foreground = UiTheme.TextSecondary,
                    HorizontalAlignment = HorizontalAlignment.Center
                }
            });

            var statusRow = new DockPanel();
            var statusDot = new Border
            {
                Width = 6,
                Height = 6,
                CornerRadius = new CornerRadius(3),
                Background = UiTheme.StatusGreenDot,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(2, 0, 6, 0)
            };
            DockPanel.SetDock(statusDot, Dock.Left);
            statusRow.Children.Add(statusDot);

            _lblStatus = new TextBlock
            {
                Text = "就绪",
                ToolTip = "就绪",
                FontFamily = UiTheme.MonoFont,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 10.5,
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            statusRow.Children.Add(_lblStatus);
            footerStack.Children.Add(statusRow);
            Grid.SetRow(footerStack, 4);
            sideGrid.Children.Add(footerStack);

            sidebar.Child = sideGrid;
            Grid.SetColumn(sidebar, 0);
            shellGrid.Children.Add(sidebar);

            // 3. 右侧主区：54px 顶部共享状态栏 + 弹性工作区画布
            var contentGrid = new Grid { Background = UiTheme.BgWindow };
            contentGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(54) });
            contentGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var headerBorder = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(22, 0, 22, 0)
            };
            var headerDock = new DockPanel();

            var topActions = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            topActions.Children.Add(new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(10, 4, 10, 4),
                Margin = new Thickness(0, 0, 10, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = "● sing-box 1.15+ / Mihomo 1.19+",
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 10.5,
                    Foreground = UiTheme.TextSecondary
                }
            });

            _btnQuickQr = UiTheme.CreateSecondaryButton("扫码同步");
            _btnQuickQr.Padding = new Thickness(10, 5, 10, 5);
            _btnQuickQr.FontSize = 12;
            _btnQuickQr.Margin = new Thickness(0, 0, 8, 0);
            _btnQuickQr.Click += (s, e) => OpenQrShareDialog();
            topActions.Children.Add(_btnQuickQr);

            _btnQuickGen = UiTheme.CreatePrimaryButton("校验并编译");
            _btnQuickGen.Padding = new Thickness(14, 5, 14, 5);
            _btnQuickGen.FontSize = 12;
            _btnQuickGen.Click += (s, e) =>
            {
                SwitchPage(3);
                ExecuteGenerate(true);
            };
            topActions.Children.Add(_btnQuickGen);
            DockPanel.SetDock(topActions, Dock.Right);
            headerDock.Children.Add(topActions);

            var titleStack = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _lblPageTitle = new TextBlock
            {
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            };
            _lblPageSubtitle = new TextBlock
            {
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(12, 1, 0, 0),
                TextTrimming = TextTrimming.CharacterEllipsis
            };
            titleStack.Children.Add(_lblPageTitle);
            titleStack.Children.Add(_lblPageSubtitle);
            headerDock.Children.Add(titleStack);
            headerBorder.Child = headerDock;
            Grid.SetRow(headerBorder, 0);
            contentGrid.Children.Add(headerBorder);

            _pageHost = new Border
            {
                Margin = new Thickness(18, 16, 18, 16)
            };
            Grid.SetRow(_pageHost, 1);
            contentGrid.Children.Add(_pageHost);

            Grid.SetColumn(contentGrid, 1);
            shellGrid.Children.Add(contentGrid);

            Content = shellGrid;
            UpdateThemeSwatchHighlight();
            SwitchPage(0);
            UpdateNodeNavBadge();
            UpdateRuleNavBadge();
        }

        private Border BuildThemeSwitcher()
        {
            var border = new Border
            {
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(0, 1, 0, 0),
                Padding = new Thickness(16, 12, 16, 12)
            };
            var stack = new StackPanel();

            var head = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            _lblThemeName = new TextBlock
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 10,
                Foreground = UiTheme.Accent,
                FontWeight = FontWeights.Bold,
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(_lblThemeName, Dock.Right);
            head.Children.Add(_lblThemeName);
            head.Children.Add(new TextBlock
            {
                Text = "THEME / 配色",
                FontFamily = UiTheme.MonoFont,
                FontSize = 9.5,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            });
            stack.Children.Add(head);

            var swatchGrid = new Grid();
            for (int i = 0; i < UiTheme.Themes.Length; i++)
            {
                if (i > 0) swatchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
                swatchGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            }

            for (int i = 0; i < UiTheme.Themes.Length; i++)
            {
                var info = UiTheme.Themes[i];
                var canvasBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(info.CanvasHex));
                var accentBrush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(info.AccentHex));

                var tile = new Grid();
                tile.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
                tile.RowDefinitions.Add(new RowDefinition { Height = new GridLength(7) });
                var topRect = new Border { Background = canvasBrush };
                var botRect = new Border { Background = accentBrush };
                Grid.SetRow(topRect, 0);
                Grid.SetRow(botRect, 1);
                tile.Children.Add(topRect);
                tile.Children.Add(botRect);

                var frame = new Border
                {
                    Height = 24,
                    BorderBrush = UiTheme.BorderInput,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(1),
                    Child = tile
                };

                var capturedKind = info.Kind;
                var btn = new Button
                {
                    Content = frame,
                    Background = Brushes.Transparent,
                    BorderThickness = new Thickness(0),
                    Padding = new Thickness(0),
                    HorizontalContentAlignment = HorizontalAlignment.Stretch,
                    VerticalContentAlignment = VerticalAlignment.Stretch,
                    ToolTip = string.Format("{0} {1} · {2}", info.Code, info.Name, info.EnName),
                    Cursor = Cursors.Hand
                };
                btn.Click += (s, e) => SelectTheme(capturedKind);

                Grid.SetColumn(btn, i * 2);
                swatchGrid.Children.Add(btn);
                _themeSwatches.Add(new ThemeSwatchRefs { Kind = info.Kind, Button = btn, Frame = frame });
            }

            stack.Children.Add(swatchGrid);
            border.Child = stack;
            return border;
        }

        private void SelectTheme(SwissThemeKind kind)
        {
            UiTheme.ApplyTheme(kind);
            UpdateThemeSwatchHighlight();
            SwitchPage(_currentPageIndex);
            UpdateNodeNavBadge();
            UpdateRuleNavBadge();
            if (_blueprintTab != null) _blueprintTab.SyncPresetPills();
            SaveSettingsSilent();
            var info = UiTheme.GetThemeInfo(kind);
            AppendLog(string.Format("已切换主题：{0} {1} ({2})", info.Code, info.Name, info.EnName));
        }

        private void UpdateThemeSwatchHighlight()
        {
            var info = UiTheme.GetThemeInfo(UiTheme.CurrentTheme);
            if (_lblThemeName != null) _lblThemeName.Text = info.Name;
            for (int i = 0; i < _themeSwatches.Count; i++)
            {
                var sw = _themeSwatches[i];
                bool active = (sw.Kind == UiTheme.CurrentTheme);
                sw.Frame.BorderBrush = active ? UiTheme.Accent : UiTheme.BorderInput;
                sw.Frame.BorderThickness = new Thickness(active ? 2 : 1);
            }
        }

        private Button CreateNavItem(int index, string title, string pathData, bool hasNodeBadge, bool hasRuleBadge)
        {
            var grid = new Grid { HorizontalAlignment = HorizontalAlignment.Stretch };
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(28) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var icon = new System.Windows.Shapes.Path
            {
                Data = Geometry.Parse(pathData),
                Stroke = UiTheme.TextSecondary,
                StrokeThickness = 1.5,
                Fill = Brushes.Transparent,
                Width = 15,
                Height = 15,
                Stretch = Stretch.Uniform,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center
            };
            Grid.SetColumn(icon, 0);
            grid.Children.Add(icon);

            var titleTb = new TextBlock
            {
                Text = title,
                FontSize = 13,
                FontWeight = FontWeights.Medium,
                Foreground = UiTheme.TextSecondary,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(6, 8, 0, 8)
            };
            Grid.SetColumn(titleTb, 1);
            grid.Children.Add(titleTb);

            if (hasNodeBadge)
            {
                _lblNodeNavBadge = new TextBlock
                {
                    Text = "0",
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.Bold,
                    Foreground = UiTheme.TextMuted
                };
                _nodeNavBadgeBorder = new Border
                {
                    Background = UiTheme.BgCard,
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(7, 1, 7, 1),
                    Margin = new Thickness(4, 0, 2, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = _lblNodeNavBadge
                };
                Grid.SetColumn(_nodeNavBadgeBorder, 2);
                grid.Children.Add(_nodeNavBadgeBorder);
            }
            else if (hasRuleBadge)
            {
                _lblRuleNavBadge = new TextBlock
                {
                    Text = "0",
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 10.5,
                    FontWeight = FontWeights.Bold,
                    Foreground = UiTheme.AmberText
                };
                _ruleNavBadgeBorder = new Border
                {
                    Background = UiTheme.AmberSoftBg,
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(7, 1, 7, 1),
                    Margin = new Thickness(4, 0, 2, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Visibility = Visibility.Collapsed,
                    Child = _lblRuleNavBadge
                };
                Grid.SetColumn(_ruleNavBadgeBorder, 2);
                grid.Children.Add(_ruleNavBadgeBorder);
            }

            var btn = new Button
            {
                Content = grid,
                Background = Brushes.Transparent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(10, 2, 10, 2),
                Margin = new Thickness(0, 0, 0, 4),
                HorizontalContentAlignment = HorizontalAlignment.Stretch,
                VerticalContentAlignment = VerticalAlignment.Stretch,
                Cursor = Cursors.Hand
            };
            int capturedIndex = index;
            btn.Click += (s, e) => SwitchPage(capturedIndex);

            _navItems.Add(new NavItemRefs
            {
                Button = btn,
                Icon = icon,
                Title = titleTb
            });
            return btn;
        }

        private void SwitchPage(int index)
        {
            if (index >= 4) index = 3;
            if (index < 0 || index > 3) return;
            _currentPageIndex = index;

            for (int i = 0; i < _navItems.Count; i++)
            {
                var item = _navItems[i];
                bool active = (i == index);
                item.Button.Background = active ? UiTheme.Accent : Brushes.Transparent;
                item.Icon.Stroke = active ? UiTheme.AccentFg : UiTheme.TextSecondary;
                item.Title.Foreground = active ? UiTheme.AccentFg : UiTheme.TextSecondary;
                item.Title.FontWeight = active ? FontWeights.SemiBold : FontWeights.Medium;
            }

            for (int i = 0; i < _pipelineSegments.Count; i++)
                _pipelineSegments[i].Background = i <= index ? UiTheme.Accent : UiTheme.BorderLight;

            if (_outputTab != null) _outputTab.SetPageActive(index == 3);

            switch (index)
            {
                case 0:
                    _lblPageTitle.Text = "节点池";
                    _lblPageSubtitle.Text = "多协议节点导入、自动清洗与策略组合成预览";
                    if (_lblPipelineStage != null) _lblPipelineStage.Text = "1 / 4 导入与清洗";
                    _nodesTab.RefreshGroupPreview();
                    _pageHost.Child = _nodesTab.RootView;
                    break;
                case 1:
                    _lblPageTitle.Text = "规则台";
                    _lblPageSubtitle.Text = "5 层 RuleIR 编排、业务模块开关与实时三段路由模拟";
                    if (_lblPipelineStage != null) _lblPipelineStage.Text = "2 / 4 策略与模拟";
                    _pageHost.Child = _blueprintTab.RootView;
                    _blueprintTab.RefreshBlueprint();
                    _blueprintTab.SyncPresetPills();
                    break;
                case 2:
                    _lblPageTitle.Text = "环境舱";
                    _lblPageSubtitle.Text = "DNS 引擎、IPv6 / FakeIP 协议栈、网络共存与外部控制面板";
                    if (_lblPipelineStage != null) _lblPipelineStage.Text = "3 / 4 运行时环境";
                    _pageHost.Child = _networkTab.RootView;
                    break;
                case 3:
                    _lblPageTitle.Text = "发行室";
                    _lblPageSubtitle.Text = "多平台编译矩阵、内核预检日志、QRS 动态喷泉码与局域网共享";
                    if (_lblPipelineStage != null) _lblPipelineStage.Text = "4 / 4 编译与交付";
                    _outputTab.UpdateOutputPreview();
                    _outputTab.RefreshSyncFiles(_lastGeneratedFiles);
                    _pageHost.Child = _outputTab.RootView;
                    break;
            }
            UpdateNodeNavBadge();
            UpdateRuleNavBadge();
        }

        private void UpdateRuleNavBadge()
        {
            if (_lblRuleNavBadge == null || _ruleNavBadgeBorder == null || _overrides == null) return;
            int count = _overrides.RuleOverrides.Count + _overrides.CustomRules.Count;
            if (count <= 0)
            {
                _ruleNavBadgeBorder.Visibility = Visibility.Collapsed;
                return;
            }
            _ruleNavBadgeBorder.Visibility = Visibility.Visible;
            _lblRuleNavBadge.Text = count.ToString();
            bool active = (_currentPageIndex == 1);
            _ruleNavBadgeBorder.Background = active ? UiTheme.BgCard : UiTheme.AmberSoftBg;
            _lblRuleNavBadge.Foreground = active ? UiTheme.Accent : UiTheme.AmberText;
        }

        private int CountEligibleNodesForTarget(PlatformTarget plat, bool isMihomo, GeneratorOptions opts)
        {
            int count = 0;
            foreach (var n in _nodes)
            {
                if (!n.Selected || n.Raw == null) continue;
                if (opts != null && opts.StripTemplateNodes)
                {
                    string reason;
                    if (NodeParser.IsTemplateOrDummyNode(n, out reason)) continue;
                }
                if (isMihomo)
                {
                    if (MihomoProxyConverter.ConvertSingle(n) != null) count++;
                }
                else
                {
                    if (SingBoxCompiler.IsSupportedNodeForPlatform(n, plat, opts)) count++;
                }
            }
            return count;
        }

        private void UpdateNodeNavBadge()
        {
            if (_lblNodeNavBadge == null || _nodeNavBadgeBorder == null) return;
            int total = _nodes.Count;
            int sel = _nodes.Count(n => n.Selected);
            _lblNodeNavBadge.Text = total == 0 ? "0" : (sel == total ? total.ToString() : string.Format("{0}/{1}", sel, total));
            bool active = (_currentPageIndex == 0);
            _nodeNavBadgeBorder.Background = active ? UiTheme.BgCard : UiTheme.BgSoft;
            _nodeNavBadgeBorder.BorderBrush = active ? UiTheme.Accent : UiTheme.BorderLight;
            _lblNodeNavBadge.Foreground = active ? UiTheme.Accent : UiTheme.TextMuted;
        }

    }

    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length > 0 && args[0] == "--self-test")
                return SelfTest.Run();

            try
            {
                var app = new Application();
                UiTheme.ApplyGlobalTheme(app);
                app.Run(new MainWindow());
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "启动失败：\r\n" + ex.Message + "\r\n\r\n" + ex.ToString(),
                    "Sing-box Studio 启动错误",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return 1;
            }
        }
    }
}
