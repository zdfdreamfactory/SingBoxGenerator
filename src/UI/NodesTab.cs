using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;

namespace SingBoxMerger
{
    /// <summary>
    /// 工作台 1 · 节点池 (Node Pool)：多协议导入与订阅源 + 自动清洗管线 + 有效节点清单 + 策略组合成预览
    /// </summary>
    internal partial class NodesTab
    {
        private readonly Window _owner;
        private readonly ObservableCollection<ParsedNode> _nodes;
        private readonly string _appDir;
        private readonly Action<string> _log;
        private readonly Action _saveNodes;
        private readonly Action _saveSettings;
        private readonly Func<bool> _getAutoStripDummy;
        private readonly Func<bool> _isClosing;
        private readonly Action<bool> _setModalOpen;
        private readonly Func<bool> _isModalOpen;

        private TextBox _txtSubUrl;
        private TextBox _pasteInput;
        private TextBox _txtSearch;
        private ListView _nodeListView;
        private TextBlock _nodeCountLabel;
        private CheckBox _chkHygieneStrip;
        private CheckBox _chkHygieneFold;
        private StackPanel _groupPreviewPanel;
        private TextBlock _lblGroupCount;
        private Button _btnFetchSub;
        private Button _btnPing;
        private bool _isFetching;
        private bool _isPinging;
        private bool _suppressHygiene;
        private string _lastSubUrl = "";

        private Func<GeneratorOptions> _getOptions;
        private Action<bool, bool> _onHygieneChanged;

        public string LastSubUrl
        {
            get
            {
                if (_txtSubUrl != null) return (_txtSubUrl.Text ?? "").Trim();
                return _lastSubUrl ?? "";
            }
            set
            {
                _lastSubUrl = value ?? "";
                if (_txtSubUrl != null && _txtSubUrl.Text != _lastSubUrl)
                    _txtSubUrl.Text = _lastSubUrl;
            }
        }
        public UIElement RootView { get; private set; }

        public NodesTab(
            Window owner,
            ObservableCollection<ParsedNode> nodes,
            string appDir,
            Action<string> log,
            Action saveNodes,
            Action saveSettings,
            Func<bool> getAutoStripDummy,
            Func<bool> isClosing,
            Action<bool> setModalOpen,
            Func<bool> isModalOpen)
        {
            _owner = owner;
            _nodes = nodes;
            _appDir = appDir;
            _log = log;
            _saveNodes = saveNodes;
            _saveSettings = saveSettings;
            _getAutoStripDummy = getAutoStripDummy;
            _isClosing = isClosing;
            _setModalOpen = setModalOpen;
            _isModalOpen = isModalOpen;
            RootView = BuildView();
        }

        public void SetWorkbenchHooks(Func<GeneratorOptions> getOptions, Action<bool, bool> onHygieneChanged)
        {
            _getOptions = getOptions;
            _onHygieneChanged = onHygieneChanged;
            RefreshGroupPreview();
        }

        public void SyncHygieneToggles(bool stripDummy, bool autoFold)
        {
            if (_chkHygieneStrip == null || _chkHygieneFold == null) return;
            _suppressHygiene = true;
            try
            {
                _chkHygieneStrip.IsChecked = stripDummy;
                _chkHygieneFold.IsChecked = autoFold;
            }
            finally
            {
                _suppressHygiene = false;
            }
            RefreshGroupPreview();
        }

        private UIElement BuildView()
        {
            var root = new Grid();
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(14) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // ==================== 顶行：多协议导入与订阅源 (1.45*) + 自动清洗管线 (1*) ====================
            var topRow = new Grid();
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.45, GridUnitType.Star) });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            topRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // 左卡：多协议导入与订阅源
            var importCard = UiTheme.CreateCard(14);
            var importStack = new StackPanel();
            _nodeCountLabel = new TextBlock
            {
                Text = "已启用 0 / 0 节点",
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Foreground = UiTheme.Accent,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            var nodeBadge = new Border
            {
                Background = UiTheme.AccentSoftBg,
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(9, 2, 9, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _nodeCountLabel
            };
            importStack.Children.Add(UiTheme.CreateSectionHeader(null, "多协议导入与订阅源", "IMPORT", nodeBadge));

            // 订阅 URL 行
            var subGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            subGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            subGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            subGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            subGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            subGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtSubUrl = new TextBox
            {
                Padding = new Thickness(9, 5, 9, 5),
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                ToolTip = "输入 HTTP/HTTPS 订阅地址（支持 Base64 / 分享链接 / JSON / Clash YAML），点击右侧「刷新订阅」直接拉取"
            };
            _txtSubUrl.LostFocus += (s, e) => { _lastSubUrl = (_txtSubUrl.Text ?? "").Trim(); _saveSettings(); };
            _txtSubUrl.KeyDown += (s, e) => { if (e.Key == Key.Enter) { e.Handled = true; FetchSubscriptionInteractive(); } };
            Grid.SetColumn(_txtSubUrl, 0);
            subGrid.Children.Add(_txtSubUrl);

            _btnFetchSub = UiTheme.CreateSecondaryButton("刷新订阅");
            _btnFetchSub.Padding = new Thickness(11, 5, 11, 5);
            _btnFetchSub.ToolTip = "拉取订阅链接；若上方输入框为空则弹窗输入";
            _btnFetchSub.Click += (s, e) => FetchSubscriptionInteractive();
            Grid.SetColumn(_btnFetchSub, 2);
            subGrid.Children.Add(_btnFetchSub);

            var btnAddManual = UiTheme.CreatePrimaryButton("+ 手动添加");
            btnAddManual.Padding = new Thickness(12, 5, 12, 5);
            btnAddManual.Click += (s, e) => OpenAddNodeDialog();
            Grid.SetColumn(btnAddManual, 4);
            subGrid.Children.Add(btnAddManual);
            importStack.Children.Add(subGrid);

            // 快捷文本粘贴区 + 操作按钮
            var pasteGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            pasteGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pasteGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            pasteGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _pasteInput = new TextBox
            {
                AcceptsReturn = true,
                Height = 52,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(8, 5, 8, 5),
                BorderBrush = UiTheme.BorderLight,
                Background = UiTheme.BgSoft,
                ToolTip = "快捷导入：粘贴分享链接 (vless/anytls/hy2/trojan/ss/vmess/tuic/wg 等)、Base64 订阅、Clash YAML 或节点 JSON（Ctrl+Enter 立即解析）"
            };
            _pasteInput.KeyDown += (s, e) =>
            {
                if (e.Key == Key.Enter && (Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
                {
                    e.Handled = true;
                    ParseFromTextBox();
                }
            };
            Grid.SetColumn(_pasteInput, 0);
            pasteGrid.Children.Add(_pasteInput);

            var pasteBtns = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            var btnParseBox = UiTheme.CreateSecondaryButton("解析文本");
            btnParseBox.Padding = new Thickness(10, 4, 10, 4);
            btnParseBox.Margin = new Thickness(0, 0, 0, 4);
            btnParseBox.Click += (s, e) => ParseFromTextBox();

            var subBtnRow = new StackPanel { Orientation = Orientation.Horizontal };
            var btnPaste = UiTheme.CreateSecondaryButton("剪贴板");
            btnPaste.Padding = new Thickness(8, 3, 8, 3);
            btnPaste.FontSize = 11.5;
            btnPaste.Margin = new Thickness(0, 0, 4, 0);
            btnPaste.Click += (s, e) => PasteAndParseClipboard();
            var btnImportFile = UiTheme.CreateSecondaryButton("文件");
            btnImportFile.Padding = new Thickness(8, 3, 8, 3);
            btnImportFile.FontSize = 11.5;
            btnImportFile.Click += (s, e) => BrowseNodeFiles();
            subBtnRow.Children.Add(btnPaste);
            subBtnRow.Children.Add(btnImportFile);
            pasteBtns.Children.Add(btnParseBox);
            pasteBtns.Children.Add(subBtnRow);
            Grid.SetColumn(pasteBtns, 2);
            pasteGrid.Children.Add(pasteBtns);
            importStack.Children.Add(pasteGrid);

            // 支持协议标签条
            var protoStrip = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            protoStrip.Children.Add(new TextBlock
            {
                Text = "支持协议：",
                Foreground = UiTheme.TextMuted,
                FontSize = 11,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 4, 2)
            });
            string[] protos = new[] { "VLESS Reality", "Hysteria2", "Trojan", "SS2022", "AnyTLS", "WireGuard" };
            for (int i = 0; i < protos.Length; i++)
            {
                protoStrip.Children.Add(new Border
                {
                    Background = UiTheme.BgSoft,
                    BorderBrush = UiTheme.BorderLight,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(5),
                    Padding = new Thickness(6, 1, 6, 1),
                    Margin = new Thickness(0, 0, 5, 2),
                    Child = new TextBlock
                    {
                        Text = protos[i],
                        FontFamily = UiTheme.MonoFont,
                        FontSize = 10.5,
                        Foreground = UiTheme.TextSecondary
                    }
                });
            }
            importStack.Children.Add(protoStrip);
            importCard.Child = importStack;
            Grid.SetColumn(importCard, 0);
            topRow.Children.Add(importCard);

            // 右卡：自动清洗管线（2 个 Stitch toggle-description 卡片）
            var hygieneCard = UiTheme.CreateCard(14);
            var hygieneStack = new StackPanel();
            hygieneStack.Children.Add(UiTheme.CreateSectionHeader(null, "自动清洗管线", "HYGIENE"));

            hygieneStack.Children.Add(BuildHygieneSwitchRow(
                "过滤无效 / 占位节点",
                "自动移除到期提醒、剩余流量公告与示例假节点",
                true,
                out _chkHygieneStrip));
            hygieneStack.Children.Add(BuildHygieneSwitchRow(
                "单节点自动折叠",
                "仅 1 个有效节点时折叠冗余策略组与细分规则集",
                true,
                out _chkHygieneFold));

            hygieneCard.Child = hygieneStack;
            Grid.SetColumn(hygieneCard, 2);
            topRow.Children.Add(hygieneCard);

            Grid.SetRow(topRow, 0);
            root.Children.Add(topRow);

            // ==================== 底行：有效节点清单 (2.05*) + 策略组合成预览 (1*) ====================
            var bottomRow = new Grid();
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(2.05, GridUnitType.Star) });
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            bottomRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // 左卡：有效节点清单
            var listCard = UiTheme.CreateCard(14);
            var listGrid = new Grid();
            listGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            listGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            listGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var actionRight = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            _btnPing = UiTheme.CreateSecondaryButton("批量测速");
            _btnPing.Padding = new Thickness(9, 4, 9, 4);
            _btnPing.FontSize = 11.5;
            _btnPing.ToolTip = "并发测试所有节点的 TCP 握手延迟（3 秒超时），并自动按延迟排序";
            _btnPing.Margin = new Thickness(0, 0, 5, 0);
            _btnPing.Click += (s, e) => TestAllNodesLatencyAsync();

            var btnEdit = UiTheme.CreateSecondaryButton("编辑");
            btnEdit.Padding = new Thickness(8, 4, 8, 4);
            btnEdit.FontSize = 11.5;
            btnEdit.Margin = new Thickness(0, 0, 5, 0);
            btnEdit.Click += (s, e) => EditSelectedNode();

            var btnShare = UiTheme.CreateSecondaryButton("分享");
            btnShare.Padding = new Thickness(8, 4, 8, 4);
            btnShare.FontSize = 11.5;
            btnShare.ToolTip = "将选中节点（未选中时取已勾选节点）导出为分享链接 / 二维码 / Base64 订阅 / JSON";
            btnShare.Margin = new Thickness(0, 0, 5, 0);
            btnShare.Click += (s, e) => ShareSelectedNodes();

            var btnUp = UiTheme.CreateSecondaryButton("↑");
            btnUp.Padding = new Thickness(7, 4, 7, 4);
            btnUp.FontSize = 11.5;
            btnUp.ToolTip = "上移选中节点";
            btnUp.Margin = new Thickness(0, 0, 3, 0);
            btnUp.Click += (s, e) => MoveSelectedNode(-1);

            var btnDown = UiTheme.CreateSecondaryButton("↓");
            btnDown.Padding = new Thickness(7, 4, 7, 4);
            btnDown.FontSize = 11.5;
            btnDown.ToolTip = "下移选中节点";
            btnDown.Margin = new Thickness(0, 0, 5, 0);
            btnDown.Click += (s, e) => MoveSelectedNode(1);

            var btnExportNodes = UiTheme.CreateSecondaryButton("备份");
            btnExportNodes.Padding = new Thickness(8, 4, 8, 4);
            btnExportNodes.FontSize = 11.5;
            btnExportNodes.Margin = new Thickness(0, 0, 5, 0);
            btnExportNodes.Click += (s, e) => ExportNodesBackup();

            var btnDelete = UiTheme.CreateSecondaryButton("删除");
            btnDelete.Padding = new Thickness(8, 4, 8, 4);
            btnDelete.FontSize = 11.5;
            btnDelete.ToolTip = "支持 Ctrl / Shift 多选批量删除";
            btnDelete.Click += (s, e) => DeleteSelectedNodes();

            actionRight.Children.Add(_btnPing);
            actionRight.Children.Add(btnEdit);
            actionRight.Children.Add(btnShare);
            actionRight.Children.Add(btnUp);
            actionRight.Children.Add(btnDown);
            actionRight.Children.Add(btnExportNodes);
            actionRight.Children.Add(btnDelete);

            var listHeader = UiTheme.CreateSectionHeader(null, "有效节点清单", "INVENTORY", actionRight);
            Grid.SetRow(listHeader, 0);
            listGrid.Children.Add(listHeader);

            var listBar = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            var selPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };

            var btnAll = UiTheme.CreateTinyLinkButton("全选");
            btnAll.Click += (s, e) => SetAllNodesSelected(true);
            var btnNone = UiTheme.CreateTinyLinkButton("全不选");
            btnNone.Margin = new Thickness(6, 0, 0, 0);
            btnNone.Click += (s, e) => SetAllNodesSelected(false);
            var btnStrip = UiTheme.CreateTinyLinkButton("剔除假节点");
            btnStrip.Margin = new Thickness(6, 0, 0, 0);
            btnStrip.Click += (s, e) => StripTemplateNodesFromList();
            var btnDedup = UiTheme.CreateTinyLinkButton("去重");
            btnDedup.Margin = new Thickness(6, 0, 0, 0);
            btnDedup.Click += (s, e) => DeduplicateExistingNodes();
            var btnClear = UiTheme.CreateTinyLinkButton("清空");
            btnClear.Margin = new Thickness(6, 0, 0, 0);
            btnClear.Click += (s, e) => ClearAllNodes();

            selPanel.Children.Add(btnAll);
            selPanel.Children.Add(btnNone);
            selPanel.Children.Add(btnStrip);
            selPanel.Children.Add(btnDedup);
            selPanel.Children.Add(btnClear);
            DockPanel.SetDock(selPanel, Dock.Right);
            listBar.Children.Add(selPanel);

            var searchDock = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _txtSearch = new TextBox
            {
                Width = 200,
                Padding = new Thickness(7, 3, 7, 3),
                FontSize = 11.5,
                BorderBrush = UiTheme.BorderLight,
                Background = UiTheme.BgSoft,
                ToolTip = "按名称 / 协议 / 服务器关键词筛选（Ctrl+F 聚焦，Esc 清空）"
            };
            _txtSearch.TextChanged += (s, e) => ApplyNodeFilter();
            _txtSearch.KeyDown += (s, e) => { if (e.Key == Key.Escape) { _txtSearch.Clear(); e.Handled = true; } };
            searchDock.Children.Add(_txtSearch);
            listBar.Children.Add(searchDock);
            Grid.SetRow(listBar, 1);
            listGrid.Children.Add(listBar);

            _nodeListView = new ListView
            {
                ItemsSource = _nodes,
                SelectionMode = SelectionMode.Extended,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1)
            };
            _nodeListView.MouseDoubleClick += OnNodeListDoubleClick;
            _nodeListView.KeyDown += (s, e) =>
            {
                if (e.Key == Key.Delete) DeleteSelectedNodes();
                else if (e.Key == Key.Enter) EditSelectedNode();
            };

            var ctxMenu = new ContextMenu();
            var miShare = new MenuItem { Header = "分享节点 (链接 / 二维码)..." };
            miShare.Click += (s, e) => ShareSelectedNodes();
            var miCopyUri = new MenuItem { Header = "复制分享链接" };
            miCopyUri.Click += (s, e) => CopySelectedNodeUris();
            var miEdit = new MenuItem { Header = "编辑节点", InputGestureText = "Enter" };
            miEdit.Click += (s, e) => EditSelectedNode();
            var miDelete = new MenuItem { Header = "删除选中节点", InputGestureText = "Del", Foreground = UiTheme.RedText };
            miDelete.Click += (s, e) => DeleteSelectedNodes();
            ctxMenu.Items.Add(miShare);
            ctxMenu.Items.Add(miCopyUri);
            ctxMenu.Items.Add(new Separator());
            ctxMenu.Items.Add(miEdit);
            ctxMenu.Items.Add(miDelete);
            _nodeListView.ContextMenu = ctxMenu;

            var gv = new GridView();
            var chkFactory = new FrameworkElementFactory(typeof(CheckBox));
            chkFactory.SetBinding(CheckBox.IsCheckedProperty, new Binding("Selected") { Mode = BindingMode.TwoWay });
            chkFactory.AddHandler(CheckBox.ClickEvent, new RoutedEventHandler((s, e) =>
            {
                UpdateNodeCount();
                RefreshGroupPreview();
                _saveNodes();
            }));
            gv.Columns.Add(new GridViewColumn
            {
                Header = "选",
                Width = 34,
                CellTemplate = new DataTemplate { VisualTree = chkFactory }
            });
            gv.Columns.Add(new GridViewColumn { Header = "节点名称 (Tag)", Width = 172, DisplayMemberBinding = new Binding("Tag") });
            gv.Columns.Add(new GridViewColumn { Header = "协议", Width = 84, DisplayMemberBinding = new Binding("Type") });
            gv.Columns.Add(new GridViewColumn { Header = "服务器", Width = 176, DisplayMemberBinding = new Binding("Server") });
            gv.Columns.Add(new GridViewColumn { Header = "延迟", Width = 62, DisplayMemberBinding = new Binding("Latency") });
            gv.Columns.Add(new GridViewColumn { Header = "来源", Width = 78, DisplayMemberBinding = new Binding("Source") });

            _nodeListView.View = gv;
            Grid.SetRow(_nodeListView, 2);
            listGrid.Children.Add(_nodeListView);
            listCard.Child = listGrid;
            Grid.SetColumn(listCard, 0);
            bottomRow.Children.Add(listCard);

            // 右卡：策略组合成预览
            var grpCard = UiTheme.CreateCard(14);
            var grpGrid = new Grid();
            grpGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grpGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _lblGroupCount = new TextBlock
            {
                Text = "0 个出站组",
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Foreground = UiTheme.TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            var grpHeader = UiTheme.CreateSectionHeader(null, "策略组合成预览", "GROUPS", _lblGroupCount);
            Grid.SetRow(grpHeader, 0);
            grpGrid.Children.Add(grpHeader);

            var grpScroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            _groupPreviewPanel = new StackPanel();
            grpScroll.Content = _groupPreviewPanel;
            Grid.SetRow(grpScroll, 1);
            grpGrid.Children.Add(grpScroll);
            grpCard.Child = grpGrid;
            Grid.SetColumn(grpCard, 2);
            bottomRow.Children.Add(grpCard);

            Grid.SetRow(bottomRow, 2);
            root.Children.Add(bottomRow);

            return root;
        }

        private Border BuildHygieneSwitchRow(string title, string subtitle, bool initial, out CheckBox checkRef)
        {
            var box = new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(11, 8, 11, 8),
                Margin = new Thickness(0, 0, 0, 8)
            };
            var dock = new DockPanel();
            var cb = new CheckBox
            {
                IsChecked = initial,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(10, 0, 0, 0)
            };
            cb.Click += (s, e) =>
            {
                if (_suppressHygiene) return;
                if (_onHygieneChanged != null)
                    _onHygieneChanged(_chkHygieneStrip.IsChecked == true, _chkHygieneFold.IsChecked == true);
                RefreshGroupPreview();
            };
            DockPanel.SetDock(cb, Dock.Right);
            dock.Children.Add(cb);

            var tx = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            tx.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary
            });
            tx.Children.Add(new TextBlock
            {
                Text = subtitle,
                FontSize = 11,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 2, 0, 0)
            });
            dock.Children.Add(tx);
            box.Child = dock;
            checkRef = cb;
            return box;
        }

        public void RefreshGroupPreview()
        {
            if (_groupPreviewPanel == null || _lblGroupCount == null) return;
            _groupPreviewPanel.Children.Clear();

            var opts = _getOptions != null ? _getOptions() : new GeneratorOptions();
            var selTags = new List<string>();
            foreach (var n in _nodes)
            {
                if (!n.Selected) continue;
                if (opts.StripTemplateNodes)
                {
                    string reason;
                    if (NodeParser.IsTemplateOrDummyNode(n, out reason)) continue;
                }
                if (!string.IsNullOrEmpty(n.Tag)) selTags.Add(n.Tag);
            }

            if (selTags.Count == 0)
            {
                _lblGroupCount.Text = "等待节点";
                _groupPreviewPanel.Children.Add(new TextBlock
                {
                    Text = "导入并勾选节点后，这里将实时展示区域分组、Clean-Auto 与单节点折叠结果。",
                    Foreground = UiTheme.TextMuted,
                    FontSize = 11.5,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(2, 8, 2, 0)
                });
                return;
            }

            var previewPipe = RulePipeline.Build(PlatformTarget.Windows, false, true, opts, false, selTags.Count);
            var plan = GroupBuilder.BuildPlan(selTags, opts, previewPipe, "Direct");

            _lblGroupCount.Text = previewPipe.SingleNodeFolded
                ? "单节点已折叠"
                : string.Format("{0} 个出站组", plan.Groups.Count);

            for (int i = 0; i < plan.Groups.Count; i++)
            {
                var g = plan.Groups[i];
                bool isClean = string.Equals(g.Tag, "Clean-Auto", StringComparison.OrdinalIgnoreCase);
                bool isSingleFold = g.Members.Count == 1;
                var row = new Border
                {
                    Background = isClean ? UiTheme.AccentSoftBg : UiTheme.BgSoft,
                    BorderBrush = isClean ? UiTheme.Accent : UiTheme.BorderLight,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(7),
                    Padding = new Thickness(10, 7, 10, 7),
                    Margin = new Thickness(0, 0, 0, 6)
                };
                var dock = new DockPanel();
                var countBadge = new Border
                {
                    Background = UiTheme.BgCard,
                    BorderBrush = UiTheme.BorderLight,
                    BorderThickness = new Thickness(1),
                    CornerRadius = new CornerRadius(9),
                    Padding = new Thickness(7, 1, 7, 1),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = string.Format("{0} 成员", g.Members.Count),
                        FontFamily = UiTheme.MonoFont,
                        FontSize = 10.5,
                        Foreground = isClean ? UiTheme.Accent : UiTheme.TextSecondary
                    }
                };
                DockPanel.SetDock(countBadge, Dock.Right);
                dock.Children.Add(countBadge);

                var left = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
                var titleRow = new StackPanel { Orientation = Orientation.Horizontal };
                titleRow.Children.Add(new TextBlock
                {
                    Text = g.Tag,
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 12,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = UiTheme.TextPrimary,
                    VerticalAlignment = VerticalAlignment.Center
                });
                titleRow.Children.Add(new Border
                {
                    Background = g.IsUrlTest ? UiTheme.GreenSoftBg : UiTheme.BgCard,
                    CornerRadius = new CornerRadius(4),
                    Padding = new Thickness(5, 0, 5, 0),
                    Margin = new Thickness(6, 0, 0, 0),
                    VerticalAlignment = VerticalAlignment.Center,
                    Child = new TextBlock
                    {
                        Text = g.IsUrlTest ? "urltest" : "select",
                        FontFamily = UiTheme.MonoFont,
                        FontSize = 10,
                        Foreground = g.IsUrlTest ? UiTheme.GreenText : UiTheme.TextMuted
                    }
                });
                left.Children.Add(titleRow);

                string sample = isSingleFold
                    ? ("直指 " + g.Members[0])
                    : ("默认：" + (g.DefaultMember ?? g.Members[0]));
                left.Children.Add(new TextBlock
                {
                    Text = sample,
                    FontSize = 11,
                    Foreground = UiTheme.TextMuted,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    Margin = new Thickness(0, 2, 8, 0)
                });
                dock.Children.Add(left);
                row.Child = dock;
                _groupPreviewPanel.Children.Add(row);
            }
        }

        public void FocusSearchBox()
        {
            if (_txtSearch != null)
            {
                _txtSearch.Focus();
                _txtSearch.SelectAll();
            }
        }

        public void UpdateNodeCount()
        {
            int sel = _nodes.Count(n => n.Selected);
            _nodeCountLabel.Text = string.Format("已启用 {0} / {1} 节点", sel, _nodes.Count);
            RefreshGroupPreview();
        }

        public void ImportNodeFiles(string[] files)
        {
            var allParsed = new List<ParsedNode>();
            var warnings = new List<string>();
            foreach (var file in files)
            {
                if (!File.Exists(file)) continue;
                try
                {
                    string content = File.ReadAllText(file, Encoding.UTF8);
                    allParsed.AddRange(NodeParser.ParseText(content, Path.GetFileName(file), warnings));
                }
                catch (Exception ex)
                {
                    warnings.Add(string.Format("读取文件失败 [{0}]：{1}", Path.GetFileName(file), ex.Message));
                }
            }

            int added, stripped, skippedDup;
            MergeParsedNodes(allParsed, warnings, out added, out stripped, out skippedDup);
            _log(string.Format("文件导入完成：新增 {0} 个节点，跳过重复 {1} 个，剔除假节点 {2} 个，当前共 {3} 个节点。",
                added, skippedDup, stripped, _nodes.Count));
            foreach (var w in warnings) _log("  [提示] " + w);
        }

    }
}
