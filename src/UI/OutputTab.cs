using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using WinForms = System.Windows.Forms;

namespace SingBoxMerger
{
    /// <summary>
    /// 工作台 4 · 发行室 (Release Room)：Stitch 双栏发布控制台
    /// 左栏：多平台编译矩阵 + 输出路径 + 内核校验与编译日志（带动态状态胶囊）
    /// 右栏：QRS 动态喷泉码二维码预览 + 局域网 HTTP 临时共享开关
    /// </summary>
    internal class OutputTab
    {
        private readonly string _appDir;
        private readonly Action<bool> _onGenerate;
        private readonly Action _onQrShare;
        private readonly Action _onOpenOutput;
        private readonly Func<RoutingMode> _getRoutingMode;
        private readonly Action _onTargetsChanged;
        private bool _suppressEvents;

        private readonly Dictionary<string, CheckBox> _targetChecks = new Dictionary<string, CheckBox>(StringComparer.OrdinalIgnoreCase);
        private TextBlock _lblOutputPreview;
        private TextBox _txtOutputDir;
        private TextBox _txtSingBoxPath;
        private Button _btnGenAndCheck;
        private Button _btnGenOnly;
        private Button _btnQrShare;
        private Border _verifyBadge;
        private TextBlock _lblVerifyBadge;
        private TextBox _txtLog;

        // Right column: inline QRS + LAN HTTP sync
        private ComboBox _cmbSyncFile;
        private Image _imgInlineQrs;
        private TextBlock _lblQrsMeta;
        private Button _btnQrsPlayPause;
        private readonly DispatcherTimer _qrsTimer;
        private List<BitmapSource> _qrsBitmaps = new List<BitmapSource>();
        private int _qrsFrameIdx;
        private int _qrsTotalBlocks;
        private int _qrsBuildSerial;
        private bool _qrsPaused;
        private bool _isPageActive;
        private readonly List<string> _syncFiles = new List<string>();

        private CheckBox _chkLanShare;
        private TextBox _txtLanUrl;
        private Button _btnCopyLanUrl;
        private LanShareServer _lanServer;

        public UIElement RootView { get; private set; }

        public string OutputDir
        {
            get { return (_txtOutputDir.Text ?? "").Trim(); }
            set { _txtOutputDir.Text = value ?? ""; }
        }

        public string SingBoxPath
        {
            get { return (_txtSingBoxPath.Text ?? "").Trim(); }
            set { _txtSingBoxPath.Text = value ?? ""; }
        }

        public bool GenWindows { get { return GetSelectedOutputTargets().Any(t => !t.IsMihomo && t.Platform == PlatformTarget.Windows); } }
        public bool GenAndroid { get { return GetSelectedOutputTargets().Any(t => !t.IsMihomo && t.Platform == PlatformTarget.Android); } }
        public bool GenIos { get { return GetSelectedOutputTargets().Any(t => !t.IsMihomo && t.Platform == PlatformTarget.iOS); } }
        public bool GenMihomo { get { return GetSelectedOutputTargets().Any(t => t.IsMihomo); } }
        public bool GenTun { get { return GetSelectedOutputTargets().Any(t => t.EnableTun); } }
        public bool GenNoTun { get { return GetSelectedOutputTargets().Any(t => !t.EnableTun); } }

        public OutputTab(
            string appDir,
            Action<bool> onGenerate,
            Action onQrShare,
            Action onOpenOutput,
            Func<RoutingMode> getRoutingMode,
            Action onTargetsChanged)
        {
            _appDir = appDir;
            _onGenerate = onGenerate;
            _onQrShare = onQrShare;
            _onOpenOutput = onOpenOutput;
            _getRoutingMode = getRoutingMode;
            _onTargetsChanged = onTargetsChanged;

            _qrsTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            _qrsTimer.Tick += OnQrsTick;

            RootView = BuildView();
            UpdateOutputPreview();
        }

        private UIElement BuildView()
        {
            var outerScroll = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled
            };

            var shell = new Grid { Margin = new Thickness(0, 0, 4, 6) };
            shell.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.42, GridUnitType.Star) });
            shell.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            shell.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // ==================== 左栏：编译矩阵 + 路径 + 校验日志 ====================
            var leftStack = new StackPanel();

            var matrixCard = BuildOutputMatrixCard();
            matrixCard.Margin = new Thickness(0, 0, 0, 14);
            leftStack.Children.Add(matrixCard);

            var logCard = BuildLogCard(outerScroll);
            leftStack.Children.Add(logCard);

            Grid.SetColumn(leftStack, 0);
            shell.Children.Add(leftStack);

            // ==================== 右栏：QRS 动态喷泉码 + 局域网 HTTP 共享 ====================
            var rightStack = new StackPanel();

            var qrsCard = BuildInlineQrsCard();
            qrsCard.Margin = new Thickness(0, 0, 0, 14);
            rightStack.Children.Add(qrsCard);

            var lanCard = BuildLanShareCard();
            rightStack.Children.Add(lanCard);

            Grid.SetColumn(rightStack, 2);
            shell.Children.Add(rightStack);

            outerScroll.Content = shell;
            return outerScroll;
        }

        private Border BuildOutputMatrixCard()
        {
            var card = UiTheme.CreateCard(14);
            var stack = new StackPanel();

            var quickPanel = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            var btnRec = CreateMiniBtn("推荐组合", () => ApplyTargetSelection(AppSettings.GetRecommendedTargets()));
            btnRec.Margin = new Thickness(0, 0, 5, 0);
            var btnMobile = CreateMiniBtn("仅手机 TUN", () => ApplyTargetSelection(new List<string> { "android-tun-balanced", "ios-tun-lite", "ios-tun-balanced" }));
            btnMobile.Margin = new Thickness(0, 0, 5, 0);
            var btnClear = CreateMiniBtn("清空", () => ApplyTargetSelection(new List<string>()));
            quickPanel.Children.Add(btnRec);
            quickPanel.Children.Add(btnMobile);
            quickPanel.Children.Add(btnClear);

            stack.Children.Add(UiTheme.CreateSectionHeader(null, "多平台编译矩阵", "PLATFORM × MODE × TIER", quickPanel));

            var rows = new StackPanel();
            rows.Children.Add(CreateMatrixRow("WINDOWS", UiTheme.TextPrimary, new[] { "win-tun-balanced", "win-notun-balanced", "win-tun-lite", "win-tun-full", "win-notun-full" }, true));
            rows.Children.Add(CreateMatrixRow("ANDROID", UiTheme.TextPrimary, new[] { "android-tun-balanced", "android-tun-lite", "android-tun-full", "android-notun-balanced" }, true));
            rows.Children.Add(CreateMatrixRow("IOS", UiTheme.TextPrimary, new[] { "ios-tun-lite", "ios-tun-balanced", "ios-tun-full" }, true));
            rows.Children.Add(CreateMatrixRow("MIHOMO", UiTheme.Accent, new[] { "mihomo-win-tun-balanced", "mihomo-win-notun-balanced", "mihomo-win-tun-full", "mihomo-android-tun-balanced", "mihomo-android-tun-lite", "mihomo-ios-tun-lite" }, false));
            stack.Children.Add(rows);

            var previewBorder = new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(10, 6, 10, 6),
                Margin = new Thickness(0, 8, 0, 12)
            };
            _lblOutputPreview = new TextBlock
            {
                FontFamily = UiTheme.MonoFont,
                Foreground = UiTheme.TextMuted,
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap
            };
            previewBorder.Child = _lblOutputPreview;
            stack.Children.Add(previewBorder);

            var pathsGrid = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            pathsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            pathsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
            pathsGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var pOut = new StackPanel();
            _txtOutputDir = AddPathRow(pOut, "配置输出目录", true, null);
            Grid.SetColumn(pOut, 0);
            pathsGrid.Children.Add(pOut);

            var pSb = new StackPanel();
            _txtSingBoxPath = AddPathRow(pSb, "sing-box.exe 路径（真校验）", false, "可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*");
            Grid.SetColumn(pSb, 2);
            pathsGrid.Children.Add(pSb);
            stack.Children.Add(pathsGrid);

            var btnRow = new WrapPanel();
            _btnGenAndCheck = UiTheme.CreatePrimaryButton("立即编译全部选中产物");
            _btnGenAndCheck.Margin = new Thickness(0, 0, 8, 2);
            _btnGenAndCheck.Click += (s, e) => _onGenerate(true);

            _btnGenOnly = UiTheme.CreateSecondaryButton("仅生成配置");
            _btnGenOnly.Margin = new Thickness(0, 0, 8, 2);
            _btnGenOnly.Click += (s, e) => _onGenerate(false);

            var btnOpenOut = UiTheme.CreateSecondaryButton("打开输出目录");
            btnOpenOut.Margin = new Thickness(0, 0, 0, 2);
            btnOpenOut.Click += (s, e) => _onOpenOutput();

            btnRow.Children.Add(_btnGenAndCheck);
            btnRow.Children.Add(_btnGenOnly);
            btnRow.Children.Add(btnOpenOut);
            stack.Children.Add(btnRow);

            card.Child = stack;
            return card;
        }

        private Border BuildLogCard(ScrollViewer outerScroll)
        {
            var logCard = new Border
            {
                Background = UiTheme.TerminalBg,
                CornerRadius = new CornerRadius(10),
                BorderBrush = UiTheme.TerminalBorder,
                BorderThickness = new Thickness(1),
                MinHeight = 210,
                MaxHeight = 360
            };
            var logGrid = new Grid();
            logGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            logGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var logHeader = new Border
            {
                Background = UiTheme.TerminalHeaderBg,
                BorderBrush = UiTheme.TerminalBorder,
                BorderThickness = new Thickness(0, 0, 0, 1),
                CornerRadius = new CornerRadius(9, 9, 0, 0),
                Padding = new Thickness(14, 8, 12, 8)
            };
            var logHeaderDock = new DockPanel();

            var rightLogBar = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _lblVerifyBadge = new TextBlock
            {
                Text = "● 待编译",
                FontFamily = UiTheme.MonoFont,
                FontSize = 10.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TerminalMuted
            };
            _verifyBadge = new Border
            {
                Background = UiTheme.TerminalBorder,
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(8, 2, 8, 2),
                Margin = new Thickness(0, 0, 8, 0),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _lblVerifyBadge
            };
            rightLogBar.Children.Add(_verifyBadge);

            var btnClearLog = new Button
            {
                Content = "清空",
                Background = Brushes.Transparent,
                Foreground = UiTheme.TerminalMuted,
                BorderBrush = UiTheme.TerminalBorder,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8, 2, 8, 2),
                FontSize = 11
            };
            btnClearLog.Click += (s, e) => _txtLog.Clear();
            rightLogBar.Children.Add(btnClearLog);
            DockPanel.SetDock(rightLogBar, Dock.Right);
            logHeaderDock.Children.Add(rightLogBar);

            logHeaderDock.Children.Add(new TextBlock
            {
                Text = "内核预检与编译日志  ·  sing-box check",
                FontFamily = UiTheme.MonoFont,
                Foreground = UiTheme.TerminalFg,
                FontSize = 11.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            });
            logHeader.Child = logHeaderDock;
            Grid.SetRow(logHeader, 0);
            logGrid.Children.Add(logHeader);

            _txtLog = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                VerticalContentAlignment = VerticalAlignment.Top,
                Background = Brushes.Transparent,
                Foreground = UiTheme.TerminalFg,
                SelectionBrush = UiTheme.TerminalFg,
                SelectionOpacity = 0.28,
                CaretBrush = UiTheme.TerminalFg,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(14, 10, 14, 10),
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto
            };
            _txtLog.PreviewMouseWheel += (s, e) =>
            {
                var innerSv = FindVisualChild<ScrollViewer>(_txtLog);
                bool forward = innerSv == null ||
                               innerSv.ScrollableHeight <= 0 ||
                               (e.Delta > 0 && innerSv.VerticalOffset <= 0) ||
                               (e.Delta < 0 && innerSv.VerticalOffset >= innerSv.ScrollableHeight);
                if (forward)
                {
                    e.Handled = true;
                    outerScroll.ScrollToVerticalOffset(outerScroll.VerticalOffset - e.Delta);
                }
            };
            Grid.SetRow(_txtLog, 1);
            logGrid.Children.Add(_txtLog);
            logCard.Child = logGrid;
            return logCard;
        }

        private Border BuildInlineQrsCard()
        {
            var card = UiTheme.CreateCard(14);
            var stack = new StackPanel();
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "QRS 动态喷泉码二维码", "OFFLINE SYNC"));

            stack.Children.Add(UiTheme.CreateFieldLabel("目标产物（仅 sing-box JSON 支持离线 QRS）"));
            _cmbSyncFile = new ComboBox { Padding = new Thickness(7, 4, 7, 4), Margin = new Thickness(0, 0, 0, 10) };
            _cmbSyncFile.SelectionChanged += (s, e) =>
            {
                UpdateLanServerFile();
                RebuildInlineQrsAsync();
            };
            stack.Children.Add(_cmbSyncFile);

            var qrFrame = new Border
            {
                Background = Brushes.White,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Width = 196,
                Height = 196,
                HorizontalAlignment = HorizontalAlignment.Center,
                Padding = new Thickness(6),
                Margin = new Thickness(0, 2, 0, 8)
            };
            _imgInlineQrs = new Image
            {
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            RenderOptions.SetBitmapScalingMode(_imgInlineQrs, BitmapScalingMode.NearestNeighbor);
            qrFrame.Child = _imgInlineQrs;
            stack.Children.Add(qrFrame);

            _lblQrsMeta = new TextBlock
            {
                Text = "编译生成配置后，这里将自动播放离线 QRS 动态二维码",
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Foreground = UiTheme.TextMuted,
                TextAlignment = TextAlignment.Center,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 10)
            };
            stack.Children.Add(_lblQrsMeta);

            var btnGrid = new Grid();
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.85, GridUnitType.Star) });
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            btnGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.15, GridUnitType.Star) });

            _btnQrsPlayPause = UiTheme.CreateSecondaryButton("暂停");
            _btnQrsPlayPause.Padding = new Thickness(8, 6, 8, 6);
            _btnQrsPlayPause.Click += (s, e) =>
            {
                _qrsPaused = !_qrsPaused;
                _btnQrsPlayPause.Content = _qrsPaused ? "继续播放" : "暂停";
                SyncQrsTimerState();
            };
            Grid.SetColumn(_btnQrsPlayPause, 0);
            btnGrid.Children.Add(_btnQrsPlayPause);

            _btnQrShare = UiTheme.CreatePrimaryButton("大屏扫码 / .bpf");
            _btnQrShare.Padding = new Thickness(8, 6, 8, 6);
            _btnQrShare.Click += (s, e) => _onQrShare();
            Grid.SetColumn(_btnQrShare, 2);
            btnGrid.Children.Add(_btnQrShare);
            stack.Children.Add(btnGrid);

            card.Child = stack;
            return card;
        }

        private Border BuildLanShareCard()
        {
            var card = UiTheme.CreateCard(14);
            var stack = new StackPanel();

            var pill = UiTheme.CreateBadge("仅限局域网", UiTheme.AmberSoftBg, UiTheme.AmberText);
            stack.Children.Add(UiTheme.CreateSectionHeader(null, "局域网 HTTP 共享", "LAN SHARE", pill));

            _chkLanShare = new CheckBox
            {
                Content = "开启局域网 HTTP 临时共享（Mihomo / 手机导入用）",
                IsChecked = false,
                Margin = new Thickness(0, 0, 0, 8)
            };
            _chkLanShare.Checked += (s, e) => StartLanServer();
            _chkLanShare.Unchecked += (s, e) => StopLanServer();
            stack.Children.Add(_chkLanShare);

            var urlGrid = new Grid();
            urlGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            urlGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            urlGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtLanUrl = new TextBox
            {
                IsReadOnly = true,
                Text = "未开启（勾选上方开关启动）",
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Background = UiTheme.BgSoft,
                Foreground = UiTheme.TextMuted,
                Padding = new Thickness(8, 5, 8, 5)
            };
            Grid.SetColumn(_txtLanUrl, 0);
            urlGrid.Children.Add(_txtLanUrl);

            _btnCopyLanUrl = UiTheme.CreateSecondaryButton("复制地址");
            _btnCopyLanUrl.Padding = new Thickness(10, 5, 10, 5);
            _btnCopyLanUrl.IsEnabled = false;
            _btnCopyLanUrl.Click += (s, e) =>
            {
                if (!string.IsNullOrEmpty(_txtLanUrl.Text) && _txtLanUrl.Text.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        Clipboard.SetText(_txtLanUrl.Text);
                        AppendLog("已复制局域网分享链接：" + _txtLanUrl.Text);
                    }
                    catch { }
                }
            };
            Grid.SetColumn(_btnCopyLanUrl, 2);
            urlGrid.Children.Add(_btnCopyLanUrl);
            stack.Children.Add(urlGrid);

            card.Child = stack;
            return card;
        }

        public void SetPageActive(bool active)
        {
            _isPageActive = active;
            SyncQrsTimerState();
        }

        public void SetVerifyStatus(bool? ok, string text)
        {
            if (_lblVerifyBadge == null || _verifyBadge == null) return;
            _lblVerifyBadge.Text = text ?? "● 待编译";
            if (ok == true)
            {
                _verifyBadge.Background = UiTheme.GreenSoftBg;
                _lblVerifyBadge.Foreground = UiTheme.GreenText;
            }
            else if (ok == false)
            {
                _verifyBadge.Background = UiTheme.RedSoftBg;
                _lblVerifyBadge.Foreground = UiTheme.RedText;
            }
            else
            {
                _verifyBadge.Background = UiTheme.TerminalBorder;
                _lblVerifyBadge.Foreground = UiTheme.TerminalMuted;
            }
        }

        public void RefreshSyncFiles(List<string> files)
        {
            if (_cmbSyncFile == null) return;
            string prev = GetSelectedSyncFilePath();
            _syncFiles.Clear();
            _cmbSyncFile.Items.Clear();

            var candidates = (files != null && files.Count > 0)
                ? files.Where(File.Exists).ToList()
                : new List<string>();
            if (candidates.Count == 0 && !string.IsNullOrEmpty(OutputDir) && Directory.Exists(OutputDir))
            {
                candidates.AddRange(Directory.GetFiles(OutputDir, "*.json"));
                candidates.AddRange(Directory.GetFiles(OutputDir, "*.yaml"));
            }

            int selectIdx = 0;
            for (int i = 0; i < candidates.Count; i++)
            {
                _syncFiles.Add(candidates[i]);
                _cmbSyncFile.Items.Add(Path.GetFileName(candidates[i]));
                if (!string.IsNullOrEmpty(prev) && string.Equals(candidates[i], prev, StringComparison.OrdinalIgnoreCase))
                    selectIdx = i;
            }
            if (_syncFiles.Count > 0)
            {
                _cmbSyncFile.SelectedIndex = selectIdx;
            }
            else
            {
                _qrsBitmaps = new List<BitmapSource>();
                _imgInlineQrs.Source = null;
                _lblQrsMeta.Text = "编译生成配置后，这里将自动播放离线 QRS 动态二维码";
            }
        }

        private string GetSelectedSyncFilePath()
        {
            if (_cmbSyncFile == null || _cmbSyncFile.SelectedIndex < 0 || _cmbSyncFile.SelectedIndex >= _syncFiles.Count)
                return null;
            return _syncFiles[_cmbSyncFile.SelectedIndex];
        }

        private void RebuildInlineQrsAsync()
        {
            int serial = Interlocked.Increment(ref _qrsBuildSerial);
            _qrsTimer.Stop();
            _qrsBitmaps = new List<BitmapSource>();
            _qrsFrameIdx = 0;
            _qrsTotalBlocks = 0;

            string path = GetSelectedSyncFilePath();
            if (string.IsNullOrEmpty(path) || !File.Exists(path))
            {
                _imgInlineQrs.Source = null;
                _lblQrsMeta.Text = "等待选择已生成的产物文件";
                return;
            }

            string ext = Path.GetExtension(path);
            if (string.Equals(ext, ".yaml", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(ext, ".yml", StringComparison.OrdinalIgnoreCase))
            {
                _imgInlineQrs.Source = null;
                _lblQrsMeta.Text = "Mihomo YAML 请使用下方「局域网 HTTP 共享」扫码导入";
                return;
            }

            string profileName = Path.GetFileNameWithoutExtension(path);
            _lblQrsMeta.Text = "正在编码 QRS 动态喷泉码…";
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    string json = File.ReadAllText(path, Encoding.UTF8);
                    int blocks, compBytes;
                    var frames = QrsEncoder.EncodeProfileToQrsFrames(profileName, json, 500, out blocks, out compBytes);
                    var bitmaps = new List<BitmapSource>(frames.Count);
                    foreach (var f in frames)
                    {
                        if (Thread.VolatileRead(ref _qrsBuildSerial) != serial) return;
                        bitmaps.Add(QrCodeEncoder.RenderToBitmap(f.Content, 4, 3));
                    }
                    if (Thread.VolatileRead(ref _qrsBuildSerial) != serial) return;
                    _imgInlineQrs.Dispatcher.BeginInvoke(new Action(() =>
                    {
                        if (Thread.VolatileRead(ref _qrsBuildSerial) != serial) return;
                        _qrsBitmaps = bitmaps;
                        _qrsTotalBlocks = blocks;
                        _qrsFrameIdx = 0;
                        if (_qrsBitmaps.Count > 0)
                        {
                            _imgInlineQrs.Source = _qrsBitmaps[0];
                            _lblQrsMeta.Text = string.Format("分片 1 / {0}  ·  10 FPS  ·  500B  ·  {1} 块", _qrsBitmaps.Count, _qrsTotalBlocks);
                        }
                        SyncQrsTimerState();
                    }));
                }
                catch (Exception ex)
                {
                    string err = ex.Message;
                    _imgInlineQrs.Dispatcher.BeginInvoke(new Action(() =>
                    {
                        if (Thread.VolatileRead(ref _qrsBuildSerial) != serial) return;
                        _lblQrsMeta.Text = "QRS 编码失败：" + err;
                    }));
                }
            });
        }

        private void OnQrsTick(object sender, EventArgs e)
        {
            if (_qrsBitmaps == null || _qrsBitmaps.Count == 0) return;
            _qrsFrameIdx = (_qrsFrameIdx + 1) % _qrsBitmaps.Count;
            _imgInlineQrs.Source = _qrsBitmaps[_qrsFrameIdx];
            _lblQrsMeta.Text = string.Format("分片 {0} / {1}  ·  10 FPS  ·  500B  ·  {2} 块", _qrsFrameIdx + 1, _qrsBitmaps.Count, _qrsTotalBlocks);
        }

        private void SyncQrsTimerState()
        {
            bool shouldRun = _isPageActive && !_qrsPaused && _qrsBitmaps != null && _qrsBitmaps.Count > 1;
            if (shouldRun) _qrsTimer.Start();
            else _qrsTimer.Stop();
        }

        private void StartLanServer()
        {
            try
            {
                if (_lanServer == null) _lanServer = new LanShareServer();
                string path = GetSelectedSyncFilePath();
                if (!string.IsNullOrEmpty(path) && File.Exists(path))
                    _lanServer.SetServedFile(path);
                _lanServer.Start();
                UpdateLanUrlDisplay();
            }
            catch (Exception ex)
            {
                _txtLanUrl.Text = "启动失败：" + ex.Message;
                _txtLanUrl.Foreground = UiTheme.RedText;
                _btnCopyLanUrl.IsEnabled = false;
                _chkLanShare.IsChecked = false;
            }
        }

        private void StopLanServer()
        {
            try
            {
                if (_lanServer != null) { _lanServer.Dispose(); _lanServer = null; }
            }
            catch { }
            if (_txtLanUrl != null)
            {
                _txtLanUrl.Text = "未开启（勾选上方开关启动）";
                _txtLanUrl.Foreground = UiTheme.TextMuted;
            }
            if (_btnCopyLanUrl != null) _btnCopyLanUrl.IsEnabled = false;
        }

        private void UpdateLanServerFile()
        {
            if (_lanServer == null) return;
            string path = GetSelectedSyncFilePath();
            if (!string.IsNullOrEmpty(path) && File.Exists(path))
            {
                _lanServer.SetServedFile(path);
                UpdateLanUrlDisplay();
            }
        }

        private void UpdateLanUrlDisplay()
        {
            if (_lanServer == null) return;
            var ips = LanShareServer.GetLocalLanIps();
            string ip = (ips != null && ips.Count > 0) ? ips[0] : "127.0.0.1";
            string path = GetSelectedSyncFilePath();
            string fileName = !string.IsNullOrEmpty(path) ? Path.GetFileName(path) : "config.json";
            _txtLanUrl.Text = string.Format("http://{0}:{1}/{2}/{3}", ip, _lanServer.Port, _lanServer.Token, fileName);
            _txtLanUrl.Foreground = UiTheme.TextPrimary;
            _btnCopyLanUrl.IsEnabled = true;
        }

        public void DisposeSyncResources()
        {
            _qrsTimer.Stop();
            Interlocked.Increment(ref _qrsBuildSerial);
            StopLanServer();
        }

        private static T FindVisualChild<T>(DependencyObject parent) where T : DependencyObject
        {
            if (parent == null) return null;
            int count = VisualTreeHelper.GetChildrenCount(parent);
            for (int i = 0; i < count; i++)
            {
                var child = VisualTreeHelper.GetChild(parent, i);
                if (child is T) return (T)child;
                var found = FindVisualChild<T>(child);
                if (found != null) return found;
            }
            return null;
        }

        private Border CreateMatrixRow(string platformTitle, Brush titleBrush, string[] keys, bool bottomRule)
        {
            var border = new Border
            {
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(0, 0, 0, bottomRule ? 1 : 0),
                Padding = new Thickness(0, 6, 0, 6)
            };
            var rowGrid = new Grid();
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(82) });
            rowGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var lbl = new TextBlock
            {
                Text = platformTitle,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = titleBrush,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(lbl, 0);
            rowGrid.Children.Add(lbl);

            var wrap = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            var defaults = AppSettings.GetRecommendedTargets();
            foreach (var key in keys)
            {
                var spec = OutputTargetSpec.FindByKey(key);
                if (spec == null) continue;
                var cb = new CheckBox
                {
                    Content = spec.Label,
                    ToolTip = spec.ToolTip,
                    IsChecked = defaults.Contains(key),
                    Margin = new Thickness(0, 1, 14, 1),
                    VerticalAlignment = VerticalAlignment.Center
                };
                cb.Click += (s, e) =>
                {
                    UpdateOutputPreview();
                    if (!_suppressEvents && _onTargetsChanged != null) _onTargetsChanged();
                };
                _targetChecks[spec.Key] = cb;
                wrap.Children.Add(cb);
            }
            Grid.SetColumn(wrap, 1);
            rowGrid.Children.Add(wrap);

            border.Child = rowGrid;
            return border;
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
                Padding = new Thickness(8, 3, 8, 3),
                Cursor = Cursors.Hand
            };
            btn.Click += (s, e) => { if (onClick != null) onClick(); };
            return btn;
        }

        private TextBox AddPathRow(StackPanel parent, string label, bool isFolder, string filter)
        {
            parent.Children.Add(UiTheme.CreateFieldLabel(label));

            var row = new Grid();
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(6) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var tb = new TextBox
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Padding = new Thickness(7, 4, 7, 4),
                VerticalContentAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(tb, 0);
            row.Children.Add(tb);

            var btn = UiTheme.CreateSecondaryButton("浏览");
            btn.Padding = new Thickness(10, 4, 10, 4);
            btn.FontSize = 11.5;
            btn.Click += (s, e) =>
            {
                if (isFolder)
                {
                    using (var dlg = new WinForms.FolderBrowserDialog { SelectedPath = Directory.Exists(tb.Text) ? tb.Text : _appDir })
                    {
                        if (dlg.ShowDialog() == WinForms.DialogResult.OK) tb.Text = dlg.SelectedPath;
                    }
                }
                else
                {
                    var dlg = new Microsoft.Win32.OpenFileDialog
                    {
                        Filter = filter ?? "所有文件 (*.*)|*.*",
                        InitialDirectory = File.Exists(tb.Text) ? Path.GetDirectoryName(tb.Text) : _appDir
                    };
                    if (dlg.ShowDialog() == true) tb.Text = dlg.FileName;
                }
            };
            Grid.SetColumn(btn, 2);
            row.Children.Add(btn);
            parent.Children.Add(row);
            return tb;
        }

        public void ApplyPresetTargets(PresetKind kind)
        {
            List<string> keys;
            switch (kind)
            {
                case PresetKind.MinimalSafe:
                    keys = new List<string> { "win-tun-lite", "android-tun-lite", "ios-tun-lite" };
                    break;
                case PresetKind.GeekFine:
                    keys = new List<string> { "win-tun-full", "win-notun-full", "android-tun-full", "ios-tun-lite", "ios-tun-balanced", "mihomo-win-tun-full", "mihomo-android-tun-balanced", "mihomo-ios-tun-lite" };
                    break;
                default:
                    keys = AppSettings.GetRecommendedTargets();
                    break;
            }
            ApplyTargetSelection(keys, false);
        }

        public void ApplyTargetSelection(List<string> keys, bool notify = true)
        {
            var set = new HashSet<string>(keys ?? new List<string>(), StringComparer.OrdinalIgnoreCase);
            bool prev = _suppressEvents;
            _suppressEvents = true;
            try
            {
                foreach (var kv in _targetChecks)
                    kv.Value.IsChecked = set.Contains(kv.Key);
            }
            finally
            {
                _suppressEvents = prev;
            }
            UpdateOutputPreview();
            if (notify && _onTargetsChanged != null) _onTargetsChanged();
        }

        public void UpdateOutputPreview()
        {
            if (_lblOutputPreview == null) return;
            var targets = GetSelectedOutputTargets();
            if (targets.Count == 0)
            {
                _lblOutputPreview.Text = "未勾选任何输出配置（请至少勾选一项后再执行生成）";
                _lblOutputPreview.Foreground = UiTheme.AmberText;
                return;
            }
            RoutingMode rm = _getRoutingMode != null ? _getRoutingMode() : RoutingMode.WhitelistProxy;
            var names = new List<string>(targets.Count);
            foreach (var t in targets)
            {
                names.Add(t.IsMihomo
                    ? MihomoCompiler.GetOutputFileName(t.Platform, t.EnableTun, rm, t.Tier)
                    : SingBoxCompiler.GetOutputFileName(t.Platform, t.EnableTun, rm, t.Tier));
            }
            _lblOutputPreview.Text = string.Format("OUTPUT ({0}):  {1}", names.Count, string.Join("  ·  ", names.ToArray()));
            _lblOutputPreview.Foreground = UiTheme.TextMuted;
        }

        public List<OutputTargetSpec> GetSelectedOutputTargets()
        {
            var list = new List<OutputTargetSpec>();
            foreach (var spec in OutputTargetSpec.Catalog)
            {
                CheckBox cb;
                if (_targetChecks.TryGetValue(spec.Key, out cb) && cb.IsChecked == true)
                    list.Add(spec);
            }
            return list;
        }

        public List<string> GetSelectedOutputTargetKeys()
        {
            return GetSelectedOutputTargets().Select(t => t.Key).ToList();
        }

        public void SetGeneratingState(bool generating, bool runCheck)
        {
            _btnGenAndCheck.IsEnabled = !generating;
            _btnGenOnly.IsEnabled = !generating;
            _btnQrShare.IsEnabled = !generating;
            _btnGenAndCheck.Content = generating ? (runCheck ? "正在编译校验…" : "正在编译…") : "立即编译全部选中产物";
        }

        public void AppendLog(string line)
        {
            if (!string.IsNullOrEmpty(_txtLog.Text)) _txtLog.AppendText("\r\n");
            _txtLog.AppendText(line);
            _txtLog.ScrollToEnd();
        }
    }
}
