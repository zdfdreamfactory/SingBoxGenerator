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
    public class QrShareDialog : Window
    {
        private readonly LanShareServer _server;
        private readonly List<string> _files;

        private ComboBox _cmbFile;
        private TabControl _tabs;

        // QRS 动态二维码控件
        private Image _imgQrs;
        private Slider _sldFps;
        private Slider _sldSlice;
        private TextBlock _lblFpsVal;
        private TextBlock _lblSliceVal;
        private TextBlock _lblQrsStatus;
        private TextBlock _lblSliceRecommend;
        private Button _btnApplyRecommend;
        private int _recommendedSlice = QrsEncoder.DefaultSliceSize;
        private Button _btnPause;
        private Button _btnExportBpf;
        private bool _lanServerFailed;
        private string _lanServerError;

        private readonly DispatcherTimer _qrsTimer;
        private readonly DispatcherTimer _sliceDebounceTimer;
        private List<BitmapSource> _qrsBitmaps = new List<BitmapSource>();
        private int _qrsFrameIdx;
        private int _qrsTotalBlocks;
        private int _qrsCompressedBytes;
        private int _qrsBuildSerial;
        private bool _qrsPaused;
        private volatile bool _isClosed;
        private Action<string, int> _clientFetchedHandler;

        // 局域网静态二维码控件
        private ComboBox _cmbIp;
        private RadioButton _rbSingBoxScheme;
        private RadioButton _rbDirectHttp;
        private Image _imgLanQr;
        private TextBox _txtUri;
        private TextBlock _lblLanStatus;

        public QrShareDialog(List<string> configFiles)
        {
            _files = configFiles;
            _server = new LanShareServer();

            Title = "手机扫码导入配置（QRS 动态二维码 & 局域网分享）";
            Width = 580;
            Height = 720;
            MinWidth = 500;
            MinHeight = 640;
            ResizeMode = ResizeMode.CanResize;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = UiTheme.BgWindow;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI Variable, Microsoft YaHei UI, Segoe UI");
            FontSize = 12.5;

            _qrsTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(100) };
            _qrsTimer.Tick += OnQrsTick;

            _sliceDebounceTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
            _sliceDebounceTimer.Tick += (s, e) =>
            {
                _sliceDebounceTimer.Stop();
                if (!_isClosed) RebuildQrsFramesAsync();
            };

            _clientFetchedHandler = (remoteIp, count) =>
            {
                if (_isClosed || Dispatcher.HasShutdownStarted) return;
                Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_isClosed) return;
                    _lblLanStatus.Text = string.Format("手机 ({0}) 已成功拉取配置！累计传输 {1} 次", remoteIp, count);
                    _lblLanStatus.Foreground = UiTheme.GreenText;
                }));
            };
            _server.OnClientFetched += _clientFetchedHandler;

            Closed += (s, e) =>
            {
                _isClosed = true;
                _qrsTimer.Stop();
                _sliceDebounceTimer.Stop();
                Interlocked.Increment(ref _qrsBuildSerial);
                _server.OnClientFetched -= _clientFetchedHandler;
                _server.Dispose();
            };

            try
            {
                _server.Start();
            }
            catch (Exception ex)
            {
                // 局域网服务启动失败时仅降级 LAN 标签页，离线 QRS 与 .bpf 导出仍可正常使用
                _lanServerFailed = true;
                _lanServerError = ex.Message;
            }
            BuildUi();
            InitSelections();
            if (_lanServerFailed && _lblLanStatus != null)
            {
                _lblLanStatus.Text = "局域网服务启动失败（离线 QRS 仍可用）：" + _lanServerError;
                _lblLanStatus.Foreground = UiTheme.RedText;
            }
        }

        private void BuildUi()
        {
            var root = new Grid { Margin = new Thickness(14) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // 顶部公共文件选择
            var topPanel = new DockPanel { Margin = new Thickness(0, 0, 0, 10) };
            topPanel.Children.Add(new TextBlock
            {
                Text = "要分享的配置文件：",
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            });
            _cmbFile = new ComboBox { Padding = new Thickness(8, 5, 8, 5) };
            foreach (var f in _files) _cmbFile.Items.Add(Path.GetFileName(f));
            _cmbFile.SelectionChanged += (s, e) =>
            {
                RebuildQrsFramesAsync();
                RefreshLanQr();
            };
            topPanel.Children.Add(_cmbFile);
            Grid.SetRow(topPanel, 0);
            root.Children.Add(topPanel);

            // 双标签页：QRS 动态二维码（免网络） + 局域网分享
            _tabs = new TabControl();
            _tabs.Items.Add(new TabItem { Header = "QRS 动态二维码 (离线)", Content = BuildQrsTab() });
            _tabs.Items.Add(new TabItem { Header = "局域网扫码 (HTTP)", Content = BuildLanTab() });
            _tabs.SelectionChanged += (s, e) =>
            {
                if (e.Source != _tabs) return;
                if (_tabs.SelectedIndex == 0)
                {
                    if (!_qrsPaused && _qrsBitmaps.Count > 0) _qrsTimer.Start();
                }
                else
                {
                    _qrsTimer.Stop();
                }
            };
            Grid.SetRow(_tabs, 1);
            root.Children.Add(_tabs);

            Content = root;
        }

        private UIElement BuildQrsTab()
        {
            var grid = new Grid { Margin = new Thickness(12) };
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var headerText = new TextBlock
            {
                Text = "与官方 sing-box (SFA / SFI) 100% 兼容的 QRS 喷泉码动态二维码：无需同 Wi-Fi、无需公网，手机端直接扫一扫即可离线导入完整本地配置！",
                Foreground = UiTheme.TextPrimary,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid.SetRow(headerText, 0);
            grid.Children.Add(headerText);

            var qrHost = new Grid { Margin = new Thickness(0, 0, 0, 8), MinHeight = 260 };
            var qrCard = new Border
            {
                Background = Brushes.White,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(12),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            _imgQrs = new Image
            {
                Width = 310,
                Height = 310,
                Stretch = Stretch.Uniform
            };
            RenderOptions.SetBitmapScalingMode(_imgQrs, BitmapScalingMode.NearestNeighbor);
            qrCard.Child = _imgQrs;
            qrHost.Children.Add(qrCard);
            Grid.SetRow(qrHost, 1);
            grid.Children.Add(qrHost);

            var bottomStack = new StackPanel();

            _lblQrsStatus = new TextBlock
            {
                Text = "正在生成 QRS 动态帧…",
                Foreground = UiTheme.Accent,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 6)
            };
            bottomStack.Children.Add(_lblQrsStatus);

            var recRow = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            _btnApplyRecommend = new Button
            {
                Content = "应用推荐",
                Padding = new Thickness(10, 2, 10, 2),
                FontSize = 11.5,
                Margin = new Thickness(8, 0, 0, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = false
            };
            DockPanel.SetDock(_btnApplyRecommend, Dock.Right);
            _btnApplyRecommend.Click += (s, e) =>
            {
                if (_sldSlice != null) _sldSlice.Value = _recommendedSlice;
            };
            recRow.Children.Add(_btnApplyRecommend);

            _lblSliceRecommend = new TextBlock
            {
                Text = "拉伸窗口可等比放大二维码，并实时推荐最合适的分片大小",
                Foreground = UiTheme.GreenText,
                FontSize = 11.5,
                VerticalAlignment = VerticalAlignment.Center,
                TextWrapping = TextWrapping.Wrap
            };
            recRow.Children.Add(_lblSliceRecommend);
            bottomStack.Children.Add(recRow);

            // FPS Slider
            var fpsRow = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            fpsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });
            fpsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            fpsRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(60) });
            fpsRow.Children.Add(new TextBlock { Text = "帧率 (FPS)：", VerticalAlignment = VerticalAlignment.Center });
            _sldFps = new Slider { Minimum = 1, Maximum = 60, Value = 10, TickFrequency = 1, IsSnapToTickEnabled = true, VerticalAlignment = VerticalAlignment.Center };
            _lblFpsVal = new TextBlock { Text = "10 FPS", HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeights.SemiBold };
            _sldFps.ValueChanged += (s, e) =>
            {
                int fps = (int)_sldFps.Value;
                _lblFpsVal.Text = fps + " FPS";
                _qrsTimer.Interval = TimeSpan.FromMilliseconds(Math.Max(16, 1000 / fps));
            };
            Grid.SetColumn(_sldFps, 1);
            Grid.SetColumn(_lblFpsVal, 2);
            fpsRow.Children.Add(_sldFps);
            fpsRow.Children.Add(_lblFpsVal);
            bottomStack.Children.Add(fpsRow);

            // Slice Size Slider
            var sliceRow = new Grid { Margin = new Thickness(0, 0, 0, 10) };
            sliceRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(95) });
            sliceRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            sliceRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(60) });
            sliceRow.Children.Add(new TextBlock { Text = "分块大小：", VerticalAlignment = VerticalAlignment.Center });
            _sldSlice = new Slider { Minimum = 100, Maximum = 1500, Value = 500, TickFrequency = 50, IsSnapToTickEnabled = true, VerticalAlignment = VerticalAlignment.Center };
            _lblSliceVal = new TextBlock { Text = "500 B", HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center, FontWeight = FontWeights.SemiBold };
            _sldSlice.ValueChanged += (s, e) =>
            {
                int sz = (int)_sldSlice.Value;
                _lblSliceVal.Text = sz + " B";
                if (_btnApplyRecommend != null) _btnApplyRecommend.IsEnabled = !IsCurrentFileYaml() && (sz != _recommendedSlice);
                if (!IsCurrentFileYaml() && _sliceDebounceTimer != null)
                {
                    _sliceDebounceTimer.Stop();
                    _sliceDebounceTimer.Start();
                }
            };
            Grid.SetColumn(_sldSlice, 1);
            Grid.SetColumn(_lblSliceVal, 2);
            sliceRow.Children.Add(_sldSlice);
            sliceRow.Children.Add(_lblSliceVal);
            bottomStack.Children.Add(sliceRow);

            var ctrlRow = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center };
            _btnPause = new Button
            {
                Content = "暂停播放",
                Padding = new Thickness(16, 6, 16, 6),
                Margin = new Thickness(0, 0, 10, 0)
            };
            _btnPause.Click += (s, e) =>
            {
                _qrsPaused = !_qrsPaused;
                _btnPause.Content = _qrsPaused ? "继续播放" : "暂停播放";
                if (_qrsPaused) _qrsTimer.Stop();
                else if (_qrsBitmaps.Count > 0) _qrsTimer.Start();
            };
            ctrlRow.Children.Add(_btnPause);

            _btnExportBpf = new Button
            {
                Content = "导出 .bpf 文件",
                Padding = new Thickness(14, 6, 14, 6),
                ToolTip = "导出官方 sing-box 本地配置文件 (.bpf)，可直接发微信/QQ/隔空投送导入"
            };
            _btnExportBpf.Click += (s, e) => ExportBpfFile();
            ctrlRow.Children.Add(_btnExportBpf);
            bottomStack.Children.Add(ctrlRow);

            bottomStack.Children.Add(new TextBlock
            {
                Text = "使用方法：手机打开官方 sing-box（Android / iOS）→「配置」→「+ 新建」→「扫描二维码」，对准上方动态二维码几秒即可自动集齐并导入！拉伸放大窗口后可点击「应用推荐」切换到更大分片提速。",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 8, 0, 0)
            });

            qrHost.SizeChanged += (s, e) =>
            {
                double avail = Math.Min(qrHost.ActualWidth, qrHost.ActualHeight);
                if (avail <= 0) return;
                int side = Math.Max(220, (int)Math.Floor(avail) - 28);
                _imgQrs.Width = side;
                _imgQrs.Height = side;

                int targetVer;
                _recommendedSlice = QrCodeEncoder.GetRecommendedQrsSliceSize(side, out targetVer);
                _lblSliceRecommend.Text = string.Format(
                    "当前二维码 {0}×{0} px → 推荐分片：{1} B（≈ V{2}，拉伸窗口可推荐更大分片）",
                    side, _recommendedSlice, targetVer);
                _btnApplyRecommend.IsEnabled = !IsCurrentFileYaml() && ((int)_sldSlice.Value != _recommendedSlice);
            };

            Grid.SetRow(bottomStack, 2);
            grid.Children.Add(bottomStack);
            return grid;
        }

        private UIElement BuildLanTab()
        {
            var stack = new StackPanel { Margin = new Thickness(12) };

            stack.Children.Add(new TextBlock
            {
                Text = "通过本机局域网临时 HTTP 服务分享，适合手机与电脑在同一 Wi-Fi 下直接下载 JSON 或远程导入。",
                Foreground = UiTheme.TextPrimary,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 10)
            });

            var ipRow = new DockPanel { Margin = new Thickness(0, 0, 0, 8) };
            ipRow.Children.Add(new TextBlock { Text = "本机局域网 IP：", VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 8, 0) });
            _cmbIp = new ComboBox { Padding = new Thickness(6, 5, 6, 5), IsEditable = true };
            foreach (var ip in LanShareServer.GetLocalLanIps()) _cmbIp.Items.Add(ip);
            _cmbIp.SelectionChanged += (s, e) =>
            {
                string picked = e.AddedItems.Count > 0 ? Convert.ToString(e.AddedItems[0]) : _cmbIp.Text;
                RefreshLanQr(picked);
            };
            _cmbIp.LostFocus += (s, e) => RefreshLanQr(_cmbIp.Text);
            _cmbIp.KeyDown += (s, e) => { if (e.Key == System.Windows.Input.Key.Enter) RefreshLanQr(_cmbIp.Text); };
            ipRow.Children.Add(_cmbIp);
            stack.Children.Add(ipRow);

            var modeRow = new WrapPanel { Margin = new Thickness(0, 0, 0, 10) };
            _rbSingBoxScheme = new RadioButton
            {
                Content = "官方 sing-box 远程导入 (sing-box://import-remote-profile)",
                IsChecked = true,
                Margin = new Thickness(0, 0, 14, 4)
            };
            _rbSingBoxScheme.Checked += (s, e) => RefreshLanQr();
            _rbDirectHttp = new RadioButton
            {
                Content = "浏览器直接下载 JSON (http://...)",
                Margin = new Thickness(0, 0, 0, 4)
            };
            _rbDirectHttp.Checked += (s, e) => RefreshLanQr();
            modeRow.Children.Add(_rbSingBoxScheme);
            modeRow.Children.Add(_rbDirectHttp);
            stack.Children.Add(modeRow);

            var qrCard = new Border
            {
                Background = Brushes.White,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(14),
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 10)
            };
            _imgLanQr = new Image { Width = 260, Height = 260, Stretch = Stretch.Uniform };
            RenderOptions.SetBitmapScalingMode(_imgLanQr, BitmapScalingMode.NearestNeighbor);
            qrCard.Child = _imgLanQr;
            stack.Children.Add(qrCard);

            _lblLanStatus = new TextBlock
            {
                Text = "局域网服务运行中，等待手机扫码…",
                Foreground = UiTheme.Accent,
                FontWeight = FontWeights.SemiBold,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 8)
            };
            stack.Children.Add(_lblLanStatus);

            var uriGrid = new Grid();
            uriGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            uriGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            uriGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtUri = new TextBox
            {
                IsReadOnly = true,
                Padding = new Thickness(6, 5, 6, 5),
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11.5,
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderInput
            };
            Grid.SetColumn(_txtUri, 0);
            uriGrid.Children.Add(_txtUri);

            var btnCopy = new Button
            {
                Content = "复制链接",
                Padding = new Thickness(12, 5, 12, 5),
                Background = UiTheme.Accent,
                Foreground = UiTheme.AccentFg,
                BorderBrush = UiTheme.Accent,
                BorderThickness = new Thickness(1),
                FontWeight = FontWeights.SemiBold
            };
            btnCopy.Click += (s, e) =>
            {
                if (!string.IsNullOrEmpty(_txtUri.Text))
                {
                    try
                    {
                        Clipboard.SetText(_txtUri.Text);
                        _lblLanStatus.Text = "已复制链接到剪贴板！";
                    }
                    catch (Exception ex)
                    {
                        _lblLanStatus.Text = "复制失败（剪贴板被占用）：" + ex.Message;
                    }
                }
            };
            Grid.SetColumn(btnCopy, 2);
            uriGrid.Children.Add(btnCopy);
            stack.Children.Add(uriGrid);

            return new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = stack
            };
        }

        private void InitSelections()
        {
            if (_cmbIp.Items.Count > 0) _cmbIp.SelectedIndex = 0;

            int preferredIdx = _files.FindIndex(f =>
            {
                string name = Path.GetFileName(f);
                return name.StartsWith("Android-TUN", StringComparison.OrdinalIgnoreCase) ||
                       name.StartsWith("iOS-TUN", StringComparison.OrdinalIgnoreCase);
            });
            _cmbFile.SelectedIndex = preferredIdx >= 0 ? preferredIdx : 0;
        }

        private bool IsCurrentFileYaml()
        {
            if (_cmbFile == null || _cmbFile.SelectedIndex < 0 || _cmbFile.SelectedIndex >= _files.Count) return false;
            string fp = _files[_cmbFile.SelectedIndex];
            return fp.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                   fp.EndsWith(".yml", StringComparison.OrdinalIgnoreCase);
        }

        private void RebuildQrsFramesAsync()
        {
            if (_cmbFile == null || _cmbFile.SelectedIndex < 0 || _cmbFile.SelectedIndex >= _files.Count) return;

            // 必须最先停止防抖定时器并递增序列号，防止 .json -> .yaml 切换时旧后台帧反客为主
            if (_sliceDebounceTimer != null) _sliceDebounceTimer.Stop();
            int mySerial = Interlocked.Increment(ref _qrsBuildSerial);

            string filePath = _files[_cmbFile.SelectedIndex];
            string profileName = Path.GetFileNameWithoutExtension(filePath);
            bool isYaml = IsCurrentFileYaml();
            if (_btnPause != null) _btnPause.IsEnabled = !isYaml;
            if (_sldFps != null) _sldFps.IsEnabled = !isYaml;
            if (_sldSlice != null) _sldSlice.IsEnabled = !isYaml;
            if (_btnApplyRecommend != null) _btnApplyRecommend.IsEnabled = !isYaml && ((int)_sldSlice.Value != _recommendedSlice);
            if (_btnExportBpf != null) _btnExportBpf.IsEnabled = !isYaml;
            if (isYaml)
            {
                _qrsTimer.Stop();
                _qrsBitmaps = new List<BitmapSource>();
                _imgQrs.Source = null;
                _lblQrsStatus.Text = "当前选择的是 Mihomo YAML 配置：QRS 动态二维码仅支持 sing-box，请切换到右侧「局域网扫码 (HTTP)」导入。";
                return;
            }
            int sliceSize = _sldSlice != null ? (int)_sldSlice.Value : QrsEncoder.DefaultSliceSize;

            _qrsTimer.Stop();
            _lblQrsStatus.Text = "正在编码并预渲染 QRS 动态帧…";

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    string configJson = File.ReadAllText(filePath, Encoding.UTF8);
                    int totalBlocks, compressedBytes;
                    var frames = QrsEncoder.EncodeProfileToQrsFrames(profileName, configJson, sliceSize, out totalBlocks, out compressedBytes);

                    var bitmaps = new List<BitmapSource>(frames.Count);
                    foreach (var f in frames)
                    {
                        if (Thread.VolatileRead(ref _qrsBuildSerial) != mySerial) return;
                        bitmaps.Add(QrCodeEncoder.RenderToBitmap(f.Content, 4, 4));
                    }

                    if (_isClosed || Dispatcher.HasShutdownStarted || Thread.VolatileRead(ref _qrsBuildSerial) != mySerial) return;

                    Dispatcher.BeginInvoke(new Action(() =>
                    {
                        if (_isClosed || Thread.VolatileRead(ref _qrsBuildSerial) != mySerial) return;
                        _qrsBitmaps = bitmaps;
                        _qrsTotalBlocks = totalBlocks;
                        _qrsCompressedBytes = compressedBytes;
                        _qrsFrameIdx = 0;
                        if (_qrsBitmaps.Count > 0)
                        {
                            _imgQrs.Source = _qrsBitmaps[0];
                            UpdateQrsStatusText();
                            if (!_qrsPaused && _tabs != null && _tabs.SelectedIndex == 0) _qrsTimer.Start();
                        }
                    }));
                }
                catch (Exception ex)
                {
                    if (_isClosed || Dispatcher.HasShutdownStarted) return;
                    Dispatcher.BeginInvoke(new Action(() =>
                    {
                        if (_isClosed || Thread.VolatileRead(ref _qrsBuildSerial) != mySerial) return;
                        _lblQrsStatus.Text = "QRS 生成失败：" + ex.Message;
                    }));
                }
            });
        }

        private void OnQrsTick(object sender, EventArgs e)
        {
            if (_qrsBitmaps == null || _qrsBitmaps.Count == 0) return;
            _qrsFrameIdx = (_qrsFrameIdx + 1) % _qrsBitmaps.Count;
            _imgQrs.Source = _qrsBitmaps[_qrsFrameIdx];
            UpdateQrsStatusText();
        }

        private void UpdateQrsStatusText()
        {
            _lblQrsStatus.Text = string.Format("正在播放第 {0} / {1} 帧 · 源块 K={2} · 压缩后 {3:F1} KB",
                _qrsFrameIdx + 1, _qrsBitmaps.Count, _qrsTotalBlocks, _qrsCompressedBytes / 1024.0);
        }

        private void ExportBpfFile()
        {
            if (_cmbFile.SelectedIndex < 0 || _cmbFile.SelectedIndex >= _files.Count) return;
            string filePath = _files[_cmbFile.SelectedIndex];
            string profileName = Path.GetFileNameWithoutExtension(filePath);
            if (IsCurrentFileYaml()) return;

            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "导出 sing-box 官方 .bpf 本地配置文件",
                Filter = "sing-box Profile (*.bpf)|*.bpf",
                FileName = profileName + ".bpf",
                InitialDirectory = Path.GetDirectoryName(filePath)
            };
            if (dlg.ShowDialog() != true) return;

            try
            {
                string json = File.ReadAllText(filePath, Encoding.UTF8);
                byte[] bpf = QrsEncoder.EncodeBpfProfile(profileName, json);
                File.WriteAllBytes(dlg.FileName, bpf);
                MessageBox.Show("导出成功！可直接将 .bpf 文件发送给手机用 sing-box 打开导入。\r\n" + dlg.FileName,
                    "导出 .bpf 完成", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                MessageBox.Show("导出失败：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void RefreshLanQr(string overrideIp = null)
        {
            if (_cmbFile == null || _cmbFile.SelectedIndex < 0 || _cmbFile.SelectedIndex >= _files.Count) return;
            string filePath = _files[_cmbFile.SelectedIndex];
            string fileName = Path.GetFileName(filePath);
            string profileName = Path.GetFileNameWithoutExtension(filePath);
            string ip = !string.IsNullOrWhiteSpace(overrideIp)
                ? overrideIp.Trim()
                : (!string.IsNullOrWhiteSpace(_cmbIp.Text) ? _cmbIp.Text.Trim() : (_cmbIp.SelectedItem as string ?? "127.0.0.1").Trim());
            if (ip.StartsWith("http://", StringComparison.OrdinalIgnoreCase)) ip = ip.Substring(7);
            else if (ip.StartsWith("https://", StringComparison.OrdinalIgnoreCase)) ip = ip.Substring(8);
            int slashPos = ip.IndexOf('/');
            if (slashPos > 0) ip = ip.Substring(0, slashPos);
            ip = ip.Trim();
            IPAddress parsedLanIp;
            bool isIpv6Literal = IPAddress.TryParse(ip, out parsedLanIp) && parsedLanIp.AddressFamily == AddressFamily.InterNetworkV6;
            string urlHost = isIpv6Literal ? ("[" + ip + "]") : ip;

            bool isYaml = fileName.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase) ||
                          fileName.EndsWith(".yml", StringComparison.OrdinalIgnoreCase);
            if (_rbSingBoxScheme != null)
                _rbSingBoxScheme.Content = isYaml
                    ? "Clash / Mihomo 一键导入 (clash://install-config)"
                    : "官方 sing-box 远程导入 (sing-box://import-remote-profile)";
            if (_rbDirectHttp != null)
                _rbDirectHttp.Content = isYaml
                    ? "浏览器直接下载 YAML (http://...)"
                    : "浏览器直接下载 JSON (http://...)";

            if (_lanServerFailed)
            {
                _txtUri.Text = "";
                _imgLanQr.Source = null;
                return;
            }
            _server.SetServedFile(filePath);

            string httpUrl = string.Format("http://{0}:{1}/{2}/{3}", urlHost, _server.Port, _server.Token, Uri.EscapeDataString(fileName));
            string payload;
            if (_rbSingBoxScheme.IsChecked == true)
            {
                payload = isYaml
                    ? string.Format("clash://install-config?url={0}&name={1}", Uri.EscapeDataString(httpUrl), Uri.EscapeDataString(profileName))
                    : string.Format("sing-box://import-remote-profile?url={0}#{1}", Uri.EscapeDataString(httpUrl), Uri.EscapeDataString(profileName));
            }
            else
            {
                payload = httpUrl;
            }

            _txtUri.Text = payload;
            try
            {
                _imgLanQr.Source = QrCodeEncoder.RenderToBitmap(payload, 5, 4);
            }
            catch (Exception ex)
            {
                _lblLanStatus.Text = "生成二维码失败：" + ex.Message;
            }
        }
    }
}
