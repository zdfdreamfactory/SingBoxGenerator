using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SingBoxMerger
{
    /// <summary>
    /// 节点分享对话框：支持单/多节点标准 URI 链接、二维码扫码导入、Base64 订阅与 sing-box JSON 导出
    /// </summary>
    public class NodeShareDialog : Window
    {
        private readonly List<ParsedNode> _nodes;
        private readonly List<string> _uris = new List<string>();
        private readonly List<string> _notes = new List<string>();
        private readonly string _allUrisText;
        private readonly string _allJsonText;
        private readonly string _base64SubText;
        private readonly int _okCount;
        private readonly List<string> _skippedTags;

        private ComboBox _cmbQrNode;
        private Image _imgQr;
        private TextBlock _lblQrFallback;
        private TextBlock _lblQrTag;
        private TextBlock _lblQrMeta;
        private Button _btnCopySingleUri;
        private Button _btnTabUri;
        private Button _btnTabJson;
        private TextBox _txtContent;
        private TextBlock _lblStatus;
        private bool _showingJson;

        public NodeShareDialog(Window owner, IList<ParsedNode> nodes)
        {
            _nodes = new List<ParsedNode>();
            if (nodes != null)
            {
                for (int i = 0; i < nodes.Count; i++)
                {
                    if (nodes[i] != null) _nodes.Add(nodes[i]);
                }
            }

            var uriLines = new List<string>();
            for (int i = 0; i < _nodes.Count; i++)
            {
                string uri, note;
                if (NodeShareSerializer.TrySerializeToUri(_nodes[i], out uri, out note))
                {
                    _uris.Add(uri);
                    _notes.Add("");
                    uriLines.Add(uri);
                }
                else
                {
                    _uris.Add("");
                    _notes.Add(note);
                }
            }
            _allUrisText = string.Join("\r\n", uriLines.ToArray());
            _allJsonText = NodeShareSerializer.SerializeToSingBoxJson(_nodes);
            _base64SubText = NodeShareSerializer.SerializeToBase64Subscription(_nodes, out _okCount, out _skippedTags);

            Title = _nodes.Count == 1
                ? string.Format("分享节点 · {0}", _nodes[0].Tag)
                : string.Format("分享 {0} 个节点（链接 / 二维码 / 订阅）", _nodes.Count);
            if (owner != null)
            {
                Owner = owner;
                WindowStartupLocation = WindowStartupLocation.CenterOwner;
            }
            else
            {
                WindowStartupLocation = WindowStartupLocation.CenterScreen;
            }
            Width = 780;
            Height = 520;
            MinWidth = 660;
            MinHeight = 440;
            Background = UiTheme.BgWindow;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI Variable, Microsoft YaHei UI, Segoe UI");
            FontSize = 12.5;

            BuildUi();
            UpdateQrPreview(0);
            ApplyViewMode(false);
        }

        private void BuildUi()
        {
            var root = new Grid { Margin = new Thickness(16) };
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(12) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var mainGrid = new Grid();
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(260) });
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(14) });
            mainGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            // 左侧：二维码卡片
            var qrCard = UiTheme.CreateCard(14);
            var qrStack = new StackPanel();
            qrStack.Children.Add(UiTheme.CreateSectionHeader(null, "扫码导入", "QR"));

            if (_nodes.Count > 1)
            {
                _cmbQrNode = new ComboBox
                {
                    Margin = new Thickness(0, 0, 0, 10),
                    Padding = new Thickness(8, 4, 8, 4),
                    FontSize = 11.5
                };
                for (int i = 0; i < _nodes.Count; i++)
                {
                    string mark = string.IsNullOrEmpty(_uris[i]) ? " [仅JSON]" : "";
                    _cmbQrNode.Items.Add(string.Format("{0}. {1} ({2}){3}", i + 1, _nodes[i].Tag, _nodes[i].Type, mark));
                }
                _cmbQrNode.SelectedIndex = 0;
                _cmbQrNode.SelectionChanged += (s, e) => UpdateQrPreview(_cmbQrNode.SelectedIndex);
                qrStack.Children.Add(_cmbQrNode);
            }

            var qrFrame = new Border
            {
                Background = Brushes.White,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(10),
                Width = 224,
                Height = 224,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 0, 0, 10)
            };
            var qrInner = new Grid();
            _imgQr = new Image
            {
                Stretch = Stretch.Uniform,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            RenderOptions.SetBitmapScalingMode(_imgQr, BitmapScalingMode.NearestNeighbor);
            _lblQrFallback = new TextBlock
            {
                TextWrapping = TextWrapping.Wrap,
                TextAlignment = TextAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                HorizontalAlignment = HorizontalAlignment.Center,
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(10),
                Visibility = Visibility.Collapsed
            };
            qrInner.Children.Add(_imgQr);
            qrInner.Children.Add(_lblQrFallback);
            qrFrame.Child = qrInner;
            qrStack.Children.Add(qrFrame);

            _lblQrTag = new TextBlock
            {
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                TextTrimming = TextTrimming.CharacterEllipsis,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(0, 0, 0, 3)
            };
            _lblQrMeta = new TextBlock
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                Foreground = UiTheme.TextMuted,
                TextAlignment = TextAlignment.Center,
                Margin = new Thickness(0, 0, 0, 10)
            };
            qrStack.Children.Add(_lblQrTag);
            qrStack.Children.Add(_lblQrMeta);

            _btnCopySingleUri = UiTheme.CreateSecondaryButton("复制此节点链接");
            _btnCopySingleUri.HorizontalAlignment = HorizontalAlignment.Stretch;
            _btnCopySingleUri.Padding = new Thickness(10, 6, 10, 6);
            _btnCopySingleUri.Click += (s, e) =>
            {
                int idx = _cmbQrNode != null ? _cmbQrNode.SelectedIndex : 0;
                if (idx >= 0 && idx < _uris.Count && !string.IsNullOrEmpty(_uris[idx]))
                    CopyText(_uris[idx], "已复制节点分享链接：" + _nodes[idx].Tag);
            };
            qrStack.Children.Add(_btnCopySingleUri);

            qrCard.Child = qrStack;
            Grid.SetColumn(qrCard, 0);
            mainGrid.Children.Add(qrCard);

            // 右侧：URI / JSON 切换与文本区
            var rightCard = UiTheme.CreateCard(14);
            var rightGrid = new Grid();
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(8) });
            rightGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var tabSwitch = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            _btnTabUri = UiTheme.CreateSecondaryButton("分享链接 (URI)");
            _btnTabUri.Padding = new Thickness(10, 4, 10, 4);
            _btnTabUri.FontSize = 11.5;
            _btnTabUri.Margin = new Thickness(0, 0, 6, 0);
            _btnTabUri.Click += (s, e) => ApplyViewMode(false);

            _btnTabJson = UiTheme.CreateSecondaryButton("sing-box JSON");
            _btnTabJson.Padding = new Thickness(10, 4, 10, 4);
            _btnTabJson.FontSize = 11.5;
            _btnTabJson.Click += (s, e) => ApplyViewMode(true);

            tabSwitch.Children.Add(_btnTabUri);
            tabSwitch.Children.Add(_btnTabJson);

            var rightHeader = UiTheme.CreateSectionHeader(null, "导出内容", "SHARE", tabSwitch);
            Grid.SetRow(rightHeader, 0);
            rightGrid.Children.Add(rightHeader);

            _txtContent = new TextBox
            {
                IsReadOnly = true,
                AcceptsReturn = true,
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = UiTheme.MonoFont,
                FontSize = 11.5,
                Padding = new Thickness(10, 8, 10, 8),
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                Foreground = UiTheme.TextPrimary
            };
            Grid.SetRow(_txtContent, 2);
            rightGrid.Children.Add(_txtContent);

            _lblStatus = new TextBlock
            {
                FontSize = 11.5,
                Foreground = UiTheme.TextSecondary,
                TextWrapping = TextWrapping.Wrap
            };
            _lblStatus.Text = BuildSummaryText();
            Grid.SetRow(_lblStatus, 4);
            rightGrid.Children.Add(_lblStatus);

            rightCard.Child = rightGrid;
            Grid.SetColumn(rightCard, 2);
            mainGrid.Children.Add(rightCard);

            Grid.SetRow(mainGrid, 0);
            root.Children.Add(mainGrid);

            // 底部按钮栏
            var bar = new DockPanel();
            var closeBtn = UiTheme.CreateSecondaryButton("关闭");
            closeBtn.IsCancel = true;
            closeBtn.Padding = new Thickness(14, 6, 14, 6);
            DockPanel.SetDock(closeBtn, Dock.Right);
            bar.Children.Add(closeBtn);

            var leftBtns = new WrapPanel { VerticalAlignment = VerticalAlignment.Center };
            var btnCopyUri = UiTheme.CreatePrimaryButton("复制分享链接");
            btnCopyUri.Padding = new Thickness(14, 6, 14, 6);
            btnCopyUri.Margin = new Thickness(0, 0, 8, 0);
            btnCopyUri.IsEnabled = !string.IsNullOrEmpty(_allUrisText);
            btnCopyUri.Click += (s, e) => CopyText(_allUrisText, string.Format("已复制 {0} 条分享链接。", _okCount));

            var btnCopyB64 = UiTheme.CreateSecondaryButton("复制 Base64 订阅");
            btnCopyB64.Padding = new Thickness(12, 6, 12, 6);
            btnCopyB64.Margin = new Thickness(0, 0, 8, 0);
            btnCopyB64.IsEnabled = !string.IsNullOrEmpty(_base64SubText);
            btnCopyB64.Click += (s, e) => CopyText(_base64SubText, string.Format("已复制 Base64 订阅（含 {0} 个节点）。", _okCount));

            var btnCopyJson = UiTheme.CreateSecondaryButton("复制 JSON");
            btnCopyJson.Padding = new Thickness(12, 6, 12, 6);
            btnCopyJson.Margin = new Thickness(0, 0, 8, 0);
            btnCopyJson.IsEnabled = !string.IsNullOrEmpty(_allJsonText);
            btnCopyJson.Click += (s, e) => CopyText(_allJsonText, "已复制 sing-box JSON 配置。");

            var btnExportTxt = UiTheme.CreateSecondaryButton("导出 .txt");
            btnExportTxt.Padding = new Thickness(12, 6, 12, 6);
            btnExportTxt.Click += (s, e) => ExportToFile();

            leftBtns.Children.Add(btnCopyUri);
            leftBtns.Children.Add(btnCopyB64);
            leftBtns.Children.Add(btnCopyJson);
            leftBtns.Children.Add(btnExportTxt);
            bar.Children.Add(leftBtns);

            Grid.SetRow(bar, 2);
            root.Children.Add(bar);

            Content = root;
        }

        private string BuildSummaryText()
        {
            if (_skippedTags == null || _skippedTags.Count == 0)
            {
                return string.Format("共 {0} 个节点，已全部生成标准分享链接与二维码。", _okCount);
            }
            return string.Format("已生成 {0} 个 URI 链接；跳过 {1} 个暂不支持 URI 的节点（{2}），可切到「sing-box JSON」复制。",
                _okCount, _skippedTags.Count, string.Join("、", _skippedTags.ToArray()));
        }

        private void ApplyViewMode(bool showJson)
        {
            _showingJson = showJson;
            if (showJson)
            {
                _txtContent.Text = _allJsonText;
                _btnTabJson.Background = UiTheme.AccentSoftBg;
                _btnTabJson.BorderBrush = UiTheme.Accent;
                _btnTabJson.Foreground = UiTheme.Accent;
                _btnTabUri.Background = UiTheme.BgCard;
                _btnTabUri.BorderBrush = UiTheme.BorderLight;
                _btnTabUri.Foreground = UiTheme.TextPrimary;
            }
            else
            {
                _txtContent.Text = string.IsNullOrEmpty(_allUrisText)
                    ? "（所选节点暂无通用 URI 标准，请切换至「sing-box JSON」标签复制。）"
                    : _allUrisText;
                _btnTabUri.Background = UiTheme.AccentSoftBg;
                _btnTabUri.BorderBrush = UiTheme.Accent;
                _btnTabUri.Foreground = UiTheme.Accent;
                _btnTabJson.Background = UiTheme.BgCard;
                _btnTabJson.BorderBrush = UiTheme.BorderLight;
                _btnTabJson.Foreground = UiTheme.TextPrimary;
            }
        }

        private void UpdateQrPreview(int index)
        {
            if (index < 0 || index >= _nodes.Count)
            {
                _imgQr.Source = null;
                _lblQrFallback.Text = "无可预览节点";
                _lblQrFallback.Visibility = Visibility.Visible;
                _lblQrTag.Text = "";
                _lblQrMeta.Text = "";
                _btnCopySingleUri.IsEnabled = false;
                return;
            }

            var node = _nodes[index];
            string uri = _uris[index];
            _lblQrTag.Text = node.Tag ?? "";

            if (string.IsNullOrEmpty(uri))
            {
                _imgQr.Source = null;
                _lblQrFallback.Text = string.IsNullOrEmpty(_notes[index])
                    ? "此协议暂不支持二维码分享，请使用 JSON 导出。"
                    : _notes[index];
                _lblQrFallback.Visibility = Visibility.Visible;
                _lblQrMeta.Text = string.Format("{0} · 仅支持 JSON", node.Type);
                _btnCopySingleUri.IsEnabled = false;
                return;
            }

            int byteLen = Encoding.UTF8.GetByteCount(uri);
            _lblQrMeta.Text = string.Format("{0} · {1} bytes", node.Type, byteLen);
            _btnCopySingleUri.IsEnabled = true;

            try
            {
                _imgQr.Source = QrCodeEncoder.RenderToBitmap(uri, 6, 3);
                _lblQrFallback.Visibility = Visibility.Collapsed;
            }
            catch (Exception ex)
            {
                _imgQr.Source = null;
                _lblQrFallback.Text = string.Format("链接过长无法生成二维码（{0} bytes）：\n{1}", byteLen, ex.Message);
                _lblQrFallback.Visibility = Visibility.Visible;
            }
        }

        private void CopyText(string text, string okMsg)
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetText(text);
                _lblStatus.Foreground = UiTheme.Accent;
                _lblStatus.Text = okMsg;
            }
            catch (Exception ex)
            {
                _lblStatus.Foreground = UiTheme.RedText;
                _lblStatus.Text = "复制剪贴板失败：" + ex.Message;
            }
        }

        private void ExportToFile()
        {
            string content = _showingJson ? _allJsonText : _allUrisText;
            if (string.IsNullOrEmpty(content))
            {
                _lblStatus.Text = "当前内容为空，无可导出内容。";
                return;
            }
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Filter = _showingJson ? "JSON 文件 (*.json)|*.json|所有文件 (*.*)|*.*" : "文本文件 (*.txt)|*.txt|所有文件 (*.*)|*.*",
                FileName = _showingJson ? "shared-nodes.json" : "shared-nodes.txt",
                Title = _showingJson ? "导出节点 JSON" : "导出节点分享链接"
            };
            if (dlg.ShowDialog(this) != true) return;
            try
            {
                NodeParser.WriteTextAtomic(dlg.FileName, content);
                _lblStatus.Foreground = UiTheme.Accent;
                _lblStatus.Text = "已导出至：" + dlg.FileName;
            }
            catch (Exception ex)
            {
                _lblStatus.Foreground = UiTheme.RedText;
                _lblStatus.Text = "导出失败：" + ex.Message;
            }
        }
    }
}
