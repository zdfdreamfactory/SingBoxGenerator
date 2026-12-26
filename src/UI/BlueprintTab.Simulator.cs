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
    internal partial class BlueprintTab
    {
        private Border BuildSimulatorCard()
        {
            var card = UiTheme.CreateCard(14);
            var stack = new StackPanel();

            stack.Children.Add(UiTheme.CreateSectionHeader(null, "实时路由模拟器", "TRACE"));
            stack.Children.Add(new TextBlock
            {
                Text = "输入域名、URL、IP 或进程名，即时推演 DNS → 命中规则 → 最终出站三段链路：",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });

            var inputGrid = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            inputGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            inputGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
            inputGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            _txtTestDomain = new TextBox
            {
                Text = "challenges.cloudflare.com",
                Padding = new Thickness(9, 6, 9, 6),
                BorderBrush = UiTheme.BorderLight,
                Background = UiTheme.BgSoft,
                FontFamily = UiTheme.MonoFont,
                FontSize = 12
            };
            _txtTestDomain.KeyDown += (s, e) => { if (e.Key == Key.Enter) RunSimulation(); };
            Grid.SetColumn(_txtTestDomain, 0);
            inputGrid.Children.Add(_txtTestDomain);

            var btnTest = UiTheme.CreatePrimaryButton("模拟匹配");
            btnTest.Padding = new Thickness(13, 6, 13, 6);
            btnTest.Click += (s, e) => RunSimulation();
            Grid.SetColumn(btnTest, 2);
            inputGrid.Children.Add(btnTest);
            stack.Children.Add(inputGrid);

            var chips = new WrapPanel { Margin = new Thickness(0, 0, 0, 12) };
            string[] samples = new[]
            {
                "chatgpt.com", "challenges.cloudflare.com", "deepseek.com", "fast.com",
                "paypal.com", "doubleclick.net", "Weixin.exe", "gspe1-ssl.ls.apple.com", "192.168.1.1"
            };
            foreach (var sample in samples)
            {
                string captured = sample;
                var chip = new Button
                {
                    Content = captured,
                    Background = UiTheme.BgSoft,
                    Foreground = UiTheme.TextSecondary,
                    BorderBrush = UiTheme.BorderLight,
                    BorderThickness = new Thickness(1),
                    Padding = new Thickness(7, 2, 7, 2),
                    Margin = new Thickness(0, 0, 5, 5),
                    FontFamily = UiTheme.MonoFont,
                    FontSize = 10.5,
                    Cursor = Cursors.Hand
                };
                chip.Click += (s, e) => { _txtTestDomain.Text = captured; RunSimulation(); };
                chips.Children.Add(chip);
            }
            stack.Children.Add(chips);

            // Stitch 3-stage trace result cards
            var traceStack = new StackPanel();
            _lblSimDns = new TextBlock { FontFamily = UiTheme.MonoFont, FontSize = 11.5, Foreground = UiTheme.TextPrimary, TextWrapping = TextWrapping.Wrap };
            traceStack.Children.Add(BuildTraceStepCard("1. DNS 解析结果", _lblSimDns));

            _lblSimLayer = new TextBlock { FontSize = 11.5, Foreground = UiTheme.TextPrimary, TextWrapping = TextWrapping.Wrap };
            _lblSimDetail = new TextBlock { FontSize = 11, Foreground = UiTheme.TextMuted, Margin = new Thickness(0, 3, 0, 0), TextWrapping = TextWrapping.Wrap };
            var step2Content = new StackPanel();
            step2Content.Children.Add(_lblSimLayer);
            step2Content.Children.Add(_lblSimDetail);
            traceStack.Children.Add(BuildTraceStepCard("2. 命中路由规则", step2Content));

            var step3Content = new StackPanel();
            var step3Dock = new DockPanel();
            _simTargetBadgeText = new TextBlock
            {
                Text = "Proxy",
                FontFamily = UiTheme.MonoFont,
                FontSize = 11,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.Accent
            };
            _simTargetBadge = new Border
            {
                Background = UiTheme.AccentSoftBg,
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(9, 2, 9, 2),
                VerticalAlignment = VerticalAlignment.Center,
                Child = _simTargetBadgeText
            };
            DockPanel.SetDock(_simTargetBadge, Dock.Right);
            step3Dock.Children.Add(_simTargetBadge);
            _lblSimHeadline = new TextBlock
            {
                FontFamily = UiTheme.MonoFont,
                FontSize = 12.5,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 8, 0)
            };
            step3Dock.Children.Add(_lblSimHeadline);
            step3Content.Children.Add(step3Dock);
            _lblSimRemoteSets = new TextBlock { FontSize = 11, Foreground = UiTheme.TextMuted, Margin = new Thickness(0, 5, 0, 0), TextWrapping = TextWrapping.Wrap };
            step3Content.Children.Add(_lblSimRemoteSets);

            _resultCard = BuildTraceStepCard("3. 最终出站出口", step3Content);
            traceStack.Children.Add(_resultCard);
            stack.Children.Add(traceStack);

            stack.Children.Add(new TextBlock
            {
                Text = "提示：内联名单与自定义规则均为精确命中；点击「同步 .srs」缓存规则集后可调用 sing-box 离线精确匹配远程库。",
                Foreground = UiTheme.TextMuted,
                FontSize = 11,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 8, 0, 0)
            });

            card.Child = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = stack
            };
            return card;
        }

        private static Border BuildTraceStepCard(string stepTitle, UIElement body)
        {
            var box = new Border
            {
                Background = UiTheme.BgSoft,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(11, 9, 11, 9),
                Margin = new Thickness(0, 0, 0, 8)
            };
            var sp = new StackPanel();
            sp.Children.Add(new TextBlock
            {
                Text = stepTitle,
                FontFamily = UiTheme.MonoFont,
                FontSize = 10.5,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextMuted,
                Margin = new Thickness(0, 0, 0, 4)
            });
            sp.Children.Add(body);
            box.Child = sp;
            return box;
        }

        private void RunSimulation()
        {
            if (_simPipeline == null) return;
            string q = (_txtTestDomain.Text ?? "").Trim();
            if (string.IsNullOrEmpty(q)) return;

            string sbExe = _getSingBoxPath();
            string localRsDir = Path.Combine(_appDir, "rulesets");
            bool hasLocalSrs = Directory.Exists(localRsDir) &&
                               !string.IsNullOrEmpty(sbExe) &&
                               File.Exists(sbExe) &&
                               Directory.GetFiles(localRsDir, "*.srs").Length > 0;

            int mySerial = System.Threading.Interlocked.Increment(ref _simSerial);
            if (!hasLocalSrs)
            {
                ApplySimulationResult(RuleSimulator.Simulate(q, _simPipeline, null, null));
                return;
            }

            // 本地存在缓存 .srs 时异步调用 sing-box rule-set match，绝不阻塞 UI 线程
            _lblSimHeadline.Text = q + "  （匹配本地规则集中…）";
            _lblSimHeadline.Foreground = UiTheme.TextMuted;
            var pipeSnap = _simPipeline;
            System.Threading.ThreadPool.QueueUserWorkItem(_ =>
            {
                var res = RuleSimulator.Simulate(q, pipeSnap, sbExe, localRsDir);
                _owner.Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_isClosing() || mySerial != _simSerial) return;
                    ApplySimulationResult(res);
                }));
            });
        }

        private void ApplySimulationResult(SimulationResult res)
        {
            _lblSimHeadline.Text = res.Input;
            _lblSimHeadline.Foreground = UiTheme.TextPrimary;
            if (_simTargetBadge != null && _simTargetBadgeText != null)
            {
                _simTargetBadgeText.Text = res.Target;
                _simTargetBadgeText.Foreground = UiTheme.GetTargetFg(res.Target);
                _simTargetBadge.Background = UiTheme.GetTargetBg(res.Target);
            }
            if (_resultCard != null)
                _resultCard.BorderBrush = UiTheme.GetTargetFg(res.Target);
            _lblSimLayer.Text = string.Format("{0}  ·  {1}", RuleSpec.GetLayerTitle(res.Layer), res.RuleSummary);
            _lblSimDns.Text = res.DnsTarget;
            _lblSimDetail.Text = string.Format("匹配依据：{0}", res.MatchDetail);

            if (res.SkippedRemoteRuleSets.Count > 0)
            {
                _lblSimRemoteSets.Text = "途经未本地缓存的远程规则集：\r\n  " + string.Join("\r\n  ", res.SkippedRemoteRuleSets.ToArray());
                _lblSimRemoteSets.Visibility = Visibility.Visible;
            }
            else
            {
                _lblSimRemoteSets.Visibility = Visibility.Collapsed;
            }
        }
    }
}
