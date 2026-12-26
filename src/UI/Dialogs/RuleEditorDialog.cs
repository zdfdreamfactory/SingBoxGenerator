using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SingBoxMerger
{
    public enum RuleEditorOutcome
    {
        Cancel,
        Save,
        ResetDefault,
        DeleteCustom
    }

    /// <summary>
    /// 通用规则手动编辑弹窗：支持编辑任意内置规则、新建/编辑自定义规则、以及编辑 Android 绕过 TUN 包名列表
    /// </summary>
    internal class RuleEditorDialog : Window
    {
        private static readonly string[] TargetChoices = new[]
        {
            "Direct", "Proxy", "AI", "Finance", "Media", "Telegram", "Game", "Speedtest", "REJECT"
        };

        private static readonly DnsPolicy[] DnsPolicyChoices = new[]
        {
            DnsPolicy.Auto,
            DnsPolicy.LocalNoCache,
            DnsPolicy.Direct,
            DnsPolicy.ProxyAllowFakeIp,
            DnsPolicy.ProxyForceRealIp,
            DnsPolicy.NxDomain,
            DnsPolicy.Skip
        };

        private static readonly string[] MatchKindKeys = new[]
        {
            "domain_suffix", "domain", "ip_cidr", "process_name", "port"
        };

        private static readonly string[] MatchKindLabels = new[]
        {
            "域名后缀 (domain_suffix)",
            "精确域名 (domain)",
            "IP CIDR (ip_cidr)",
            "进程名 (process_name)",
            "端口 (port)"
        };

        private static readonly RuleLayer[] EditableLayers = new[]
        {
            RuleLayer.S1_User, RuleLayer.S2_Block, RuleLayer.S3_Service, RuleLayer.S4_Region
        };

        private readonly bool _isCustomCreate;
        private readonly bool _isCustomExisting;
        private readonly RuleSpec _editingRule;
        private readonly RuleSpec _baselineRule;
        private readonly RuleSetSource _activeRuleSource;
        private readonly CustomUserRule _editingCustom;

        private CheckBox _chkEnabled;
        private ComboBox _cmbLayer;
        private TextBox _txtSummary;
        private ComboBox _cmbMatchKind;
        private ComboBox _cmbTarget;
        private ComboBox _cmbDnsPolicy;
        private TextBox _txtItems;
        private TextBlock _lblItemCount;

        public RuleEditorOutcome Outcome { get; private set; }
        public RuleOverrideEntry ResultOverride { get; private set; }
        public CustomUserRule ResultCustomRule { get; private set; }
        public List<string> ResultPackages { get; private set; }

        /// <summary>编辑现有内置规则或自定义规则</summary>
        public RuleEditorDialog(RuleSpec rule, RuleSpec baselineRule, RuleOverrideEntry existingOverride, CustomUserRule existingCustom, RuleSetSource activeRuleSource)
        {
            _editingRule = rule;
            _baselineRule = baselineRule ?? rule;
            _activeRuleSource = activeRuleSource;
            _editingCustom = existingCustom;
            _isCustomExisting = rule.IsCustomUserRule && existingCustom != null;
            Outcome = RuleEditorOutcome.Cancel;

            Title = _isCustomExisting
                ? string.Format("编辑自定义规则 - {0}", rule.Id)
                : string.Format("编辑内置规则 - {0}", rule.Id);
            InitWindowChrome(560, 560);
            BuildRuleForm(existingOverride);
        }

        /// <summary>新建自定义规则</summary>
        public RuleEditorDialog(string newRuleId)
        {
            _isCustomCreate = true;
            _editingCustom = new CustomUserRule { Id = newRuleId };
            Outcome = RuleEditorOutcome.Cancel;

            Title = string.Format("新增自定义规则 ({0})", newRuleId);
            InitWindowChrome(560, 580);
            BuildRuleForm(null);
        }

        /// <summary>编辑 Android 绕过 TUN 包名列表</summary>
        public RuleEditorDialog(List<string> currentPackages, bool isOverridden)
        {
            Outcome = RuleEditorOutcome.Cancel;

            Title = "编辑 Android 绕过 TUN 包名列表";
            InitWindowChrome(540, 520);
            BuildAndroidPkgForm(currentPackages, isOverridden);
        }

        private void InitWindowChrome(double w, double h)
        {
            Width = w;
            Height = h;
            MinWidth = 460;
            MinHeight = 420;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = UiTheme.BgWindow;
            Foreground = UiTheme.TextPrimary;
            FontFamily = new FontFamily("Segoe UI Variable, Microsoft YaHei UI, Segoe UI");
            FontSize = 12.5;
        }

        private void BuildRuleForm(RuleOverrideEntry existingOverride)
        {
            var root = new Grid { Margin = new Thickness(14) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var topStack = new StackPanel();

            // 头部信息卡
            var infoCard = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var infoStack = new StackPanel();

            if (_isCustomCreate || _isCustomExisting)
            {
                infoStack.Children.Add(new TextBlock
                {
                    Text = _isCustomCreate ? "新建规则将插入所选层级末尾，同时作用于 sing-box、Mihomo 与域名模拟器。" : ("规则 ID：" + _editingCustom.Id),
                    Foreground = UiTheme.TextMuted,
                    FontSize = 11.5,
                    Margin = new Thickness(0, 0, 0, 6)
                });

                var row1 = new Grid { Margin = new Thickness(0, 0, 0, 6) };
                row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
                row1.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.2, GridUnitType.Star) });

                var lCol = new StackPanel();
                lCol.Children.Add(new TextBlock { Text = "所属层级：", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 2) });
                _cmbLayer = new ComboBox { Padding = new Thickness(6, 4, 6, 4) };
                foreach (var ly in EditableLayers) _cmbLayer.Items.Add(RuleSpec.GetLayerTitle(ly));
                int selLayer = Array.IndexOf(EditableLayers, _editingCustom.Layer);
                _cmbLayer.SelectedIndex = selLayer >= 0 ? selLayer : 0;
                lCol.Children.Add(_cmbLayer);
                Grid.SetColumn(lCol, 0);
                row1.Children.Add(lCol);

                var mCol = new StackPanel();
                mCol.Children.Add(new TextBlock { Text = "匹配类型：", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 2) });
                _cmbMatchKind = new ComboBox { Padding = new Thickness(6, 4, 6, 4) };
                foreach (var lbl in MatchKindLabels) _cmbMatchKind.Items.Add(lbl);
                int selMk = Array.IndexOf(MatchKindKeys, _editingCustom.MatchKind);
                _cmbMatchKind.SelectedIndex = selMk >= 0 ? selMk : 0;
                mCol.Children.Add(_cmbMatchKind);
                Grid.SetColumn(mCol, 2);
                row1.Children.Add(mCol);
                infoStack.Children.Add(row1);

                infoStack.Children.Add(new TextBlock { Text = "规则说明（显示在蓝图里）：", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 2) });
                _txtSummary = new TextBox
                {
                    Text = _editingCustom.Summary ?? "",
                    Padding = new Thickness(6, 4, 6, 4),
                    BorderBrush = UiTheme.BorderLight,
                    Margin = new Thickness(0, 0, 0, 6)
                };
                infoStack.Children.Add(_txtSummary);
            }
            else
            {
                infoStack.Children.Add(new TextBlock
                {
                    Text = string.Format("{0}  ·  {1}", RuleSpec.GetLayerTitle(_editingRule.Layer), _editingRule.Summary),
                    FontWeight = FontWeights.Bold,
                    Foreground = UiTheme.TextPrimary,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 0, 0, 4)
                });
                infoStack.Children.Add(new TextBlock
                {
                    Text = string.Format("规则 ID：{0}    |    主匹配类型：{1}", _editingRule.Id, _editingRule.DetectEditableItemKind()),
                    Foreground = UiTheme.TextMuted,
                    FontSize = 11.5,
                    Margin = new Thickness(0, 0, 0, 6)
                });
            }

            _chkEnabled = new CheckBox
            {
                Content = "启用此规则（取消勾选后生成配置时将跳过此规则）",
                IsChecked = _isCustomCreate ? true : (_isCustomExisting ? _editingCustom.Enabled : !_editingRule.IsDisabled),
                FontWeight = FontWeights.SemiBold,
                Margin = new Thickness(0, 0, 0, 8)
            };
            infoStack.Children.Add(_chkEnabled);

            var tGrid = new Grid();
            tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
            tGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.25, GridUnitType.Star) });

            var tCol = new StackPanel();
            tCol.Children.Add(new TextBlock { Text = "出站去向 (Target)：", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 2) });
            _cmbTarget = new ComboBox { Padding = new Thickness(6, 4, 6, 4) };
            foreach (var tc in TargetChoices) _cmbTarget.Items.Add(tc);
            string curTarget = _isCustomCreate
                ? _editingCustom.Target
                : (_isCustomExisting ? _editingCustom.Target : _editingRule.Target);
            int tIdx = Array.FindIndex(TargetChoices, x => string.Equals(x, curTarget, StringComparison.OrdinalIgnoreCase));
            _cmbTarget.SelectedIndex = tIdx >= 0 ? tIdx : 0;
            bool isSystemAction = !_isCustomCreate && !_isCustomExisting &&
                                  (_editingRule.Action == RuleAction.Sniff ||
                                   _editingRule.Action == RuleAction.HijackDns ||
                                   _editingRule.Action == RuleAction.Resolve);
            _cmbTarget.IsEnabled = !isSystemAction;
            tCol.Children.Add(_cmbTarget);
            Grid.SetColumn(tCol, 0);
            tGrid.Children.Add(tCol);

            var dCol = new StackPanel();
            dCol.Children.Add(new TextBlock { Text = "DNS 推导策略：", Foreground = UiTheme.TextMuted, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 2) });
            _cmbDnsPolicy = new ComboBox { Padding = new Thickness(6, 4, 6, 4) };
            foreach (var dp in DnsPolicyChoices) _cmbDnsPolicy.Items.Add(FormatDnsPolicyLabel(dp));
            DnsPolicy curDp = _isCustomCreate
                ? _editingCustom.DnsPolicy
                : (_isCustomExisting ? _editingCustom.DnsPolicy : _editingRule.DnsPolicy);
            int dpIdx = Array.IndexOf(DnsPolicyChoices, curDp);
            _cmbDnsPolicy.SelectedIndex = dpIdx >= 0 ? dpIdx : 0;
            _cmbDnsPolicy.IsEnabled = !isSystemAction;
            dCol.Children.Add(_cmbDnsPolicy);
            Grid.SetColumn(dCol, 2);
            tGrid.Children.Add(dCol);

            infoStack.Children.Add(tGrid);
            infoCard.Child = infoStack;
            topStack.Children.Add(infoCard);
            Grid.SetRow(topStack, 0);
            root.Children.Add(topStack);

            // 中部：多行匹配项编辑器
            var itemsCard = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var itemsGrid = new Grid();
            itemsGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            itemsGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var headerDock = new DockPanel { Margin = new Thickness(0, 0, 0, 6) };
            _lblItemCount = new TextBlock { Foreground = UiTheme.AccentIndigo, FontWeight = FontWeights.SemiBold, FontSize = 11.5 };
            DockPanel.SetDock(_lblItemCount, Dock.Right);
            headerDock.Children.Add(_lblItemCount);
            string kindDesc = (_isCustomCreate || _isCustomExisting)
                ? "匹配项（每行一项，支持 # 注释行）："
                : string.Format("匹配项列表 ({0}，每行一项，支持 # 注释行)：", _editingRule.DetectEditableItemKind());
            headerDock.Children.Add(new TextBlock { Text = kindDesc, FontWeight = FontWeights.SemiBold, Foreground = UiTheme.TextPrimary });
            Grid.SetRow(headerDock, 0);
            itemsGrid.Children.Add(headerDock);

            bool canEditItems = _isCustomCreate || _isCustomExisting || _editingRule.DetectEditableItemKind() != "none";
            var initItems = _isCustomCreate
                ? new List<string>()
                : (_isCustomExisting ? _editingCustom.Items : _editingRule.GetEditableItems());

            _txtItems = new TextBox
            {
                AcceptsReturn = true,
                TextWrapping = TextWrapping.NoWrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
                FontSize = 12,
                Padding = new Thickness(8, 6, 8, 6),
                BorderBrush = UiTheme.BorderLight,
                Background = canEditItems ? UiTheme.BgCard : UiTheme.BgSoft,
                IsReadOnly = !canEditItems,
                Text = canEditItems ? string.Join("\r\n", initItems.ToArray()) : "（此规则为纯系统动作或逻辑开关，无列表匹配项）"
            };
            _txtItems.TextChanged += (s, e) => UpdateItemCount();
            Grid.SetRow(_txtItems, 1);
            itemsGrid.Children.Add(_txtItems);
            itemsCard.Child = itemsGrid;
            Grid.SetRow(itemsCard, 1);
            root.Children.Add(itemsCard);
            UpdateItemCount();

            // 底部按钮栏
            var bar = new DockPanel();
            var rightBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var btnCancel = UiTheme.CreateSecondaryButton("取消");
            btnCancel.IsCancel = true;
            btnCancel.Margin = new Thickness(0, 0, 8, 0);
            rightBtns.Children.Add(btnCancel);

            var btnSave = UiTheme.CreatePrimaryButton("保存规则");
            btnSave.IsDefault = true;
            btnSave.Padding = new Thickness(18, 6, 18, 6);
            btnSave.Click += (s, e) => OnSaveRule(existingOverride, canEditItems);
            rightBtns.Children.Add(btnSave);
            DockPanel.SetDock(rightBtns, Dock.Right);
            bar.Children.Add(rightBtns);

            if (_isCustomExisting)
            {
                var btnDelete = UiTheme.CreateSecondaryButton("删除此自定义规则");
                btnDelete.Foreground = UiTheme.RedText;
                btnDelete.Click += (s, e) =>
                {
                    Outcome = RuleEditorOutcome.DeleteCustom;
                    DialogResult = true;
                    Close();
                };
                bar.Children.Add(btnDelete);
            }
            else if (!_isCustomCreate)
            {
                var btnReset = UiTheme.CreateSecondaryButton("恢复此规则默认");
                btnReset.IsEnabled = existingOverride != null && existingOverride.HasAnyChange();
                btnReset.Click += (s, e) =>
                {
                    Outcome = RuleEditorOutcome.ResetDefault;
                    DialogResult = true;
                    Close();
                };
                bar.Children.Add(btnReset);
            }
            else
            {
                bar.Children.Add(new TextBlock());
            }

            Grid.SetRow(bar, 2);
            root.Children.Add(bar);
            Content = root;
        }

        private void BuildAndroidPkgForm(List<string> currentPackages, bool isOverridden)
        {
            var root = new Grid { Margin = new Thickness(14) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var tip = new TextBlock
            {
                Text = "以下 Android 应用包名将直接绕过 TUN（用于解决地图定位/银行风控/Wi-Fi 认证页问题）。每行一个包名，支持 # 注释：",
                TextWrapping = TextWrapping.Wrap,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 8)
            };
            Grid.SetRow(tip, 0);
            root.Children.Add(tip);

            var card = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(2),
                Padding = new Thickness(10),
                Margin = new Thickness(0, 0, 0, 10)
            };
            var ig = new Grid();
            ig.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            ig.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            _lblItemCount = new TextBlock { Foreground = UiTheme.AccentIndigo, FontWeight = FontWeights.SemiBold, FontSize = 11.5, Margin = new Thickness(0, 0, 0, 4) };
            Grid.SetRow(_lblItemCount, 0);
            ig.Children.Add(_lblItemCount);

            _txtItems = new TextBox
            {
                AcceptsReturn = true,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto,
                FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
                FontSize = 12,
                Padding = new Thickness(8, 6, 8, 6),
                BorderBrush = UiTheme.BorderLight,
                Text = string.Join("\r\n", (currentPackages ?? new List<string>()).ToArray())
            };
            _txtItems.TextChanged += (s, e) => UpdateItemCount();
            Grid.SetRow(_txtItems, 1);
            ig.Children.Add(_txtItems);
            card.Child = ig;
            Grid.SetRow(card, 1);
            root.Children.Add(card);
            UpdateItemCount();

            var bar = new DockPanel();
            var rightBtns = new StackPanel { Orientation = Orientation.Horizontal };
            var btnCancel = UiTheme.CreateSecondaryButton("取消");
            btnCancel.IsCancel = true;
            btnCancel.Margin = new Thickness(0, 0, 8, 0);
            rightBtns.Children.Add(btnCancel);

            var btnSave = UiTheme.CreatePrimaryButton("保存包名列表");
            btnSave.IsDefault = true;
            btnSave.Click += (s, e) =>
            {
                ResultPackages = ParseLines(_txtItems.Text);
                Outcome = RuleEditorOutcome.Save;
                DialogResult = true;
                Close();
            };
            rightBtns.Children.Add(btnSave);
            DockPanel.SetDock(rightBtns, Dock.Right);
            bar.Children.Add(rightBtns);

            var btnReset = UiTheme.CreateSecondaryButton("恢复默认列表");
            btnReset.IsEnabled = isOverridden;
            btnReset.Click += (s, e) =>
            {
                Outcome = RuleEditorOutcome.ResetDefault;
                DialogResult = true;
                Close();
            };
            bar.Children.Add(btnReset);

            Grid.SetRow(bar, 2);
            root.Children.Add(bar);
            Content = root;
        }

        private void OnSaveRule(RuleOverrideEntry existingOverride, bool canEditItems)
        {
            bool enabled = _chkEnabled.IsChecked == true;
            string selectedTarget = _cmbTarget.SelectedIndex >= 0 ? TargetChoices[_cmbTarget.SelectedIndex] : "Direct";
            DnsPolicy selectedDns = _cmbDnsPolicy.SelectedIndex >= 0 ? DnsPolicyChoices[_cmbDnsPolicy.SelectedIndex] : DnsPolicy.Auto;

            if (_isCustomCreate || _isCustomExisting)
            {
                var items = ParseLines(_txtItems.Text);
                if (items.Count == 0)
                {
                    MessageBox.Show("请至少填写一条匹配项（每行一项）。", "提示", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                string mk = _cmbMatchKind.SelectedIndex >= 0 ? MatchKindKeys[_cmbMatchKind.SelectedIndex] : "domain_suffix";
                if (mk == "port")
                {
                    foreach (var pStr in items)
                    {
                        int p;
                        if (!int.TryParse(pStr, out p) || p <= 0 || p > 65535)
                        {
                            MessageBox.Show("端口必须是 1~65535 的整数：" + pStr, "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                    }
                }
                else if (mk == "ip_cidr")
                {
                    foreach (var cStr in items)
                    {
                        if (!IsValidCidrOrIp(cStr))
                        {
                            MessageBox.Show("无效的 IP/CIDR 格式：" + cStr + "\r\n示例：1.2.3.4/32 或 2001:db8::/32", "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                    }
                }

                RuleLayer ly = _cmbLayer.SelectedIndex >= 0 ? EditableLayers[_cmbLayer.SelectedIndex] : RuleLayer.S1_User;
                ResultCustomRule = new CustomUserRule
                {
                    Id = _editingCustom.Id,
                    Enabled = enabled,
                    Layer = ly,
                    Summary = string.IsNullOrWhiteSpace(_txtSummary.Text) ? ("自定义规则 " + _editingCustom.Id) : _txtSummary.Text.Trim(),
                    MatchKind = mk,
                    Items = items,
                    Target = selectedTarget,
                    DnsPolicy = selectedDns
                };
                Outcome = RuleEditorOutcome.Save;
                DialogResult = true;
                Close();
                return;
            }

            // 编辑内置规则 -> 与内置原始基线对比生成增量 RuleOverrideEntry（改回默认时自动清除脏标记）
            var entry = existingOverride != null ? existingOverride.Clone() : new RuleOverrideEntry { RuleId = _editingRule.Id };
            var baseRule = _baselineRule ?? _editingRule;

            // 禁用状态
            if (!enabled) entry.Enabled = false;
            else entry.Enabled = null;

            // 出站去向
            if (_cmbTarget.IsEnabled)
            {
                if (!string.Equals(selectedTarget, baseRule.Target, StringComparison.OrdinalIgnoreCase))
                    entry.TargetOverride = selectedTarget;
                else
                    entry.TargetOverride = null;
            }

            // DNS 策略
            if (_cmbDnsPolicy.IsEnabled)
            {
                if (selectedDns != baseRule.DnsPolicy)
                    entry.DnsPolicyOverride = selectedDns;
                else
                    entry.DnsPolicyOverride = null;
            }

            // 匹配项列表
            if (canEditItems)
            {
                var newItems = ParseLines(_txtItems.Text);
                string itemKind = _editingRule.DetectEditableItemKind();
                if (itemKind == "port")
                {
                    foreach (var pStr in newItems)
                    {
                        int p;
                        if (!int.TryParse(pStr, out p) || p <= 0 || p > 65535)
                        {
                            MessageBox.Show("端口必须是 1~65535 的整数：" + pStr, "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                    }
                }
                else if (itemKind == "ip_cidr")
                {
                    foreach (var cStr in newItems)
                    {
                        if (!IsValidCidrOrIp(cStr))
                        {
                            MessageBox.Show("无效的 IP/CIDR 格式：" + cStr + "\r\n示例：17.0.0.0/8 或 2001:db8::/32", "输入有误", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                    }
                }
                else if (itemKind == "rule_set")
                {
                    foreach (var rs in newItems)
                    {
                        if (!RuleCatalog.RemoteSets.ContainsKey(rs))
                        {
                            MessageBox.Show("未注册的规则集名称：" + rs + "\r\n可用名称：" + string.Join(", ", RuleCatalog.RemoteSets.Keys.ToArray()),
                                "规则集无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                        if (RuleCatalog.IsSagerNetOfficial(_activeRuleSource) && string.IsNullOrEmpty(RuleCatalog.RemoteSets[rs].SagerNetName))
                        {
                            MessageBox.Show("当前选择的是 SagerNet 官方规则源，不包含规则集：" + rs,
                                "规则源不兼容", MessageBoxButton.OK, MessageBoxImage.Warning);
                            return;
                        }
                    }
                }

                var origItems = baseRule.GetEditableItems();
                if (!ListsEqual(origItems, newItems))
                    entry.CustomItems = newItems;
                else
                    entry.CustomItems = null;
            }

            ResultOverride = entry;
            Outcome = RuleEditorOutcome.Save;
            DialogResult = true;
            Close();
        }

        private static bool IsValidCidrOrIp(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return false;
            string s = raw.Trim();
            int slash = s.IndexOf('/');
            if (slash < 0)
            {
                System.Net.IPAddress ipOnly;
                return System.Net.IPAddress.TryParse(s, out ipOnly);
            }
            System.Net.IPAddress ip;
            int prefix;
            if (!System.Net.IPAddress.TryParse(s.Substring(0, slash), out ip)) return false;
            if (!int.TryParse(s.Substring(slash + 1), out prefix)) return false;
            int maxBits = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
            return prefix >= 0 && prefix <= maxBits;
        }

        private void UpdateItemCount()
        {
            if (_lblItemCount == null || _txtItems == null) return;
            var count = _txtItems.IsReadOnly ? 0 : ParseLines(_txtItems.Text).Count;
            _lblItemCount.Text = string.Format("共 {0} 项", count);
        }

        private static List<string> ParseLines(string text)
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            if (string.IsNullOrEmpty(text)) return result;
            foreach (var raw in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                string line = raw.Trim();
                if (string.IsNullOrEmpty(line) || line.StartsWith("#") || line.StartsWith("//")) continue;
                if (line.StartsWith("*.")) line = line.Substring(2);
                else if (line.StartsWith(".")) line = line.Substring(1);
                if (!string.IsNullOrEmpty(line) && seen.Add(line))
                    result.Add(line);
            }
            return result;
        }

        private static bool ListsEqual(List<string> a, List<string> b)
        {
            if (a.Count != b.Count) return false;
            for (int i = 0; i < a.Count; i++)
            {
                if (!string.Equals(a[i], b[i], StringComparison.OrdinalIgnoreCase)) return false;
            }
            return true;
        }

        private static string FormatDnsPolicyLabel(DnsPolicy dp)
        {
            switch (dp)
            {
                case DnsPolicy.Auto: return "Auto (按出站自动推导)";
                case DnsPolicy.LocalNoCache: return "LocalNoCache (本地 DHCP · 不缓存)";
                case DnsPolicy.Direct: return "Direct (国内 DoH · 真实 IP)";
                case DnsPolicy.ProxyAllowFakeIp: return "ProxyAllowFakeIp (海外 / FakeIP)";
                case DnsPolicy.ProxyForceRealIp: return "ProxyForceRealIp (海外 · 强制真实 IP)";
                case DnsPolicy.NxDomain: return "NxDomain (DNS 拦截)";
                case DnsPolicy.Skip: return "Skip (跳过 DNS 规则)";
                default: return dp.ToString();
            }
        }
    }
}
