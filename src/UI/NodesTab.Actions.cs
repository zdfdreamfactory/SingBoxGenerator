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
    internal partial class NodesTab
    {
        private void OnNodeListDoubleClick(object sender, MouseButtonEventArgs e)
        {
            DependencyObject dep = e.OriginalSource as DependencyObject;
            while (dep != null && !(dep is ListViewItem))
            {
                if (dep is System.Windows.Controls.Primitives.ButtonBase) return;
                dep = (dep is Visual || dep is System.Windows.Media.Media3D.Visual3D)
                    ? VisualTreeHelper.GetParent(dep)
                    : LogicalTreeHelper.GetParent(dep);
            }
            if (dep is ListViewItem) EditSelectedNode();
        }

        private void OpenAddNodeDialog()
        {
            var dlg = new AddNodeDialog(null) { Owner = _owner };
            _setModalOpen(true);
            bool? res;
            try { res = dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
            if (res == true && dlg.ResultNode != null)
            {
                _nodes.Add(dlg.ResultNode);
                RefreshDeduplicatedNodes();
                _saveNodes();
                _log(string.Format("已手动添加节点：{0} ({1})", dlg.ResultNode.Tag, dlg.ResultNode.Type));
            }
        }

        private void EditSelectedNode()
        {
            var selected = _nodeListView.SelectedItem as ParsedNode;
            if (selected == null)
            {
                _log("[提示] 请先在列表中选中一个节点再编辑。");
                return;
            }
            var dlg = new AddNodeDialog(selected) { Owner = _owner };
            _setModalOpen(true);
            bool? res;
            try { res = dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
            if (res == true && dlg.ResultNode != null)
            {
                dlg.ResultNode.Selected = selected.Selected;
                int curIdx = _nodes.IndexOf(selected);
                if (curIdx >= 0) _nodes[curIdx] = dlg.ResultNode;
                else _nodes.Add(dlg.ResultNode);
                RefreshDeduplicatedNodes();
                _saveNodes();
                _log(string.Format("已更新节点：{0} ({1})", dlg.ResultNode.Tag, dlg.ResultNode.Type));
            }
        }

        private List<ParsedNode> GetNodesForShare()
        {
            var targets = new List<ParsedNode>();
            if (_nodeListView != null && _nodeListView.SelectedItems.Count > 0)
            {
                foreach (var item in _nodeListView.SelectedItems)
                {
                    var pn = item as ParsedNode;
                    if (pn != null) targets.Add(pn);
                }
            }
            if (targets.Count == 0)
            {
                for (int i = 0; i < _nodes.Count; i++)
                {
                    if (_nodes[i] != null && _nodes[i].Selected) targets.Add(_nodes[i]);
                }
            }
            return targets;
        }

        private void ShareSelectedNodes()
        {
            var targets = GetNodesForShare();
            if (targets.Count == 0)
            {
                _log("[提示] 请先在列表中选中或勾选至少一个节点再分享。");
                return;
            }
            var dlg = new NodeShareDialog(_owner, targets);
            _setModalOpen(true);
            try { dlg.ShowDialog(); }
            finally { _setModalOpen(false); }
        }

        private void CopySelectedNodeUris()
        {
            var targets = GetNodesForShare();
            if (targets.Count == 0)
            {
                _log("[提示] 请先在列表中选中或勾选至少一个节点。");
                return;
            }
            var lines = new List<string>();
            var skipped = new List<string>();
            for (int i = 0; i < targets.Count; i++)
            {
                string uri, note;
                if (NodeShareSerializer.TrySerializeToUri(targets[i], out uri, out note))
                    lines.Add(uri);
                else
                    skipped.Add(targets[i].Tag ?? "未命名");
            }
            if (lines.Count == 0)
            {
                _log("[提示] 所选节点暂无通用 URI 标准，请点击「分享」切换至 sing-box JSON 复制。");
                return;
            }
            try
            {
                Clipboard.SetText(string.Join("\r\n", lines.ToArray()));
                if (skipped.Count > 0)
                    _log(string.Format("已复制 {0} 条分享链接（跳过 {1} 个暂不支持 URI 的节点：{2}）。",
                        lines.Count, skipped.Count, string.Join("、", skipped.ToArray())));
                else
                    _log(string.Format("已复制 {0} 条节点分享链接到剪贴板。", lines.Count));
            }
            catch (Exception ex)
            {
                _log("[警告] 写入剪贴板失败：" + ex.Message);
            }
        }

        private void MoveSelectedNode(int delta)
        {
            var selected = _nodeListView.SelectedItem as ParsedNode;
            if (selected == null) return;
            int viewIdx = _nodeListView.Items.IndexOf(selected);
            int targetViewIdx = viewIdx + delta;
            if (viewIdx < 0 || targetViewIdx < 0 || targetViewIdx >= _nodeListView.Items.Count) return;

            var neighbor = _nodeListView.Items[targetViewIdx] as ParsedNode;
            if (neighbor == null) return;
            int fromIdx = _nodes.IndexOf(selected);
            int toIdx = _nodes.IndexOf(neighbor);
            if (fromIdx < 0 || toIdx < 0 || fromIdx == toIdx) return;

            _nodes.Move(fromIdx, toIdx);
            _nodeListView.SelectedItem = selected;
            _nodeListView.ScrollIntoView(selected);
            _saveNodes();
        }

        private void BrowseNodeFiles()
        {
            var dlg = new Microsoft.Win32.OpenFileDialog
            {
                Multiselect = true,
                Filter = "节点文件 (*.json;*.yaml;*.yml;*.txt;*.conf)|*.json;*.yaml;*.yml;*.txt;*.conf|所有文件 (*.*)|*.*",
                Title = "选择一个或多个包含代理节点的文件"
            };
            if (dlg.ShowDialog() == true) ImportNodeFiles(dlg.FileNames);
        }

        private void PasteAndParseClipboard()
        {
            try
            {
                if (!Clipboard.ContainsText())
                {
                    _log("[提示] 剪贴板中没有文本内容。");
                    return;
                }
                _pasteInput.Text = Clipboard.GetText();
                ParseFromTextBox();
            }
            catch (Exception ex)
            {
                _log("[警告] 读取剪贴板失败：" + ex.Message);
            }
        }

        private void ParseFromTextBox()
        {
            string text = _pasteInput.Text;
            if (string.IsNullOrWhiteSpace(text))
            {
                _log("[提示] 文本框为空，请先粘贴节点 JSON 或分享链接。");
                return;
            }
            var warnings = new List<string>();
            var parsed = NodeParser.ParseText(text, "手动粘贴", warnings);
            int added, stripped, skippedDup;
            MergeParsedNodes(parsed, warnings, out added, out stripped, out skippedDup);
            _log(string.Format("文本解析完成：新增 {0} 个节点，跳过重复 {1} 个，剔除假节点 {2} 个，当前共 {3} 个节点。",
                added, skippedDup, stripped, _nodes.Count));
            foreach (var w in warnings) _log("  [提示] " + w);
            if (parsed.Count > 0) _pasteInput.Clear();
        }

        private void FetchSubscriptionInteractive()
        {
            if (_isFetching) return;
            string url = LastSubUrl;
            if (string.IsNullOrWhiteSpace(url))
            {
                var dlg = new Window
                {
                    Title = "从 HTTP/HTTPS 订阅链接拉取节点",
                    Width = 480,
                    Height = 165,
                    WindowStartupLocation = WindowStartupLocation.CenterOwner,
                    Owner = _owner,
                    ResizeMode = ResizeMode.NoResize,
                    Background = UiTheme.BgWindow,
                    Foreground = UiTheme.TextPrimary,
                    FontFamily = _owner.FontFamily,
                    FontSize = 12.5
                };

                var stack = new StackPanel { Margin = new Thickness(14) };
                stack.Children.Add(new TextBlock { Text = "请输入订阅链接（支持 Base64 / 分享链接 / sing-box JSON / Clash YAML）：", Margin = new Thickness(0, 0, 0, 6) });
                var tbUrl = new TextBox { Padding = new Thickness(7, 5, 7, 5), BorderBrush = UiTheme.BorderLight, Text = "" };
                stack.Children.Add(tbUrl);

                var bar = new DockPanel { Margin = new Thickness(0, 12, 0, 0) };
                var btnCancel = UiTheme.CreateSecondaryButton("取消");
                btnCancel.IsCancel = true;
                btnCancel.Margin = new Thickness(8, 0, 0, 0);
                DockPanel.SetDock(btnCancel, Dock.Right);
                bar.Children.Add(btnCancel);

                var btnOk = UiTheme.CreatePrimaryButton("开始拉取");
                btnOk.IsDefault = true;
                btnOk.Click += (s, e) => { dlg.DialogResult = true; dlg.Close(); };
                DockPanel.SetDock(btnOk, Dock.Right);
                bar.Children.Add(btnOk);
                stack.Children.Add(bar);

                dlg.Content = stack;
                _setModalOpen(true);
                bool? shown;
                try { shown = dlg.ShowDialog(); }
                finally { _setModalOpen(false); }
                if (shown != true) return;
                url = (tbUrl.Text ?? "").Trim();
            }

            if (!url.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                !url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                _log("[错误] 订阅链接必须以 http:// 或 https:// 开头。");
                return;
            }

            LastSubUrl = url;
            _saveSettings();
            _isFetching = true;
            _btnFetchSub.IsEnabled = false;
            _btnFetchSub.Content = "拉取中…";
            _log("正在拉取订阅：" + url);

            System.Threading.ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    string body = NodeParser.FetchSubscriptionText(url);
                    var warnings = new List<string>();
                    var parsed = NodeParser.ParseText(body, "订阅拉取", warnings);
                    _owner.Dispatcher.BeginInvoke(new Action(() =>
                    {
                        _isFetching = false;
                        _btnFetchSub.IsEnabled = true;
                        _btnFetchSub.Content = "刷新订阅";
                        if (_isClosing()) return;

                        int added, stripped, skippedDup;
                        MergeParsedNodes(parsed, warnings, out added, out stripped, out skippedDup);
                        _log(string.Format("订阅拉取完成：新增 {0} 个节点，跳过重复 {1} 个，剔除假节点 {2} 个，当前共 {3} 个节点。",
                            added, skippedDup, stripped, _nodes.Count));
                        foreach (var w in warnings) _log("  [提示] " + w);
                    }));
                }
                catch (Exception ex)
                {
                    string errCopy = ex.Message;
                    _owner.Dispatcher.BeginInvoke(new Action(() =>
                    {
                        _isFetching = false;
                        _btnFetchSub.IsEnabled = true;
                        _btnFetchSub.Content = "刷新订阅";
                        if (!_isClosing()) _log("[错误] 拉取订阅失败：" + errCopy);
                    }));
                }
            });
        }

        private sealed class PingJob
        {
            public ParsedNode Node;
            public bool IsUdpOnly;
            public bool HasHostPort;
            public string Host;
            public int Port;
            public int? LatencyMs;
            public string LatencyText;
            public int Status;
        }

        private void TestAllNodesLatencyAsync()
        {
            if (_isPinging) return;
            if (_nodes.Count == 0)
            {
                _log("[提示] 节点列表为空，请先添加节点再测速。");
                return;
            }

            _isPinging = true;
            _btnPing.IsEnabled = false;
            _btnPing.Content = "测速中…";

            var jobs = new List<PingJob>(_nodes.Count);
            foreach (var n in _nodes)
            {
                n.Latency = "测速中…";
                n.LatencyMs = null;
                string rawType = n.Raw != null ? NodeParser.GetStr(n.Raw, "type").ToLowerInvariant() : "";
                bool isUdpOnly = rawType == "hysteria2" || rawType == "hysteria" || rawType == "tuic" || rawType == "wireguard" ||
                                 (rawType == "naive" && NodeParser.GetBool(n.Raw, "quic", false));
                string host = "";
                int port = 0;
                bool hasHp = !isUdpOnly && NodeParser.TryGetHostPort(n, out host, out port);
                jobs.Add(new PingJob
                {
                    Node = n, IsUdpOnly = isUdpOnly, HasHostPort = hasHp, Host = host, Port = port
                });
            }
            _nodeListView.Items.Refresh();
            _log(string.Format("开始并发 TCP 延迟测试（共 {0} 个节点，最多 20 并发，超时 3 秒）…", jobs.Count));

            int nextIdx = -1;
            int remaining = jobs.Count;
            int workerCount = Math.Min(20, jobs.Count);

            Action onAllDone = () =>
            {
                _owner.Dispatcher.BeginInvoke(new Action(() =>
                {
                    if (_isClosing()) return;
                    var activeSet = new HashSet<ParsedNode>(_nodes);
                    int okCount = 0, udpSkipCount = 0, failCount = 0;
                    foreach (var job in jobs)
                    {
                        if (!activeSet.Contains(job.Node)) continue;
                        job.Node.LatencyMs = job.LatencyMs;
                        job.Node.Latency = job.LatencyText;
                        if (job.Status == 0) okCount++;
                        else if (job.Status == 1) udpSkipCount++;
                        else failCount++;
                    }
                    if (!_isModalOpen())
                    {
                        var sorted = _nodes
                            .OrderBy(n => n.LatencyMs.HasValue ? 0 : ((n.Latency == "UDP协议" || n.Latency == "跳过") ? 1 : 2))
                            .ThenBy(n => n.LatencyMs ?? int.MaxValue)
                            .ToList();
                        for (int targetIdx = 0; targetIdx < sorted.Count; targetIdx++)
                        {
                            int curIdx = _nodes.IndexOf(sorted[targetIdx]);
                            if (curIdx >= 0 && curIdx != targetIdx)
                                _nodes.Move(curIdx, targetIdx);
                        }
                    }
                    _nodeListView.Items.Refresh();
                    _saveNodes();
                    _isPinging = false;
                    _btnPing.IsEnabled = true;
                    _btnPing.Content = "TCP 测速";
                    _log(string.Format("TCP 测速完成：{0} 个可用，{1} 个 UDP/Endpoint 已跳过，{2} 个超时/异常。", okCount, udpSkipCount, failCount));

                    if (failCount > 0 && !_isModalOpen() && !_isClosing())
                    {
                        MessageBoxResult uncheck;
                        _setModalOpen(true);
                        try
                        {
                            uncheck = MessageBox.Show(
                                _owner,
                                string.Format("测速完成：{0} 个可用，{1} 个超时/异常。\r\n是否自动取消勾选超时/异常的节点？", okCount, failCount),
                                "TCP 测速结果", MessageBoxButton.YesNo, MessageBoxImage.Question);
                        }
                        finally { _setModalOpen(false); }
                        if (uncheck == MessageBoxResult.Yes)
                        {
                            foreach (var n in _nodes)
                            {
                                if (!n.LatencyMs.HasValue && (n.Latency == "超时" || n.Latency == "异常")) n.Selected = false;
                            }
                            _nodeListView.Items.Refresh();
                            UpdateNodeCount();
                            _saveNodes();
                            _log("已取消勾选所有超时/异常节点。");
                        }
                    }
                }));
            };

            for (int w = 0; w < workerCount; w++)
            {
                System.Threading.ThreadPool.QueueUserWorkItem(_ =>
                {
                    while (!_isClosing())
                    {
                        int i = System.Threading.Interlocked.Increment(ref nextIdx);
                        if (i >= jobs.Count) break;
                        var job = jobs[i];
                        try
                        {
                            if (job.IsUdpOnly)
                            {
                                job.LatencyMs = null;
                                job.LatencyText = "UDP协议";
                                job.Status = 1;
                            }
                            else if (!job.HasHostPort)
                            {
                                job.LatencyMs = null;
                                job.LatencyText = "跳过";
                                job.Status = 1;
                            }
                            else
                            {
                                int ms = NodeParser.TestTcpLatencyMs(job.Host, job.Port, 3000);
                                if (ms > 0) { job.LatencyMs = ms; job.LatencyText = ms + " ms"; job.Status = 0; }
                                else { job.LatencyMs = null; job.LatencyText = "超时"; job.Status = 2; }
                            }
                        }
                        catch { job.LatencyMs = null; job.LatencyText = "异常"; job.Status = 2; }
                        finally
                        {
                            if (System.Threading.Interlocked.Decrement(ref remaining) == 0 && !_isClosing()) onAllDone();
                        }
                    }
                });
            }
        }

        private void ExportNodesBackup()
        {
            if (_nodes.Count == 0) { _log("[提示] 当前没有可导出的节点。"); return; }
            var dlg = new Microsoft.Win32.SaveFileDialog
            {
                Title = "导出节点库备份 (sing-box JSON)",
                Filter = "JSON 文件 (*.json)|*.json",
                FileName = string.Format("singbox-nodes-backup-{0:yyyyMMdd}.json", DateTime.Now),
                InitialDirectory = _appDir
            };
            if (dlg.ShowDialog() != true) return;
            try
            {
                NodeParser.SaveNodesToFile(dlg.FileName, _nodes);
                _log(string.Format("已导出 {0} 个节点备份到：{1}", _nodes.Count, dlg.FileName));
            }
            catch (Exception ex)
            {
                MessageBox.Show("导出备份失败：" + ex.Message, "错误", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void MergeParsedNodes(List<ParsedNode> parsed, List<string> warnings, out int added, out int stripped, out int skippedDup)
        {
            added = 0; stripped = 0; skippedDup = 0;
            bool autoStrip = _getAutoStripDummy();
            var existingFp = new HashSet<string>(
                _nodes.Select(NodeParser.GetNodeFingerprint).Where(fp => !string.IsNullOrEmpty(fp)),
                StringComparer.OrdinalIgnoreCase);

            foreach (var n in parsed)
            {
                string reason;
                if (autoStrip && NodeParser.IsTemplateOrDummyNode(n, out reason))
                {
                    stripped++;
                    warnings.Add(string.Format("已自动剔除 [{0}]（{1}）", n.Tag, reason));
                    continue;
                }
                string fp = NodeParser.GetNodeFingerprint(n);
                if (!string.IsNullOrEmpty(fp) && !existingFp.Add(fp))
                {
                    skippedDup++;
                    continue;
                }
                _nodes.Add(n);
                added++;
            }

            RefreshDeduplicatedNodes();
            _saveNodes();
        }

        private void RefreshDeduplicatedNodes()
        {
            var list = _nodes.ToList();
            NodeParser.DeduplicateTags(list);
            _nodeListView.Items.Refresh();
            UpdateNodeCount();
        }

        private void SetAllNodesSelected(bool selected)
        {
            foreach (var n in _nodes) n.Selected = selected;
            _nodeListView.Items.Refresh();
            _saveNodes();
            UpdateNodeCount();
        }

        private void StripTemplateNodesFromList()
        {
            int removed = 0;
            for (int i = _nodes.Count - 1; i >= 0; i--)
            {
                string reason;
                if (NodeParser.IsTemplateOrDummyNode(_nodes[i], out reason))
                {
                    _log(string.Format("  [已剔除] {0}（{1}）", _nodes[i].Tag, reason));
                    _nodes.RemoveAt(i);
                    removed++;
                }
            }
            _saveNodes();
            UpdateNodeCount();
            _log(removed > 0
                ? string.Format("清理完成：共剔除 {0} 个假节点，剩余 {1} 个有效节点。", removed, _nodes.Count)
                : "当前列表中未检测到假节点。");
        }

        private void DeduplicateExistingNodes()
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int removed = 0;
            for (int i = 0; i < _nodes.Count; )
            {
                string fp = NodeParser.GetNodeFingerprint(_nodes[i]);
                if (!string.IsNullOrEmpty(fp) && !seen.Add(fp))
                {
                    _nodes.RemoveAt(i);
                    removed++;
                }
                else i++;
            }
            _saveNodes();
            UpdateNodeCount();
            _log(removed > 0
                ? string.Format("去重完成：移除了 {0} 个重复节点，剩余 {1} 个唯一节点。", removed, _nodes.Count)
                : "当前列表中没有重复节点。");
        }

        private void ClearAllNodes()
        {
            if (_nodes.Count == 0) return;
            var confirm = MessageBox.Show(
                string.Format("确定要清空当前全部 {0} 个节点吗？此操作不可撤销。", _nodes.Count),
                "确认清空节点", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;
            _nodes.Clear();
            _saveNodes();
            UpdateNodeCount();
            _log("已清空节点列表。");
        }

        private void DeleteSelectedNodes()
        {
            var toDelete = _nodeListView.SelectedItems.Cast<ParsedNode>().ToList();
            if (toDelete.Count == 0)
            {
                _log("[提示] 请先在列表中选中要删除的节点。");
                return;
            }
            foreach (var item in toDelete) _nodes.Remove(item);
            _saveNodes();
            UpdateNodeCount();
            _log(string.Format("已删除 {0} 个节点。", toDelete.Count));
        }

        private void ApplyNodeFilter()
        {
            var view = CollectionViewSource.GetDefaultView(_nodes);
            if (view == null) return;
            string q = (_txtSearch != null ? _txtSearch.Text : "").Trim();
            if (string.IsNullOrEmpty(q)) view.Filter = null;
            else
            {
                view.Filter = obj =>
                {
                    var n = obj as ParsedNode;
                    if (n == null) return false;
                    return (n.Tag != null && n.Tag.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           (n.Type != null && n.Type.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) ||
                           (n.Server != null && n.Server.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0);
                };
            }
        }
    }
}
