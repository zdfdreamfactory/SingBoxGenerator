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
        private void ApplyPresetFromUi(PresetKind kind)
        {
            var cur = CollectOptions();
            PresetManager.ApplyPreset(cur, kind);
            _routingTab.ApplyFromOptions(cur);
            _networkTab.ApplyFromOptions(cur);
            _nodesTab.SyncHygieneToggles(cur.StripTemplateNodes, cur.AutoFoldSingleNode);
            _networkTab.SyncFakeIp(cur.EnableFakeIp);
            _outputTab.ApplyPresetTargets(kind);
            _outputTab.UpdateOutputPreview();
            _blueprintTab.RefreshBlueprint();
            _blueprintTab.SyncPresetPills();
            AppendLog(string.Format("已应用预设：{0}", PresetManager.GetPresetTitle(kind)));
        }

        private GeneratorOptions CollectOptions()
        {
            var o = new GeneratorOptions();
            _routingTab.WriteToOptions(o);
            _networkTab.WriteToOptions(o);

            var selectedTargets = _outputTab.GetSelectedOutputTargets();
            RuleProfileTier defTier = RuleProfileTier.Balanced;
            var nonIos = selectedTargets.FirstOrDefault(t => t.IsMihomo || t.Platform != PlatformTarget.iOS);
            if (nonIos != null) defTier = nonIos.Tier;

            RuleProfileTier iosTier = RuleProfileTier.Lite;
            var iosSel = selectedTargets.FirstOrDefault(t => !t.IsMihomo && t.Platform == PlatformTarget.iOS);
            if (iosSel != null) iosTier = iosSel.Tier;

            o.DefaultProfile = defTier;
            o.IosProfile = iosTier;
            return o;
        }

        private void LoadSettingsAndNodes()
        {
            string defaultOut = Path.Combine(_appDir, "output");
            string localSb = Path.Combine(_appDir, "sing-box.exe");
            string defaultSb = File.Exists(localSb) ? localSb : (FindInPath("sing-box.exe") ?? "");

            var s = PresetManager.LoadSettings(_settingsPath, defaultOut, defaultSb);
            UiTheme.ApplyTheme(s.Theme);
            UpdateThemeSwatchHighlight();

            var targets = (s.OutputTargets != null && s.OutputTargets.Count > 0)
                ? s.OutputTargets
                : AppSettings.BuildLegacyTargets(s);
            _outputTab.ApplyTargetSelection(targets, false);
            _routingTab.ApplyFromOptions(s.Options);
            _networkTab.ApplyFromOptions(s.Options);
            _nodesTab.SyncHygieneToggles(s.Options.StripTemplateNodes, s.Options.AutoFoldSingleNode);
            _networkTab.SyncFakeIp(s.Options.EnableFakeIp);
            if (_blueprintTab != null) _blueprintTab.SyncPresetPills();
            _outputTab.OutputDir = s.OutputDir;
            _outputTab.SingBoxPath = s.SingBoxPath;
            _nodesTab.LastSubUrl = s.LastSubUrl;
            _outputTab.UpdateOutputPreview();

            var saved = NodeParser.LoadNodesFromFile(_savedNodesPath);
            foreach (var n in saved) _nodes.Add(n);
            _nodesTab.UpdateNodeCount();
            UpdateNodeNavBadge();
            if (saved.Count > 0)
                AppendLog(string.Format("已自动加载上次保存的 {0} 个节点。", saved.Count));
        }

        private GeneratorOptions CollectOptionsWithOverrides()
        {
            var opts = CollectOptions();
            opts.Overrides = _overrides;
            return opts;
        }

        private void SaveOverridesSilent()
        {
            try { _overrides.SaveToFile(_overridesPath); }
            catch { }
        }

        private void SaveSettingsSilent()
        {
            try
            {
                var s = new AppSettings
                {
                    GenWindows = _outputTab.GenWindows,
                    GenAndroid = _outputTab.GenAndroid,
                    GenIos = _outputTab.GenIos,
                    GenMihomo = _outputTab.GenMihomo,
                    GenTun = _outputTab.GenTun,
                    GenNoTun = _outputTab.GenNoTun,
                    Theme = UiTheme.CurrentTheme,
                    OutputTargets = _outputTab.GetSelectedOutputTargetKeys(),
                    OutputDir = _outputTab.OutputDir,
                    SingBoxPath = _outputTab.SingBoxPath,
                    LastSubUrl = _nodesTab.LastSubUrl,
                    Options = CollectOptions()
                };
                PresetManager.SaveSettings(_settingsPath, s);
            }
            catch { }
        }

        private void SaveNodesSilent()
        {
            try
            {
                UpdateNodeNavBadge();
                NodeParser.SaveNodesToFile(_savedNodesPath, _nodes);
            }
            catch { }
        }

        private void OnWindowDragOver(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop))
            {
                e.Effects = DragDropEffects.Copy;
                e.Handled = true;
            }
        }

        private void OnWindowDrop(object sender, DragEventArgs e)
        {
            if (!e.Data.GetDataPresent(DataFormats.FileDrop)) return;
            var files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files != null && files.Length > 0)
            {
                SwitchPage(0);
                _nodesTab.ImportNodeFiles(files);
            }
        }

        private void ExecuteGenerate(bool runCheck)
        {
            if (_isGenerating) return;
            SaveSettingsSilent();

            var targets = _outputTab.GetSelectedOutputTargets();
            if (targets.Count == 0)
            {
                MessageBox.Show(this, "请至少勾选一项要生成的配置（例如 Windows TUN 或 iOS TUN）。", "提示", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            bool anyTun = targets.Any(t => t.EnableTun);

            var selectedNodes = _nodes.Where(n => n.Selected).Select(n => new ParsedNode
            {
                Selected = n.Selected,
                Tag = n.Tag,
                Type = n.Type,
                Server = n.Server,
                Source = n.Source,
                IsEndpoint = n.IsEndpoint,
                Raw = n.Raw != null ? JsonHelper.DeepCloneDict(n.Raw) : null
            }).ToList();

            if (selectedNodes.Count == 0)
            {
                var confirm = MessageBox.Show(
                    this,
                    "当前未勾选任何代理节点，是否继续生成「不含节点」的纯净配置？",
                    "确认生成纯净配置", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (confirm != MessageBoxResult.Yes) return;
            }

            string outDir = _outputTab.OutputDir;
            if (string.IsNullOrEmpty(outDir)) outDir = Path.Combine(_appDir, "output");
            try { Directory.CreateDirectory(outDir); }
            catch (Exception ex)
            {
                MessageBox.Show(this, "无法创建输出目录：\r\n" + outDir + "\r\n\r\n" + ex.Message, "输出路径无效", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }

            var opts = CollectOptionsWithOverrides();
            opts.Overrides = _overrides.Clone();
            if (opts.MixedPort == opts.ClashApiPort)
            {
                MessageBox.Show(this, string.Format("Mixed 代理端口与 Clash API 端口不能相同（当前均为 {0}）。", opts.MixedPort),
                    "端口冲突", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string sbExe = _outputTab.SingBoxPath;
            bool canCheck = runCheck && !string.IsNullOrEmpty(sbExe) && File.Exists(sbExe);
            string ruleSourceLabel = _networkTab.RuleSourceLabel;

            _isGenerating = true;
            _outputTab.SetGeneratingState(true, runCheck);
            _btnQuickGen.IsEnabled = false;
            _btnQuickQr.IsEnabled = false;

            AppendLog("==========================================");
            int insecureNodes = 0;
            foreach (var sn in selectedNodes)
            {
                if (sn.Raw != null && sn.Raw.ContainsKey("tls"))
                {
                    var tlsDict = sn.Raw["tls"] as Dictionary<string, object>;
                    if (tlsDict != null && NodeParser.GetBool(tlsDict, "insecure", false))
                        insecureNodes++;
                }
            }
            bool willFold = opts.AutoFoldSingleNode &&
                            targets.Any(t => CountEligibleNodesForTarget(t.Platform, t.IsMihomo, opts) == 1);
            AppendLog(string.Format("预设：{0} | 拓扑：{1} | 选中配置：{2} 份 | IPv6：{3} | 规则源：{4}",
                PresetManager.GetPresetTitle(opts.Preset),
                willFold ? "单节点极简折叠" : "多节点精细分流",
                targets.Count,
                opts.Ipv6 == Ipv6Mode.NativeDualStack ? "原生双栈" : "本地 IPv4 优先", ruleSourceLabel));
            if (insecureNodes > 0)
                AppendLog(string.Format("[体检提醒] 检测到 {0} 个节点开启了 TLS insecure: true（跳过证书校验），建议确认节点来源可信。", insecureNodes));
            if (anyTun)
                AppendLog("[体检提醒] 使用 TUN 模式时，建议关闭 Chrome / Edge 浏览器的「使用安全 DNS (DoH)」，避免绕过分流规则。");
            if (!string.IsNullOrEmpty(RuleCatalog.ExternalCatalogPath))
                AppendLog("[外置词典] 当前生效：" + RuleCatalog.ExternalCatalogPath);
            if (runCheck && !canCheck)
                AppendLog("[警告] 未找到 sing-box.exe，本次仅生成配置而不做内核校验。");

            System.Threading.ThreadPool.QueueUserWorkItem(_ =>
            {
                int generated = 0;
                bool allPassed = true;
                var producedPaths = new List<string>();

                foreach (var target in targets)
                {
                    if (_isClosing) break;
                    var tOpts = opts.Clone();
                    tOpts.DefaultProfile = target.Tier;
                    tOpts.IosProfile = target.Tier;
                    if (!target.IsMihomo)
                    {
                        string fileName = SingBoxCompiler.GetOutputFileName(target.Platform, target.EnableTun, tOpts.Routing, target.Tier);
                        string outPath = Path.Combine(outDir, fileName);
                        try
                        {
                            int injected, skippedNaive;
                            string json = SingBoxCompiler.Generate(target.Platform, target.EnableTun, selectedNodes, tOpts, out injected, out skippedNaive);
                            NodeParser.WriteTextAtomic(outPath, json);
                            producedPaths.Add(outPath);
                            generated++;
                            string note = skippedNaive > 0
                                ? string.Format("（{0:N1} KB | 节点：{1}，跳过 {2} 个不兼容节点）", json.Length / 1024.0, injected, skippedNaive)
                                : string.Format("（{0:N1} KB | 节点：{1}，档位：{2}）", json.Length / 1024.0, injected, target.Tier);
                            Dispatcher.BeginInvoke(new Action(() => { if (!_isClosing) AppendLog(string.Format("[已生成] {0}{1}", fileName, note)); }));

                            if (canCheck)
                            {
                                string checkOut;
                                bool ok = SingBoxCompiler.RunSingBoxCheck(sbExe, outPath, out checkOut);
                                if (ok)
                                {
                                    Dispatcher.BeginInvoke(new Action(() =>
                                    {
                                        if (!_isClosing) AppendLog(string.Format("  [校验通过] sing-box check -> {0} OK", fileName));
                                    }));
                                }
                                else
                                {
                                    allPassed = false;
                                    string errCopy = checkOut;
                                    Dispatcher.BeginInvoke(new Action(() =>
                                    {
                                        if (!_isClosing) AppendLog(string.Format("  [校验失败] {0}：\r\n{1}", fileName, errCopy));
                                    }));
                                }
                            }
                        }
                        catch (Exception ex)
                        {
                            allPassed = false;
                            string msgCopy = ex.Message;
                            Dispatcher.BeginInvoke(new Action(() => { if (!_isClosing) AppendLog(string.Format("[错误] 生成 {0} 失败：{1}", fileName, msgCopy)); }));
                        }
                    }
                    else
                    {
                        string fileName = MihomoCompiler.GetOutputFileName(target.Platform, target.EnableTun, tOpts.Routing, target.Tier);
                        string outPath = Path.Combine(outDir, fileName);
                        try
                        {
                            int injected, skipped;
                            string yaml = MihomoCompiler.Generate(target.Platform, target.EnableTun, selectedNodes, tOpts, out injected, out skipped);
                            NodeParser.WriteTextAtomic(outPath, yaml);
                            producedPaths.Add(outPath);
                            generated++;
                            string note = skipped > 0
                                ? string.Format("（节点：{0}，跳过 {1} 个不支持协议）", injected, skipped)
                                : string.Format("（节点：{0}，.mrs 规则集）", injected);
                            Dispatcher.BeginInvoke(new Action(() => { if (!_isClosing) AppendLog(string.Format("[已生成 Mihomo] {0}{1}", fileName, note)); }));
                        }
                        catch (Exception ex)
                        {
                            allPassed = false;
                            string msgCopy = ex.Message;
                            Dispatcher.BeginInvoke(new Action(() => { if (!_isClosing) AppendLog(string.Format("[错误] 生成 {0} 失败：{1}", fileName, msgCopy)); }));
                        }
                    }
                }

                Dispatcher.BeginInvoke(new Action(() =>
                {
                    _isGenerating = false;
                    if (producedPaths.Count > 0) _lastGeneratedFiles = producedPaths;
                    _outputTab.SetGeneratingState(false, runCheck);
                    _outputTab.RefreshSyncFiles(_lastGeneratedFiles);
                    if (generated > 0 && canCheck)
                        _outputTab.SetVerifyStatus(allPassed, allPassed ? "✓ 通过 · Exit 0" : "✕ 校验异常");
                    else if (generated > 0)
                        _outputTab.SetVerifyStatus(null, "● 已生成未校验");
                    _btnQuickGen.IsEnabled = true;
                    _btnQuickQr.IsEnabled = true;
                    if (_isClosing) return;

                    if (generated > 0)
                    {
                        string msg = canCheck
                            ? (allPassed
                                ? string.Format("全部生成并校验通过！共输出 {0} 份配置。\r\n输出目录：{1}", generated, outDir)
                                : string.Format("共生成 {0} 份配置，但部分配置未通过校验，请查看日志。", generated))
                            : string.Format("生成完成！共输出 {0} 份配置。\r\n输出目录：{1}", generated, outDir);
                        MessageBox.Show(this, msg, allPassed ? "完成" : "注意", MessageBoxButton.OK,
                            allPassed ? MessageBoxImage.Information : MessageBoxImage.Warning);
                    }
                }));
            });
        }

        private void OpenQrShareDialog()
        {
            string outDir = _outputTab.OutputDir;
            if (string.IsNullOrEmpty(outDir)) outDir = Path.Combine(_appDir, "output");

            var files = _lastGeneratedFiles.Where(File.Exists).OrderBy(f => f).ToList();
            if (files.Count == 0 && Directory.Exists(outDir))
            {
                var ignored = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
                {
                    "settings.json", "nodes-saved.json", "rule-overrides.json", "rules-catalog.json"
                };
                files = Directory.GetFiles(outDir, "*.json")
                    .Concat(Directory.GetFiles(outDir, "*.yaml"))
                    .Where(f => !ignored.Contains(Path.GetFileName(f)))
                    .OrderBy(f => f).ToList();
            }

            if (files.Count == 0)
            {
                MessageBox.Show(this, "输出目录中还没有生成的配置文件，请先点击「一键生成配置并校验」。",
                    "提示", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            try
            {
                var dlg = new QrShareDialog(files) { Owner = this };
                _isModalOpen = true;
                try { dlg.ShowDialog(); }
                finally { _isModalOpen = false; }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "打开扫码分享窗口失败：\r\n" + ex.Message, "分享窗口异常", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void OpenOutputDirectory()
        {
            string outDir = _outputTab.OutputDir;
            if (string.IsNullOrEmpty(outDir)) outDir = Path.Combine(_appDir, "output");
            try
            {
                Directory.CreateDirectory(outDir);
                Process.Start("explorer.exe", "\"" + outDir + "\"");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "无法打开输出目录：\r\n" + outDir + "\r\n\r\n" + ex.Message,
                    "打开目录失败", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private void AppendLog(string message)
        {
            string line = string.Format("[{0:HH:mm:ss}] {1}", DateTime.Now, message);
            _outputTab.AppendLog(line);
            _lblStatus.Text = message;
            _lblStatus.ToolTip = message;
        }

        private static string FindInPath(string exeName)
        {
            string envPath = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var dir in envPath.Split(Path.PathSeparator))
            {
                try
                {
                    string candidate = Path.Combine(dir.Trim(), exeName);
                    if (File.Exists(candidate)) return candidate;
                }
                catch { }
            }
            return null;
        }
    }
}
