using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;

namespace SingBoxMerger
{
    public sealed class SwissThemeInfo
    {
        public SwissThemeKind Kind;
        public string Code;
        public string Name;
        public string EnName;
        public string AccentHex;
        public string CanvasHex;
        public string SurfaceHex;
    }

    /// <summary>
    /// Sage Slate Studio（Google Stitch DESIGN.md 默认）与 4 套扩展热切主题引擎。
    /// 所有画刷保持非冻结（STA 线程实时可变），切换主题时同步更新 Application.Resources 与静态引用。
    /// </summary>
    internal static partial class UiTheme
    {
        public static readonly SwissThemeInfo[] Themes = new[]
        {
            new SwissThemeInfo { Kind = SwissThemeKind.SageSlate, Code = "01", Name = "鼠尾草青", EnName = "Sage Slate", AccentHex = "#00563E", CanvasHex = "#F7FAF8", SurfaceHex = "#FFFFFF" },
            new SwissThemeInfo { Kind = SwissThemeKind.SwissRed, Code = "02", Name = "瑞士国际红", EnName = "Zurich Signal", AccentHex = "#D62828", CanvasHex = "#F4F3EF", SurfaceHex = "#FFFFFF" },
            new SwissThemeInfo { Kind = SwissThemeKind.BauhausBlue, Code = "03", Name = "巴塞尔钴蓝", EnName = "Basel Klein", AccentHex = "#0047AB", CanvasHex = "#F2F4F7", SurfaceHex = "#FFFFFF" },
            new SwissThemeInfo { Kind = SwissThemeKind.BraunStone, Code = "04", Name = "博朗灰橙", EnName = "Dieter Rams", AccentHex = "#D9531E", CanvasHex = "#ECE9E2", SurfaceHex = "#FAF8F4" },
            new SwissThemeInfo { Kind = SwissThemeKind.GraphiteDark, Code = "05", Name = "暗夜石板", EnName = "Dark Sage", AccentHex = "#2DC08D", CanvasHex = "#0F1412", SurfaceHex = "#18201D" }
        };

        // 实时可变画刷（严禁 Freeze，以便切换主题时零重启全应用重绘）
        public static readonly SolidColorBrush BgWindow = MakeBrush(0xF7, 0xFA, 0xF8);
        public static readonly SolidColorBrush BgSidebar = MakeBrush(0xF1, 0xF4, 0xF2);
        public static readonly SolidColorBrush BgCard = MakeBrush(0xFF, 0xFF, 0xFF);
        public static readonly SolidColorBrush BgSoft = MakeBrush(0xEB, 0xEF, 0xED);
        public static readonly SolidColorBrush BgHover = MakeBrush(0xE2, 0xE8, 0xE5);
        public static readonly SolidColorBrush BorderLight = MakeBrush(0xBE, 0xC9, 0xC2);
        public static readonly SolidColorBrush BorderInput = MakeBrush(0x9A, 0xA8, 0xA0);
        public static readonly SolidColorBrush BorderStrong = MakeBrush(0x18, 0x1C, 0x1B);
        public static readonly SolidColorBrush TextPrimary = MakeBrush(0x18, 0x1C, 0x1B);
        public static readonly SolidColorBrush TextSecondary = MakeBrush(0x3F, 0x49, 0x44);
        public static readonly SolidColorBrush TextMuted = MakeBrush(0x63, 0x6E, 0x68);
        public static readonly SolidColorBrush Accent = MakeBrush(0x00, 0x56, 0x3E);
        public static readonly SolidColorBrush AccentIndigo = Accent; // 兼容现有引用
        public static readonly SolidColorBrush AccentHover = MakeBrush(0x1F, 0x6F, 0x54);
        public static readonly SolidColorBrush AccentPressed = MakeBrush(0x00, 0x38, 0x27);
        public static readonly SolidColorBrush AccentFg = MakeBrush(0xFF, 0xFF, 0xFF);
        public static readonly SolidColorBrush AccentSoftBg = MakeBrush(0xE3, 0xF1, 0xEB);
        public static readonly SolidColorBrush GreenText = MakeBrush(0x19, 0x6B, 0x50);
        public static readonly SolidColorBrush GreenSoftBg = MakeBrush(0xE9, 0xF3, 0xEC);
        public static readonly SolidColorBrush RedText = MakeBrush(0xBA, 0x1A, 0x1A);
        public static readonly SolidColorBrush RedSoftBg = MakeBrush(0xFF, 0xDA, 0xD6);
        public static readonly SolidColorBrush AmberText = MakeBrush(0x9B, 0x45, 0x00);
        public static readonly SolidColorBrush AmberSoftBg = MakeBrush(0xFF, 0xED, 0xE5);
        public static readonly SolidColorBrush StatusGreenDot = MakeBrush(0x19, 0x6B, 0x50);
        public static readonly SolidColorBrush StatusAmberDot = MakeBrush(0x9B, 0x45, 0x00);
        public static readonly SolidColorBrush TerminalBg = MakeBrush(0x16, 0x1B, 0x19);
        public static readonly SolidColorBrush TerminalHeaderBg = MakeBrush(0x1E, 0x25, 0x22);
        public static readonly SolidColorBrush TerminalBorder = MakeBrush(0x2D, 0x37, 0x33);
        public static readonly SolidColorBrush TerminalFg = MakeBrush(0xE7, 0xEF, 0xEA);
        public static readonly SolidColorBrush TerminalMuted = MakeBrush(0x8B, 0x99, 0x92);

        public static readonly FontFamily MonoFont = new FontFamily("IBM Plex Mono, Cascadia Mono, Consolas, Courier New");

        public static SwissThemeKind CurrentTheme { get; private set; }
        public static event Action<SwissThemeKind> ThemeChanged;

        static UiTheme()
        {
            CurrentTheme = SwissThemeKind.SageSlate;
            ApplyPaletteValues(SwissThemeKind.SageSlate);
        }

        private static SolidColorBrush MakeBrush(byte r, byte g, byte b)
        {
            return new SolidColorBrush(Color.FromRgb(r, g, b));
        }

        private static Color Hex(string hex)
        {
            return (Color)ColorConverter.ConvertFromString(hex);
        }

        public static SwissThemeInfo GetThemeInfo(SwissThemeKind kind)
        {
            for (int i = 0; i < Themes.Length; i++)
            {
                if (Themes[i].Kind == kind) return Themes[i];
            }
            return Themes[0];
        }

        private static SolidColorBrush MakeFrozenCopy(SolidColorBrush src)
        {
            var copy = new SolidColorBrush(src.Color);
            copy.Freeze();
            return copy;
        }

        public static void ApplyGlobalTheme(Application app)
        {
            if (app == null) return;
            ApplyPaletteValues(CurrentTheme);
            RegisterResourceBrushes(app.Resources);
            var dict = BuildThemeDictionary();
            if (dict != null)
                app.Resources.MergedDictionaries.Add(dict);
        }

        private static void RegisterResourceBrushes(ResourceDictionary res)
        {
            if (res == null) return;
            // 必须写入独立的冻结副本，防止 WPF 将 Application.Resources 中的静态画刷自动 Freeze 导致后续切换主题抛出只读异常
            res["Theme.Canvas"] = MakeFrozenCopy(BgWindow);
            res["Theme.Sidebar"] = MakeFrozenCopy(BgSidebar);
            res["Theme.Surface"] = MakeFrozenCopy(BgCard);
            res["Theme.SurfaceAlt"] = MakeFrozenCopy(BgSoft);
            res["Theme.Hover"] = MakeFrozenCopy(BgHover);
            res["Theme.Border"] = MakeFrozenCopy(BorderLight);
            res["Theme.BorderInput"] = MakeFrozenCopy(BorderInput);
            res["Theme.BorderStrong"] = MakeFrozenCopy(BorderStrong);
            res["Theme.TextPrimary"] = MakeFrozenCopy(TextPrimary);
            res["Theme.TextSecondary"] = MakeFrozenCopy(TextSecondary);
            res["Theme.TextMuted"] = MakeFrozenCopy(TextMuted);
            res["Theme.Accent"] = MakeFrozenCopy(Accent);
            res["Theme.AccentHover"] = MakeFrozenCopy(AccentHover);
            res["Theme.AccentPressed"] = MakeFrozenCopy(AccentPressed);
            res["Theme.AccentFg"] = MakeFrozenCopy(AccentFg);
            res["Theme.AccentSoft"] = MakeFrozenCopy(AccentSoftBg);
            res["Theme.OkFg"] = MakeFrozenCopy(GreenText);
            res["Theme.OkBg"] = MakeFrozenCopy(GreenSoftBg);
            res["Theme.WarnFg"] = MakeFrozenCopy(AmberText);
            res["Theme.WarnBg"] = MakeFrozenCopy(AmberSoftBg);
            res["Theme.ErrFg"] = MakeFrozenCopy(RedText);
            res["Theme.ErrBg"] = MakeFrozenCopy(RedSoftBg);
            res["Theme.TerminalBg"] = MakeFrozenCopy(TerminalBg);
            res["Theme.TerminalHeaderBg"] = MakeFrozenCopy(TerminalHeaderBg);
            res["Theme.TerminalBorder"] = MakeFrozenCopy(TerminalBorder);
            res["Theme.TerminalFg"] = MakeFrozenCopy(TerminalFg);
            res["Theme.TerminalMuted"] = MakeFrozenCopy(TerminalMuted);
        }

        public static void ApplyTheme(SwissThemeKind kind)
        {
            CurrentTheme = kind;
            ApplyPaletteValues(kind);
            if (Application.Current != null)
                RegisterResourceBrushes(Application.Current.Resources);
            var handler = ThemeChanged;
            if (handler != null) handler(kind);
        }

        private static void ApplyPaletteValues(SwissThemeKind kind)
        {
            switch (kind)
            {
                case SwissThemeKind.BauhausBlue:
                    SetColors("#F2F4F7", "#F8FAFC", "#FFFFFF", "#EEF1F6", "#E4E9F1",
                              "#D5DCE6", "#BCC7D6", "#0D1B2A", "#0F172A", "#334155", "#64748B",
                              "#0047AB", "#003684", "#002863", "#FFFFFF", "#E7F0FC",
                              "#0F766E", "#E6F7F5", "#B45309", "#FEF3C7", "#C81E1E", "#FDE8E8",
                              "#0C1422", "#131E31", "#22314A", "#E2E8F0", "#7C8EA6");
                    break;
                case SwissThemeKind.BraunStone:
                    SetColors("#ECE9E2", "#F4F1EB", "#FAF8F4", "#E8E4DB", "#DFDAD0",
                              "#D1CBC0", "#BCB5A8", "#1E1D1A", "#1C1B18", "#48453E", "#787368",
                              "#D9531E", "#B94214", "#99350E", "#FFFFFF", "#FBECE5",
                              "#2B6E44", "#E6F2EA", "#9E6307", "#F8EED8", "#B82924", "#FAE9E8",
                              "#1C1B18", "#262420", "#383530", "#EAE6DE", "#9A9488");
                    break;
                case SwissThemeKind.GraphiteDark:
                    SetColors("#0F1412", "#141A18", "#18201D", "#202A26", "#27332E",
                              "#2F3E38", "#41544C", "#DCE7E2", "#EAF1ED", "#B3C3BC", "#7C8F87",
                              "#2DC08D", "#34D399", "#1E9E72", "#071F17", "#143027",
                              "#34D399", "#132C24", "#FBBF24", "#2E2513", "#F87171", "#31191C",
                              "#0B0F0E", "#121816", "#25312C", "#DCE8E2", "#758880");
                    break;
                case SwissThemeKind.SwissRed:
                    SetColors("#F4F3EF", "#FAF9F6", "#FFFFFF", "#F1F0EC", "#EAE8E2",
                              "#DCDAD3", "#C8C5BC", "#141414", "#111111", "#3A3A3A", "#6E6D68",
                              "#D62828", "#B51D1D", "#961616", "#FFFFFF", "#FBEAEA",
                              "#157347", "#E7F5EE", "#A65E00", "#FDF3E1", "#C41E22", "#FDECEC",
                              "#141414", "#1D1D1D", "#2B2B2B", "#E6E6E2", "#8C8C88");
                    break;
                case SwissThemeKind.SageSlate:
                default:
                    SetColors("#F7FAF8", "#F1F4F2", "#FFFFFF", "#EBEFED", "#E2E8E5",
                              "#BEC9C2", "#9AA8A0", "#181C1B", "#181C1B", "#3F4944", "#636E68",
                              "#00563E", "#1F6F54", "#003827", "#FFFFFF", "#E3F1EB",
                              "#196B50", "#E9F3EC", "#9B4500", "#FFEDE5", "#BA1A1A", "#FFDAD6",
                              "#161B19", "#1E2522", "#2D3733", "#E7EFEA", "#8B9992");
                    break;
            }
        }

        private static void SetColors(
            string canvas, string sidebar, string surface, string surfaceAlt, string hover,
            string border, string borderInput, string borderStrong,
            string textPrimary, string textSecondary, string textMuted,
            string accent, string accentHover, string accentPressed, string accentFg, string accentSoft,
            string okFg, string okBg, string warnFg, string warnBg, string errFg, string errBg,
            string termBg, string termHeader, string termBorder, string termFg, string termMuted)
        {
            BgWindow.Color = Hex(canvas);
            BgSidebar.Color = Hex(sidebar);
            BgCard.Color = Hex(surface);
            BgSoft.Color = Hex(surfaceAlt);
            BgHover.Color = Hex(hover);
            BorderLight.Color = Hex(border);
            BorderInput.Color = Hex(borderInput);
            BorderStrong.Color = Hex(borderStrong);
            TextPrimary.Color = Hex(textPrimary);
            TextSecondary.Color = Hex(textSecondary);
            TextMuted.Color = Hex(textMuted);
            Accent.Color = Hex(accent);
            AccentHover.Color = Hex(accentHover);
            AccentPressed.Color = Hex(accentPressed);
            AccentFg.Color = Hex(accentFg);
            AccentSoftBg.Color = Hex(accentSoft);
            GreenText.Color = Hex(okFg);
            GreenSoftBg.Color = Hex(okBg);
            AmberText.Color = Hex(warnFg);
            AmberSoftBg.Color = Hex(warnBg);
            RedText.Color = Hex(errFg);
            RedSoftBg.Color = Hex(errBg);
            StatusGreenDot.Color = Hex(okFg);
            StatusAmberDot.Color = Hex(warnFg);
            TerminalBg.Color = Hex(termBg);
            TerminalHeaderBg.Color = Hex(termHeader);
            TerminalBorder.Color = Hex(termBorder);
            TerminalFg.Color = Hex(termFg);
            TerminalMuted.Color = Hex(termMuted);
        }

    }
}
