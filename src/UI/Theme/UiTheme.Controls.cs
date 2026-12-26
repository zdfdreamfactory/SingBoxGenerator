using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;

namespace SingBoxMerger
{
    internal static partial class UiTheme
    {
        public static Border CreateCard(double padding = 16)
        {
            return new Border
            {
                Background = BgCard,
                BorderBrush = BorderLight,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(padding)
            };
        }

        public static FrameworkElement CreateSectionHeader(string indexCode, string title, string kicker = null, UIElement rightElement = null)
        {
            var container = new Border
            {
                BorderBrush = BorderLight,
                BorderThickness = new Thickness(0, 0, 0, 1),
                Padding = new Thickness(0, 0, 0, 8),
                Margin = new Thickness(0, 0, 0, 12)
            };
            var dock = new DockPanel();
            if (rightElement != null)
            {
                DockPanel.SetDock(rightElement, Dock.Right);
                dock.Children.Add(rightElement);
            }
            var left = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            if (!string.IsNullOrEmpty(indexCode))
            {
                left.Children.Add(new TextBlock
                {
                    Text = indexCode,
                    FontFamily = MonoFont,
                    FontSize = 11.5,
                    FontWeight = FontWeights.Bold,
                    Foreground = Accent,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(0, 0, 8, 0)
                });
            }
            left.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 13.5,
                FontWeight = FontWeights.Bold,
                Foreground = TextPrimary,
                VerticalAlignment = VerticalAlignment.Center
            });
            if (!string.IsNullOrEmpty(kicker))
            {
                left.Children.Add(new TextBlock
                {
                    Text = kicker.ToUpperInvariant(),
                    FontFamily = MonoFont,
                    FontSize = 10.5,
                    Foreground = TextMuted,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(10, 1, 0, 0)
                });
            }
            dock.Children.Add(left);
            container.Child = dock;
            return container;
        }

        public static TextBlock CreateSectionTitle(string text)
        {
            return new TextBlock
            {
                Text = text,
                FontSize = 13.5,
                FontWeight = FontWeights.Bold,
                Foreground = TextPrimary,
                Margin = new Thickness(0, 0, 0, 8)
            };
        }

        public static TextBlock CreateFieldLabel(string text)
        {
            return new TextBlock
            {
                Text = text,
                Foreground = TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(0, 0, 0, 3)
            };
        }

        public static CheckBox CreateCheck(string text, bool isChecked, string tooltip = null)
        {
            var cb = new CheckBox
            {
                Content = new TextBlock
                {
                    Text = text,
                    TextWrapping = TextWrapping.Wrap,
                    LineHeight = 18
                },
                IsChecked = isChecked,
                Foreground = TextPrimary,
                VerticalContentAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 0, 0, 6)
            };
            if (!string.IsNullOrEmpty(tooltip)) cb.ToolTip = tooltip;
            return cb;
        }

        public static Button CreatePrimaryButton(string text)
        {
            return new Button
            {
                Content = text,
                Background = Accent,
                Foreground = AccentFg,
                BorderBrush = Accent,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(16, 8, 16, 8),
                FontWeight = FontWeights.SemiBold,
                Cursor = Cursors.Hand
            };
        }

        public static Button CreateSecondaryButton(string text)
        {
            return new Button
            {
                Content = text,
                Background = BgSoft,
                Foreground = TextPrimary,
                BorderBrush = BorderLight,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(11, 6, 11, 6),
                Cursor = Cursors.Hand
            };
        }

        public static Button CreateTinyLinkButton(string text)
        {
            return new Button
            {
                Content = text,
                Background = Brushes.Transparent,
                Foreground = Accent,
                BorderThickness = new Thickness(0),
                Padding = new Thickness(4, 2, 4, 2),
                FontSize = 12,
                Cursor = Cursors.Hand
            };
        }

        public static Border CreateBadge(string text, Brush bg, Brush fg)
        {
            return new Border
            {
                Background = bg,
                CornerRadius = new CornerRadius(9),
                Padding = new Thickness(8, 2, 8, 2),
                Child = new TextBlock
                {
                    Text = text,
                    Foreground = fg,
                    FontSize = 11,
                    FontWeight = FontWeights.SemiBold
                }
            };
        }

        public static Brush GetTargetBg(string target)
        {
            if (string.Equals(target, "Direct", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, "DIRECT", StringComparison.OrdinalIgnoreCase))
                return GreenSoftBg;
            if (string.Equals(target, "REJECT", StringComparison.OrdinalIgnoreCase))
                return RedSoftBg;
            if (string.Equals(target, "AI", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, "Finance", StringComparison.OrdinalIgnoreCase))
                return AmberSoftBg;
            return AccentSoftBg;
        }

        public static Brush GetTargetFg(string target)
        {
            if (string.Equals(target, "Direct", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, "DIRECT", StringComparison.OrdinalIgnoreCase))
                return GreenText;
            if (string.Equals(target, "REJECT", StringComparison.OrdinalIgnoreCase))
                return RedText;
            if (string.Equals(target, "AI", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(target, "Finance", StringComparison.OrdinalIgnoreCase))
                return AmberText;
            return Accent;
        }
    }
}
