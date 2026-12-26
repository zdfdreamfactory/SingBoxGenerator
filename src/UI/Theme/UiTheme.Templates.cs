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
        public static ResourceDictionary BuildThemeDictionary()
        {
            const string xaml = @"
<ResourceDictionary xmlns=""http://schemas.microsoft.com/winfx/2006/xaml/presentation""
                    xmlns:x=""http://schemas.microsoft.com/winfx/2006/xaml"">

    <!-- Button (Swiss Rectilinear, 2px corner) -->
    <Style TargetType=""{x:Type Button}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.SurfaceAlt}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""Padding"" Value=""12,6""/>
        <Setter Property=""FontSize"" Value=""12.5""/>
        <Setter Property=""HorizontalContentAlignment"" Value=""Center""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Button}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            BorderBrush=""{TemplateBinding BorderBrush}""
                            BorderThickness=""{TemplateBinding BorderThickness}""
                            CornerRadius=""6""
                            SnapsToDevicePixels=""True"">
                        <Grid>
                            <Border x:Name=""overlay"" CornerRadius=""5"" Background=""Transparent"" IsHitTestVisible=""False""/>
                            <ContentPresenter Margin=""{TemplateBinding Padding}""
                                              HorizontalAlignment=""{TemplateBinding HorizontalContentAlignment}""
                                              VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                              RecognizesAccessKey=""True""/>
                        </Grid>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""overlay"" Property=""Background"" Value=""#14808080""/>
                        </Trigger>
                        <Trigger Property=""IsPressed"" Value=""True"">
                            <Setter TargetName=""overlay"" Property=""Background"" Value=""#28808080""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter TargetName=""bd"" Property=""Opacity"" Value=""0.42""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- CheckBox (Swiss 15x15 Square, 2px corner) -->
    <Style TargetType=""{x:Type CheckBox}"">
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.BorderInput}""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type CheckBox}"">
                    <Grid Background=""Transparent"" SnapsToDevicePixels=""True"">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width=""Auto""/>
                            <ColumnDefinition Width=""*""/>
                        </Grid.ColumnDefinitions>
                        <Border x:Name=""box""
                                Grid.Column=""0""
                                Width=""15"" Height=""15""
                                Margin=""0,1,0,1""
                                VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                CornerRadius=""2""
                                Background=""{TemplateBinding Background}""
                                BorderBrush=""{TemplateBinding BorderBrush}""
                                BorderThickness=""1.25"">
                            <Grid>
                                <Path x:Name=""check""
                                      Data=""M 2.5,6.8 L 5.4,9.8 L 10.6,3.8""
                                      Stroke=""{DynamicResource Theme.AccentFg}""
                                      StrokeThickness=""1.9""
                                      StrokeStartLineCap=""Square""
                                      StrokeEndLineCap=""Square""
                                      StrokeLineJoin=""Miter""
                                      Visibility=""Collapsed""/>
                                <Rectangle x:Name=""indet""
                                           Width=""7"" Height=""2""
                                           Fill=""{DynamicResource Theme.AccentFg}""
                                           Visibility=""Collapsed""/>
                            </Grid>
                        </Border>
                        <ContentPresenter Grid.Column=""1""
                                          Margin=""8,0,0,0""
                                          VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                          HorizontalAlignment=""{TemplateBinding HorizontalContentAlignment}""
                                          RecognizesAccessKey=""True""/>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""box"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                        <Trigger Property=""IsChecked"" Value=""True"">
                            <Setter TargetName=""box"" Property=""Background"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""box"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""check"" Property=""Visibility"" Value=""Visible""/>
                        </Trigger>
                        <Trigger Property=""IsChecked"" Value=""{x:Null}"">
                            <Setter TargetName=""box"" Property=""Background"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""box"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""indet"" Property=""Visibility"" Value=""Visible""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter Property=""Opacity"" Value=""0.42""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- RadioButton -->
    <Style TargetType=""{x:Type RadioButton}"">
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type RadioButton}"">
                    <Grid Background=""Transparent"" SnapsToDevicePixels=""True"">
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width=""Auto""/>
                            <ColumnDefinition Width=""*""/>
                        </Grid.ColumnDefinitions>
                        <Border x:Name=""ring""
                                Grid.Column=""0""
                                Width=""15"" Height=""15""
                                VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                CornerRadius=""8""
                                Background=""{DynamicResource Theme.Surface}""
                                BorderBrush=""{DynamicResource Theme.BorderInput}""
                                BorderThickness=""1.5"">
                            <Ellipse x:Name=""dot"" Width=""7"" Height=""7"" Fill=""{DynamicResource Theme.Accent}"" Visibility=""Collapsed""/>
                        </Border>
                        <ContentPresenter Grid.Column=""1""
                                          Margin=""8,0,0,0""
                                          VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                          RecognizesAccessKey=""True""/>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""ring"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                        <Trigger Property=""IsChecked"" Value=""True"">
                            <Setter TargetName=""ring"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""dot"" Property=""Visibility"" Value=""Visible""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter Property=""Opacity"" Value=""0.42""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- TextBox -->
    <ContextMenu x:Key=""Theme.TextBoxContextMenu"">
        <MenuItem Header=""剪切"" Command=""ApplicationCommands.Cut"" InputGestureText=""Ctrl+X""/>
        <MenuItem Header=""复制"" Command=""ApplicationCommands.Copy"" InputGestureText=""Ctrl+C""/>
        <MenuItem Header=""粘贴"" Command=""ApplicationCommands.Paste"" InputGestureText=""Ctrl+V""/>
        <Separator/>
        <MenuItem Header=""全选"" Command=""ApplicationCommands.SelectAll"" InputGestureText=""Ctrl+A""/>
    </ContextMenu>

    <Style TargetType=""{x:Type TextBox}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.BorderInput}""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""Padding"" Value=""8,5""/>
        <Setter Property=""SelectionBrush"" Value=""{DynamicResource Theme.Accent}""/>
        <Setter Property=""SelectionOpacity"" Value=""0.28""/>
        <Setter Property=""CaretBrush"" Value=""{DynamicResource Theme.Accent}""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""ContextMenu"" Value=""{StaticResource Theme.TextBoxContextMenu}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type TextBox}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            BorderBrush=""{TemplateBinding BorderBrush}""
                            BorderThickness=""{TemplateBinding BorderThickness}""
                            CornerRadius=""6""
                            SnapsToDevicePixels=""True"">
                        <ScrollViewer x:Name=""PART_ContentHost""
                                      Padding=""{TemplateBinding Padding}""
                                      VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                      Focusable=""False""
                                      HorizontalScrollBarVisibility=""{TemplateBinding ScrollViewer.HorizontalScrollBarVisibility}""
                                      VerticalScrollBarVisibility=""{TemplateBinding ScrollViewer.VerticalScrollBarVisibility}""/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""AcceptsReturn"" Value=""True"">
                            <Setter TargetName=""PART_ContentHost"" Property=""VerticalAlignment"" Value=""Stretch""/>
                        </Trigger>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.TextMuted}""/>
                        </Trigger>
                        <Trigger Property=""IsKeyboardFocused"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.SurfaceAlt}""/>
                            <Setter Property=""Opacity"" Value=""0.6""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
        <Style.Triggers>
            <Trigger Property=""AcceptsReturn"" Value=""True"">
                <Setter Property=""VerticalContentAlignment"" Value=""Top""/>
            </Trigger>
        </Style.Triggers>
    </Style>

    <!-- ComboBoxItem -->
    <Style TargetType=""{x:Type ComboBoxItem}"">
        <Setter Property=""Padding"" Value=""10,6""/>
        <Setter Property=""Margin"" Value=""2,1""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type ComboBoxItem}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            CornerRadius=""1""
                            Padding=""{TemplateBinding Padding}"">
                        <ContentPresenter VerticalAlignment=""Center""/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsHighlighted"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.Hover}""/>
                        </Trigger>
                        <Trigger Property=""IsSelected"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.AccentSoft}""/>
                            <Setter Property=""Foreground"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter Property=""FontWeight"" Value=""SemiBold""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter Property=""Opacity"" Value=""0.42""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- ComboBox (supports IsEditable True & False) -->
    <ControlTemplate x:Key=""ComboBoxToggleButton"" TargetType=""{x:Type ToggleButton}"">
        <Border x:Name=""bd""
                Background=""{TemplateBinding Background}""
                BorderBrush=""{TemplateBinding BorderBrush}""
                BorderThickness=""{TemplateBinding BorderThickness}""
                CornerRadius=""6""
                SnapsToDevicePixels=""True"">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width=""*""/>
                    <ColumnDefinition Width=""26""/>
                </Grid.ColumnDefinitions>
                <Border Grid.Column=""1""
                        BorderBrush=""{DynamicResource Theme.Border}""
                        BorderThickness=""1,0,0,0"">
                    <Path x:Name=""arrow""
                          HorizontalAlignment=""Center""
                          VerticalAlignment=""Center""
                          Data=""M 0,0 L 4,4 L 8,0""
                          Stroke=""{DynamicResource Theme.TextSecondary}""
                          StrokeThickness=""1.4""
                          StrokeStartLineCap=""Square""
                          StrokeEndLineCap=""Square""
                          StrokeLineJoin=""Miter""/>
                </Border>
            </Grid>
        </Border>
        <ControlTemplate.Triggers>
            <Trigger Property=""IsMouseOver"" Value=""True"">
                <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.TextMuted}""/>
                <Setter TargetName=""arrow"" Property=""Stroke"" Value=""{DynamicResource Theme.TextPrimary}""/>
            </Trigger>
            <Trigger Property=""IsChecked"" Value=""True"">
                <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                <Setter TargetName=""arrow"" Property=""Stroke"" Value=""{DynamicResource Theme.Accent}""/>
            </Trigger>
        </ControlTemplate.Triggers>
    </ControlTemplate>

    <Style TargetType=""{x:Type ComboBox}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.BorderInput}""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""Padding"" Value=""8,4""/>
        <Setter Property=""MinHeight"" Value=""29""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""ScrollViewer.HorizontalScrollBarVisibility"" Value=""Auto""/>
        <Setter Property=""ScrollViewer.VerticalScrollBarVisibility"" Value=""Auto""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type ComboBox}"">
                    <Grid>
                        <ToggleButton x:Name=""ToggleButton""
                                      Template=""{StaticResource ComboBoxToggleButton}""
                                      Background=""{TemplateBinding Background}""
                                      BorderBrush=""{TemplateBinding BorderBrush}""
                                      BorderThickness=""{TemplateBinding BorderThickness}""
                                      Focusable=""False""
                                      IsChecked=""{Binding IsDropDownOpen, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}""
                                      ClickMode=""Press""/>
                        <ContentPresenter x:Name=""ContentSite""
                                          IsHitTestVisible=""False""
                                          Content=""{TemplateBinding SelectionBoxItem}""
                                          ContentTemplate=""{TemplateBinding SelectionBoxItemTemplate}""
                                          ContentTemplateSelector=""{TemplateBinding ItemTemplateSelector}""
                                          Margin=""10,3,30,3""
                                          VerticalAlignment=""Center""
                                          HorizontalAlignment=""Left""/>
                        <TextBox x:Name=""PART_EditableTextBox""
                                 Background=""Transparent""
                                 BorderThickness=""0""
                                 Foreground=""{TemplateBinding Foreground}""
                                 CaretBrush=""{DynamicResource Theme.Accent}""
                                 SelectionBrush=""{DynamicResource Theme.Accent}""
                                 SelectionOpacity=""0.28""
                                 Margin=""9,3,30,3""
                                 Padding=""0""
                                 HorizontalAlignment=""Stretch""
                                 VerticalAlignment=""Center""
                                 VerticalContentAlignment=""Center""
                                 Focusable=""True""
                                 Visibility=""Hidden""
                                 IsReadOnly=""{TemplateBinding IsReadOnly}"">
                            <TextBox.Template>
                                <ControlTemplate TargetType=""{x:Type TextBox}"">
                                    <ScrollViewer x:Name=""PART_ContentHost"" Focusable=""False"" HorizontalScrollBarVisibility=""Hidden"" VerticalScrollBarVisibility=""Hidden""/>
                                </ControlTemplate>
                            </TextBox.Template>
                        </TextBox>
                        <Popup x:Name=""PART_Popup""
                               Placement=""Bottom""
                               IsOpen=""{TemplateBinding IsDropDownOpen}""
                               AllowsTransparency=""True""
                               Focusable=""False""
                               PopupAnimation=""None"">
                            <Border Margin=""0,2,0,2""
                                    MinWidth=""{Binding ActualWidth, RelativeSource={RelativeSource TemplatedParent}}""
                                    MaxHeight=""{TemplateBinding MaxDropDownHeight}""
                                    Background=""{DynamicResource Theme.Surface}""
                                    BorderBrush=""{DynamicResource Theme.Border}""
                                    BorderThickness=""1""
                                    CornerRadius=""8""
                                    Padding=""3,4"">
                                <ScrollViewer SnapsToDevicePixels=""True"" VerticalScrollBarVisibility=""Auto"" HorizontalScrollBarVisibility=""Disabled"">
                                    <StackPanel IsItemsHost=""True"" KeyboardNavigation.DirectionalNavigation=""Contained""/>
                                </ScrollViewer>
                            </Border>
                        </Popup>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsEditable"" Value=""True"">
                            <Setter Property=""IsTabStop"" Value=""False""/>
                            <Setter TargetName=""PART_EditableTextBox"" Property=""Visibility"" Value=""Visible""/>
                            <Setter TargetName=""ContentSite"" Property=""Visibility"" Value=""Hidden""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter Property=""Opacity"" Value=""0.45""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- ScrollBar (Swiss 6px precision rule) -->
    <Style x:Key=""ScrollBarThumb"" TargetType=""{x:Type Thumb}"">
        <Setter Property=""IsTabStop"" Value=""False""/>
        <Setter Property=""Focusable"" Value=""False""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Thumb}"">
                    <Border x:Name=""thumbBd"" Background=""{DynamicResource Theme.BorderInput}"" CornerRadius=""1"" Margin=""1""/>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""thumbBd"" Property=""Background"" Value=""{DynamicResource Theme.TextMuted}""/>
                        </Trigger>
                        <Trigger Property=""IsDragging"" Value=""True"">
                            <Setter TargetName=""thumbBd"" Property=""Background"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style x:Key=""ScrollBarPageBtn"" TargetType=""{x:Type RepeatButton}"">
        <Setter Property=""IsTabStop"" Value=""False""/>
        <Setter Property=""Focusable"" Value=""False""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type RepeatButton}"">
                    <Border Background=""Transparent""/>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style TargetType=""{x:Type ScrollBar}"">
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Style.Triggers>
            <Trigger Property=""Orientation"" Value=""Vertical"">
                <Setter Property=""Width"" Value=""7""/>
                <Setter Property=""Height"" Value=""Auto""/>
                <Setter Property=""Template"">
                    <Setter.Value>
                        <ControlTemplate TargetType=""{x:Type ScrollBar}"">
                            <Grid Background=""Transparent"">
                                <Track x:Name=""PART_Track"" IsDirectionReversed=""True"">
                                    <Track.DecreaseRepeatButton>
                                        <RepeatButton Style=""{StaticResource ScrollBarPageBtn}"" Command=""ScrollBar.PageUpCommand""/>
                                    </Track.DecreaseRepeatButton>
                                    <Track.Thumb>
                                        <Thumb Style=""{StaticResource ScrollBarThumb}""/>
                                    </Track.Thumb>
                                    <Track.IncreaseRepeatButton>
                                        <RepeatButton Style=""{StaticResource ScrollBarPageBtn}"" Command=""ScrollBar.PageDownCommand""/>
                                    </Track.IncreaseRepeatButton>
                                </Track>
                            </Grid>
                        </ControlTemplate>
                    </Setter.Value>
                </Setter>
            </Trigger>
            <Trigger Property=""Orientation"" Value=""Horizontal"">
                <Setter Property=""Width"" Value=""Auto""/>
                <Setter Property=""Height"" Value=""7""/>
                <Setter Property=""Template"">
                    <Setter.Value>
                        <ControlTemplate TargetType=""{x:Type ScrollBar}"">
                            <Grid Background=""Transparent"">
                                <Track x:Name=""PART_Track"" IsDirectionReversed=""False"">
                                    <Track.DecreaseRepeatButton>
                                        <RepeatButton Style=""{StaticResource ScrollBarPageBtn}"" Command=""ScrollBar.PageLeftCommand""/>
                                    </Track.DecreaseRepeatButton>
                                    <Track.Thumb>
                                        <Thumb Style=""{StaticResource ScrollBarThumb}""/>
                                    </Track.Thumb>
                                    <Track.IncreaseRepeatButton>
                                        <RepeatButton Style=""{StaticResource ScrollBarPageBtn}"" Command=""ScrollBar.PageRightCommand""/>
                                    </Track.IncreaseRepeatButton>
                                </Track>
                            </Grid>
                        </ControlTemplate>
                    </Setter.Value>
                </Setter>
            </Trigger>
        </Style.Triggers>
    </Style>

    <!-- Expander -->
    <ControlTemplate x:Key=""ExpanderHeaderTemplate"" TargetType=""{x:Type ToggleButton}"">
        <Border x:Name=""bd"" Background=""Transparent"" CornerRadius=""2"" Padding=""4,4"" Cursor=""Hand"">
            <Grid>
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width=""20""/>
                    <ColumnDefinition Width=""*""/>
                </Grid.ColumnDefinitions>
                <Path x:Name=""chevron""
                      Grid.Column=""0""
                      HorizontalAlignment=""Center""
                      VerticalAlignment=""Center""
                      Data=""M 0,0 L 4.5,4.5 L 0,9""
                      Stroke=""{DynamicResource Theme.TextMuted}""
                      StrokeThickness=""1.5""
                      StrokeStartLineCap=""Square""
                      StrokeEndLineCap=""Square""
                      StrokeLineJoin=""Miter""
                      RenderTransformOrigin=""0.5,0.5"">
                    <Path.RenderTransform>
                        <RotateTransform Angle=""0""/>
                    </Path.RenderTransform>
                </Path>
                <ContentPresenter Grid.Column=""1"" VerticalAlignment=""Center"" RecognizesAccessKey=""True""/>
            </Grid>
        </Border>
        <ControlTemplate.Triggers>
            <Trigger Property=""IsMouseOver"" Value=""True"">
                <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.Hover}""/>
                <Setter TargetName=""chevron"" Property=""Stroke"" Value=""{DynamicResource Theme.Accent}""/>
            </Trigger>
            <Trigger Property=""IsChecked"" Value=""True"">
                <Setter TargetName=""chevron"" Property=""RenderTransform"">
                    <Setter.Value>
                        <RotateTransform Angle=""90""/>
                    </Setter.Value>
                </Setter>
                <Setter TargetName=""chevron"" Property=""Stroke"" Value=""{DynamicResource Theme.Accent}""/>
            </Trigger>
        </ControlTemplate.Triggers>
    </ControlTemplate>

    <Style TargetType=""{x:Type Expander}"">
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""BorderThickness"" Value=""0""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Expander}"">
                    <StackPanel>
                        <ToggleButton x:Name=""HeaderSite""
                                      Template=""{StaticResource ExpanderHeaderTemplate}""
                                      Content=""{TemplateBinding Header}""
                                      ContentTemplate=""{TemplateBinding HeaderTemplate}""
                                      IsChecked=""{Binding IsExpanded, Mode=TwoWay, RelativeSource={RelativeSource TemplatedParent}}""
                                      Focusable=""False""/>
                        <ContentPresenter x:Name=""ExpandSite""
                                          Margin=""{TemplateBinding Padding}""
                                          Visibility=""Collapsed""/>
                    </StackPanel>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsExpanded"" Value=""True"">
                            <Setter TargetName=""ExpandSite"" Property=""Visibility"" Value=""Visible""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- GridViewColumnHeader (with resizable PART_HeaderGripper) -->
    <Style TargetType=""{x:Type GridViewColumnHeader}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.SurfaceAlt}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextMuted}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""BorderThickness"" Value=""0,0,0,1""/>
        <Setter Property=""Padding"" Value=""8,7""/>
        <Setter Property=""FontSize"" Value=""11""/>
        <Setter Property=""FontWeight"" Value=""SemiBold""/>
        <Setter Property=""HorizontalContentAlignment"" Value=""Left""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type GridViewColumnHeader}"">
                    <Grid SnapsToDevicePixels=""True"">
                        <Border Background=""{TemplateBinding Background}""
                                BorderBrush=""{TemplateBinding BorderBrush}""
                                BorderThickness=""{TemplateBinding BorderThickness}""
                                Padding=""{TemplateBinding Padding}""
                                ClipToBounds=""True"">
                            <ContentPresenter HorizontalAlignment=""{TemplateBinding HorizontalContentAlignment}""
                                              VerticalAlignment=""Center""/>
                        </Border>
                        <Thumb x:Name=""PART_HeaderGripper""
                               HorizontalAlignment=""Right""
                               Width=""6""
                               Margin=""0""
                               Cursor=""SizeWE"">
                            <Thumb.Template>
                                <ControlTemplate TargetType=""{x:Type Thumb}"">
                                    <Border Background=""Transparent"" Padding=""4,0,0,0"">
                                        <Rectangle Width=""1"" Fill=""{DynamicResource Theme.Border}""/>
                                    </Border>
                                </ControlTemplate>
                            </Thumb.Template>
                        </Thumb>
                    </Grid>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""Role"" Value=""Padding"">
                            <Setter TargetName=""PART_HeaderGripper"" Property=""Visibility"" Value=""Collapsed""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- ListView & ListViewItem (GridView-safe) -->
    <Style TargetType=""{x:Type ListView}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
    </Style>

    <Style TargetType=""{x:Type ListViewItem}"">
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""Padding"" Value=""4,6""/>
        <Setter Property=""Margin"" Value=""0""/>
        <Setter Property=""HorizontalContentAlignment"" Value=""Stretch""/>
        <Setter Property=""VerticalContentAlignment"" Value=""Center""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type ListViewItem}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            BorderBrush=""{DynamicResource Theme.Border}""
                            BorderThickness=""0,0,0,1""
                            Padding=""{TemplateBinding Padding}"">
                        <GridViewRowPresenter VerticalAlignment=""{TemplateBinding VerticalContentAlignment}""
                                              SnapsToDevicePixels=""{TemplateBinding SnapsToDevicePixels}""/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.Hover}""/>
                        </Trigger>
                        <Trigger Property=""IsSelected"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.AccentSoft}""/>
                            <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter TargetName=""bd"" Property=""BorderThickness"" Value=""2,0,0,1""/>
                            <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- Slider (Swiss Linear Scale) -->
    <Style TargetType=""{x:Type Slider}"">
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Slider}"">
                    <Grid Height=""22"" VerticalAlignment=""Center"">
                        <Border Height=""3"" Background=""{DynamicResource Theme.Border}"" VerticalAlignment=""Center""/>
                        <Track x:Name=""PART_Track"">
                            <Track.DecreaseRepeatButton>
                                <RepeatButton Command=""Slider.DecreaseLarge"">
                                    <RepeatButton.Template>
                                        <ControlTemplate TargetType=""{x:Type RepeatButton}"">
                                            <Grid Background=""Transparent"" Height=""16"">
                                                <Border Height=""3"" Background=""{DynamicResource Theme.Accent}"" VerticalAlignment=""Center""/>
                                            </Grid>
                                        </ControlTemplate>
                                    </RepeatButton.Template>
                                </RepeatButton>
                            </Track.DecreaseRepeatButton>
                            <Track.IncreaseRepeatButton>
                                <RepeatButton Command=""Slider.IncreaseLarge"">
                                    <RepeatButton.Template>
                                        <ControlTemplate TargetType=""{x:Type RepeatButton}"">
                                            <Border Background=""Transparent"" Height=""16""/>
                                        </ControlTemplate>
                                    </RepeatButton.Template>
                                </RepeatButton>
                            </Track.IncreaseRepeatButton>
                            <Track.Thumb>
                                <Thumb Width=""12"" Height=""16"" Cursor=""Hand"">
                                    <Thumb.Template>
                                        <ControlTemplate TargetType=""{x:Type Thumb}"">
                                            <Border x:Name=""bar"" CornerRadius=""1"" Background=""{DynamicResource Theme.Surface}"" BorderBrush=""{DynamicResource Theme.Accent}"" BorderThickness=""2""/>
                                            <ControlTemplate.Triggers>
                                                <Trigger Property=""IsMouseOver"" Value=""True"">
                                                    <Setter TargetName=""bar"" Property=""Background"" Value=""{DynamicResource Theme.AccentSoft}""/>
                                                </Trigger>
                                                <Trigger Property=""IsDragging"" Value=""True"">
                                                    <Setter TargetName=""bar"" Property=""Background"" Value=""{DynamicResource Theme.Accent}""/>
                                                </Trigger>
                                            </ControlTemplate.Triggers>
                                        </ControlTemplate>
                                    </Thumb.Template>
                                </Thumb>
                            </Track.Thumb>
                        </Track>
                    </Grid>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
        <Style.Triggers>
            <Trigger Property=""IsEnabled"" Value=""False"">
                <Setter Property=""Opacity"" Value=""0.42""/>
                <Setter Property=""Cursor"" Value=""Arrow""/>
            </Trigger>
        </Style.Triggers>
    </Style>

    <!-- TabControl & TabItem (used by AddNodeDialog / QrShareDialog) -->
    <Style TargetType=""{x:Type TabItem}"">
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextMuted}""/>
        <Setter Property=""FontWeight"" Value=""SemiBold""/>
        <Setter Property=""FontSize"" Value=""12.5""/>
        <Setter Property=""Padding"" Value=""12,7""/>
        <Setter Property=""Margin"" Value=""0,0,2,0""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type TabItem}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            BorderBrush=""Transparent""
                            BorderThickness=""0,0,0,2""
                            Padding=""{TemplateBinding Padding}"">
                        <ContentPresenter ContentSource=""Header"" HorizontalAlignment=""Center"" VerticalAlignment=""Center""/>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""IsMouseOver"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.Hover}""/>
                            <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
                        </Trigger>
                        <Trigger Property=""IsSelected"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""BorderBrush"" Value=""{DynamicResource Theme.Accent}""/>
                            <Setter Property=""Foreground"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style TargetType=""{x:Type TabControl}"">
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""BorderThickness"" Value=""0""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type TabControl}"">
                    <Grid>
                        <Grid.RowDefinitions>
                            <RowDefinition Height=""Auto""/>
                            <RowDefinition Height=""*""/>
                        </Grid.RowDefinitions>
                        <Border Grid.Row=""0"" BorderBrush=""{DynamicResource Theme.Border}"" BorderThickness=""0,0,0,1"" Margin=""0,0,0,10"">
                            <TabPanel IsItemsHost=""True"" Background=""Transparent""/>
                        </Border>
                        <ContentPresenter x:Name=""PART_SelectedContentHost"" Grid.Row=""1"" ContentSource=""SelectedContent""/>
                    </Grid>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- ToolTip (Inverted Swiss label) -->
    <Style TargetType=""{x:Type ToolTip}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.BorderStrong}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""BorderThickness"" Value=""0""/>
        <Setter Property=""Padding"" Value=""9,5""/>
        <Setter Property=""FontSize"" Value=""11.5""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type ToolTip}"">
                    <Border Background=""{TemplateBinding Background}""
                            CornerRadius=""6""
                            MaxWidth=""380""
                            Padding=""{TemplateBinding Padding}"">
                        <ContentPresenter>
                            <ContentPresenter.Resources>
                                <Style TargetType=""{x:Type TextBlock}"">
                                    <Setter Property=""TextWrapping"" Value=""Wrap""/>
                                </Style>
                            </ContentPresenter.Resources>
                        </ContentPresenter>
                    </Border>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <!-- ContextMenu / MenuItem / Separator (Sage Slate & 5-Theme Aware) -->
    <Style TargetType=""{x:Type ContextMenu}"">
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Surface}""/>
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""BorderBrush"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""BorderThickness"" Value=""1""/>
        <Setter Property=""Padding"" Value=""4""/>
        <Setter Property=""HasDropShadow"" Value=""False""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type ContextMenu}"">
                    <Border Margin=""6""
                            Background=""{TemplateBinding Background}""
                            BorderBrush=""{TemplateBinding BorderBrush}""
                            BorderThickness=""{TemplateBinding BorderThickness}""
                            CornerRadius=""8""
                            Padding=""{TemplateBinding Padding}""
                            SnapsToDevicePixels=""True"">
                        <Border.Effect>
                            <DropShadowEffect BlurRadius=""14"" ShadowDepth=""3"" Opacity=""0.16"" Color=""#000000""/>
                        </Border.Effect>
                        <StackPanel IsItemsHost=""True"" KeyboardNavigation.DirectionalNavigation=""Cycle""/>
                    </Border>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style TargetType=""{x:Type MenuItem}"">
        <Setter Property=""Foreground"" Value=""{DynamicResource Theme.TextPrimary}""/>
        <Setter Property=""Background"" Value=""Transparent""/>
        <Setter Property=""FontSize"" Value=""12.5""/>
        <Setter Property=""Padding"" Value=""10,6""/>
        <Setter Property=""Cursor"" Value=""Hand""/>
        <Setter Property=""SnapsToDevicePixels"" Value=""True""/>
        <Setter Property=""FocusVisualStyle"" Value=""{x:Null}""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type MenuItem}"">
                    <Border x:Name=""bd""
                            Background=""{TemplateBinding Background}""
                            CornerRadius=""6""
                            Padding=""{TemplateBinding Padding}""
                            MinWidth=""172""
                            SnapsToDevicePixels=""True"">
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition Width=""*""/>
                                <ColumnDefinition Width=""Auto""/>
                            </Grid.ColumnDefinitions>
                            <ContentPresenter x:Name=""hdr""
                                              Grid.Column=""0""
                                              ContentSource=""Header""
                                              RecognizesAccessKey=""True""
                                              VerticalAlignment=""Center""/>
                            <TextBlock x:Name=""gest""
                                       Grid.Column=""1""
                                       Text=""{TemplateBinding InputGestureText}""
                                       FontFamily=""IBM Plex Mono, Cascadia Mono, Consolas, Courier New""
                                       FontSize=""11""
                                       Foreground=""{DynamicResource Theme.TextMuted}""
                                       Margin=""18,0,0,0""
                                       VerticalAlignment=""Center""/>
                        </Grid>
                    </Border>
                    <ControlTemplate.Triggers>
                        <Trigger Property=""InputGestureText"" Value="""">
                            <Setter TargetName=""gest"" Property=""Visibility"" Value=""Collapsed""/>
                        </Trigger>
                        <Trigger Property=""IsHighlighted"" Value=""True"">
                            <Setter TargetName=""bd"" Property=""Background"" Value=""{DynamicResource Theme.AccentSoft}""/>
                            <Setter Property=""Foreground"" Value=""{DynamicResource Theme.Accent}""/>
                        </Trigger>
                        <Trigger Property=""IsEnabled"" Value=""False"">
                            <Setter TargetName=""bd"" Property=""Opacity"" Value=""0.42""/>
                        </Trigger>
                    </ControlTemplate.Triggers>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style TargetType=""{x:Type Separator}"">
        <Setter Property=""Height"" Value=""1""/>
        <Setter Property=""Margin"" Value=""8,4""/>
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""Opacity"" Value=""0.65""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Separator}"">
                    <Border Height=""{TemplateBinding Height}""
                            Background=""{TemplateBinding Background}""
                            SnapsToDevicePixels=""True""/>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

    <Style x:Key=""{x:Static MenuItem.SeparatorStyleKey}"" TargetType=""{x:Type Separator}"">
        <Setter Property=""Height"" Value=""1""/>
        <Setter Property=""Margin"" Value=""8,4""/>
        <Setter Property=""Background"" Value=""{DynamicResource Theme.Border}""/>
        <Setter Property=""Opacity"" Value=""0.65""/>
        <Setter Property=""Template"">
            <Setter.Value>
                <ControlTemplate TargetType=""{x:Type Separator}"">
                    <Border Height=""{TemplateBinding Height}""
                            Background=""{TemplateBinding Background}""
                            SnapsToDevicePixels=""True""/>
                </ControlTemplate>
            </Setter.Value>
        </Setter>
    </Style>

</ResourceDictionary>";
            return (ResourceDictionary)XamlReader.Parse(xaml);
        }

    }
}
