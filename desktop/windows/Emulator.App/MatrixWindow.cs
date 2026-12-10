using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Msm5xxx.Desktop.Core;
using Windows.System;

namespace Msm5xxx.Desktop;

internal sealed class MatrixWindow : DesktopWindow
{
    private readonly BackendClient backend;
    private readonly Func<Task> refreshKeys;
    private readonly StackPanel panel = new() { Spacing = 12, Margin = new(16) };
    private readonly SemaphoreSlim contactGate = new(1, 1);
    private InputMatrix? matrix;
    private MatrixBinding[] bindings = [];
    private MatrixRole[] roles = [];
    private (int Row, int Column)? held;
    private bool editing;
    private readonly Task initialize;

    public MatrixWindow(BackendClient backend, Strings text, Func<Task> refreshKeys)
    {
        this.backend = backend; Text = text; this.refreshKeys = refreshKeys;
        Title = Text["matrix_title"];
        Body.Children.Add(new ScrollViewer { Content = panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        NativeWindow.ResizeClient(this, 700, 600, fitToWorkArea: true);
        Activated += (_, args) => { if (args.WindowActivationState == WindowActivationState.Deactivated) _ = Guard(ReleaseAsync); };
        initialize = Guard(InitializeAsync);
    }

    protected override bool CanRetry => false;
    private async Task InitializeAsync()
    {
        var result = await backend.CallAsync("session.matrix");
        matrix = result.ValueKind == JsonValueKind.Null ? null : result.As<InputMatrix>();
        await RefreshAsync();
    }
    private async Task RefreshAsync()
    {
        bindings = (await backend.CallAsync("session.matrix_bindings")).As<MatrixBinding[]>();
        roles = (await backend.CallAsync("ui.layout", new { all_keys = true })).As<MatrixCatalogue>().Keys;
        Render();
    }
    private async Task EditedAsync()
    {
        await RefreshAsync();
        await refreshKeys();
    }
    private void Render()
    {
        panel.Children.Clear();
        var bar = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var edit = new Button { Content = Text[editing ? "matrix_done" : "matrix_edit"], IsEnabled = matrix is not null };
        edit.Click += async (_, _) => await Guard(async () => { await ReleaseAsync(); editing = !editing; Render(); });
        var reset = new Button { Content = Text["matrix_reset_all"], IsEnabled = editing && matrix is not null };
        reset.Click += async (_, _) => await Guard(ResetAllAsync);
        bar.Children.Add(edit); bar.Children.Add(reset); panel.Children.Add(bar);
        panel.Children.Add(new TextBlock { Text = Text[matrix is null ? "matrix_unavailable" : editing ? "matrix_edit_help" : "matrix_normal_help"], TextWrapping = TextWrapping.Wrap });
        if (matrix is null) return;
        var grid = new Grid { ColumnSpacing = 4, RowSpacing = 4 };
        grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        for (var c = 0; c < matrix.Columns; c++) grid.ColumnDefinitions.Add(new() { Width = GridLength.Auto });
        for (var r = 0; r <= matrix.Rows; r++) grid.RowDefinitions.Add(new() { Height = GridLength.Auto });
        for (var c = 0; c < matrix.Columns; c++) Add(grid, new TextBlock { Text = $"{Text["matrix_column"]} {c}" }, 0, c + 1);
        for (var r = 0; r < matrix.Rows; r++)
        {
            Add(grid, new TextBlock { Text = $"{Text["matrix_row"]} {r}" }, r + 1, 0);
            for (var c = 0; c < matrix.Columns; c++)
            {
                int row = r, column = c;
                var description = MatrixCell.Describe(matrix.Codes[r][c], bindings, roles, r, c, source => Text["matrix_" + source]);
                var accessible = $"{Text["matrix_row"]} {r}, {Text["matrix_column"]} {c}: {description.Replace('\n', ' ')}";
                var button = new Button { Content = new TextBlock { Text = description, TextWrapping = TextWrapping.Wrap }, MinWidth = 110, MinHeight = 65, HorizontalAlignment = HorizontalAlignment.Stretch };
                AutomationProperties.SetName(button, accessible); ToolTipService.SetToolTip(button, accessible);
                bool pointer = false, key = false;
                button.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler((_, e) =>
                {
                    if (editing || !e.GetCurrentPoint(button).Properties.IsLeftButtonPressed) return;
                    pointer = true; button.CapturePointer(e.Pointer); _ = Guard(() => PressAsync(row, column));
                }), true);
                PointerEventHandler release = (_, _) => { if (!pointer) return; _ = Guard(ReleaseAsync); DispatcherQueue.TryEnqueue(() => pointer = false); };
                button.AddHandler(UIElement.PointerReleasedEvent, release, true);
                button.PointerCanceled += release; button.PointerCaptureLost += release;
                button.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler((_, e) =>
                {
                    if (editing || e.Key is not (VirtualKey.Space or VirtualKey.Enter) || key) return;
                    key = true; _ = Guard(() => PressAsync(row, column));
                }), true);
                button.AddHandler(UIElement.KeyUpEvent, new KeyEventHandler((_, e) =>
                {
                    if (!key || e.Key is not (VirtualKey.Space or VirtualKey.Enter)) return;
                    _ = Guard(ReleaseAsync); DispatcherQueue.TryEnqueue(() => key = false);
                }), true);
                button.LostFocus += (_, _) => { if (key) { key = false; _ = Guard(ReleaseAsync); } };
                button.Click += async (_, _) => await Guard(async () =>
                {
                    if (editing) await ChooseAsync(row, column);
                    else if (!pointer && !key) { await PressAsync(row, column); await ReleaseAsync(); }
                });
                Add(grid, button, r + 1, c + 1);
            }
        }
        panel.Children.Add(grid);
    }
    private static void Add(Grid grid, FrameworkElement element, int row, int column)
    { Grid.SetRow(element, row); Grid.SetColumn(element, column); grid.Children.Add(element); }
    private async Task PressAsync(int row, int column)
    {
        await contactGate.WaitAsync();
        try
        {
            await ReleaseLockedAsync();
            if (!(await backend.CallAsync("session.contact", new { row, column, pressed = true })).GetBoolean()) throw new IOException(Text["matrix_rejected"]);
            held = (row, column);
        }
        finally { contactGate.Release(); }
    }
    private async Task ReleaseLockedAsync()
    {
        if (held is not { } cell) return;
        if (!(await backend.CallAsync("session.contact", new { row = cell.Row, column = cell.Column, pressed = false })).GetBoolean())
            throw new IOException(Text["matrix_rejected"]);
        held = null;
    }
    private async Task ReleaseAsync()
    {
        await contactGate.WaitAsync();
        try { await ReleaseLockedAsync(); } finally { contactGate.Release(); }
    }
    protected override Task BeforeDialogAsync() => ReleaseAsync();
    protected override async Task ShutdownAsync() { await initialize; await ReleaseAsync(); }
    private async Task ChooseAsync(int row, int column)
    {
        var chooser = new ComboBox { Header = Text["matrix_choose"], HorizontalAlignment = HorizontalAlignment.Stretch };
        foreach (var role in roles) chooser.Items.Add(role.AccessibleName);
        if (roles.Length > 0) chooser.SelectedIndex = 0;
        var dialog = new ContentDialog { Title = $"{Text["matrix_row"]} {row}, {Text["matrix_column"]} {column}", Content = chooser,
            PrimaryButtonText = Text["matrix_assign"], IsPrimaryButtonEnabled = roles.Length > 0, SecondaryButtonText = Text["matrix_reset_cell"], CloseButtonText = Text["cancel"] };
        var result = await ShowDialogAsync(dialog);
        if (result == ContentDialogResult.None) return;
        int? bit = result == ContentDialogResult.Secondary ? null : roles[chooser.SelectedIndex].Bit;
        await backend.CallAsync("session.set_matrix_binding", new { row, column, bit });
        await EditedAsync();
    }
    private async Task ResetAllAsync()
    {
        var result = await ShowDialogAsync(new ContentDialog { Title = Text["matrix_reset_all"], Content = Text["matrix_confirm"], PrimaryButtonText = Text["matrix_reset_all"], CloseButtonText = Text["cancel"] });
        if (result != ContentDialogResult.Primary) return;
        await backend.CallAsync("session.reset_matrix_bindings");
        await EditedAsync();
    }
}
