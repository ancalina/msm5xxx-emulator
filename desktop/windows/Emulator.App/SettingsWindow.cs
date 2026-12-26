using System.Text.Json;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Msm5xxx.Desktop.Core;
using Windows.System;

namespace Msm5xxx.Desktop;

internal sealed class SettingsWindow : DesktopWindow
{
    private readonly BackendClient backend;
    private readonly Func<Task>? restart;
    private readonly StackPanel form = new() { Spacing = 20, Margin = new(24) };
    private readonly ScrollViewer page = new() { VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    private readonly StackPanel hardwarePanel = new() { Spacing = 16 };
    private readonly Dictionary<string, Func<string>> hardware = [];
    private readonly List<Action> translate = [];
    private readonly SemaphoreSlim saving = new(1, 1);
    private readonly Task initialize;
    private Task pending = Task.CompletedTask;
    private readonly TextBox networkTime = new();
    private readonly TextBlock timeError = new() { TextWrapping = TextWrapping.Wrap, Visibility = Visibility.Collapsed };
    private string? savedLanguage;
    private string savedTime = "";
    private bool updating, timeSaving, hardwareApplying;
    private bool closeWithoutWaiting;
    private bool timeApplyPending;

    public SettingsWindow(BackendClient backend, Strings text, Func<Task>? restart)
    {
        this.backend = backend; this.restart = restart; Text = text;
        Title = Text["settings"];
        page.Content = form; Body.Children.Add(page);
        MinimumClientWidth = 480; MinimumClientHeight = 420;
        NativeWindow.ResizeClient(this, 640, 740, fitToWorkArea: true);
        initialize = Guard(InitializeAsync);
    }

    protected override bool CanRetry => false;

    private TextBlock Heading(string key, double size = 20)
    {
        var label = Label(Text[key], size);
        translate.Add(() => label.Text = Text[key]);
        return label;
    }

    private async Task InitializeAsync()
    {
        page.IsEnabled = false;
        try
        {
            var current = await backend.CallAsync("settings.get");
            if (IsClosing) return;
            form.Children.Add(Heading(restart is null ? "defaults_notice" : "restart_notice", 14));
            form.Children.Add(Heading("app_settings"));
            AddUpdates();
            foreach (var key in new[] { "persistent_state", "virtual_network", "network_host_time", "experimental_rex", "uim_card_present" })
            {
                var saved = current.GetProperty(key).GetBoolean();
                var toggle = new ToggleSwitch { IsOn = saved, HorizontalAlignment = HorizontalAlignment.Stretch };
                translate.Add(() =>
                {
                    toggle.Header = Text[key]; toggle.OnContent = Text["power_on"]; toggle.OffContent = Text["power_off"];
                    AutomationProperties.SetName(toggle, Text[key]);
                });
                toggle.Toggled += async (_, _) =>
                {
                    if (updating) return;
                    var requested = toggle.IsOn;
                    await ChangeAsync(toggle, async () =>
                    {
                        try
                        {
                            await backend.CallAsync("settings.set", new { key, value = requested }); saved = requested;
                            if (restart is not null) await restart();
                        }
                        catch { updating = true; toggle.IsOn = saved; updating = false; throw; }
                    });
                };
                form.Children.Add(toggle);
            }
            foreach (var (key, minimum, maximum) in new[] {
                ("network_signal", 0, 100), ("network_sid", -1, 32767),
                ("network_nid", -1, 65535), ("uim_sid", 0, 32767), ("uim_nid", 0, 65535) })
            {
                var saved = current.GetProperty(key).GetInt32();
                var number = new NumberBox { Minimum = minimum, Maximum = maximum, Value = saved,
                    NumberFormatter = new Windows.Globalization.NumberFormatting.DecimalFormatter { FractionDigits = 0 },
                    SpinButtonPlacementMode = NumberBoxSpinButtonPlacementMode.Compact };
                translate.Add(() => { number.Header = Text[key]; AutomationProperties.SetName(number, Text[key]); });
                var changing = false;
                number.ValueChanged += async (_, _) =>
                {
                    if (changing || double.IsNaN(number.Value) || number.Value == saved) return;
                    var value = (int)Math.Round(number.Value, MidpointRounding.AwayFromZero);
                    changing = true; number.Value = value; changing = false;
                    if (value == saved) return;
                    await ChangeAsync(number, async () =>
                    {
                        try
                        {
                            await backend.CallAsync("settings.set", new { key, value }); saved = value;
                            if (restart is not null) await restart();
                        }
                        catch { changing = true; number.Value = saved; changing = false; throw; }
                    });
                };
                form.Children.Add(number);
            }
            var zone = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
            var automaticZone = new ComboBoxItem();
            zone.Items.Add(automaticZone);
            for (var offset = -32; offset <= 31; offset++)
                zone.Items.Add(new ComboBoxItem { Content = $"UTC{(offset < 0 ? "-" : "+")}{Math.Abs(offset) / 2:00}:{Math.Abs(offset) % 2 * 30:00}" });
            var savedZone = current.GetProperty("network_timezone").GetInt32();
            zone.SelectedIndex = savedZone + 33;
            var zoneChanging = false;
            translate.Add(() =>
            {
                zone.Header = Text["network_timezone"]; automaticZone.Content = Text["network_automatic"];
                AutomationProperties.SetName(zone, Text["network_timezone"]);
            });
            zone.SelectionChanged += async (_, _) =>
            {
                if (zoneChanging || zone.SelectedIndex < 0) return;
                var value = zone.SelectedIndex - 33;
                if (value == savedZone) return;
                await ChangeAsync(zone, async () =>
                {
                    try
                    {
                        await backend.CallAsync("settings.set", new { key = "network_timezone", value }); savedZone = value;
                        if (restart is not null) await restart();
                    }
                    catch { zoneChanging = true; zone.SelectedIndex = savedZone + 33; zoneChanging = false; throw; }
                });
            };
            form.Children.Add(zone);
            foreach (var key in new[] { "uim_mdn", "uim_imsi", "uim_min", "uim_pin", "uim_phonebook", "uim_sms" })
            {
                var saved = current.GetProperty(key).GetString() ?? "";
                Func<string> read;
                if (key == "uim_pin")
                {
                    var pin = new PasswordBox { Password = saved };
                    translate.Add(() => { pin.Header = Text[key]; AutomationProperties.SetName(pin, Text[key]); });
                    form.Children.Add(pin);
                    read = () => pin.Password;
                }
                else
                {
                    var editor = new TextBox { Text = saved, AcceptsReturn = key is "uim_phonebook" or "uim_sms",
                        TextWrapping = TextWrapping.Wrap, MinHeight = key is "uim_phonebook" or "uim_sms" ? 72 : 32 };
                    translate.Add(() => { editor.Header = Text[key]; AutomationProperties.SetName(editor, Text[key]); });
                    form.Children.Add(editor);
                    read = () => editor.Text;
                }
                var applyCard = new Button { HorizontalAlignment = HorizontalAlignment.Right };
                translate.Add(() =>
                {
                    applyCard.Content = Text["apply"];
                    AutomationProperties.SetName(applyCard, $"{Text["apply"]} {Text[key]}");
                });
                applyCard.Click += async (_, _) => await ChangeAsync(applyCard, async () =>
                {
                    var value = read();
                    if (saved == value) return;
                    await backend.CallAsync("settings.set", new { key, value });
                    saved = value;
                    if (restart is not null) await restart();
                });
                form.Children.Add(applyCard);
            }
            var battery = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
            battery.Items.Add(new ComboBoxItem());
            for (var level = 0; level <= 100; level++) battery.Items.Add(new ComboBoxItem { Content = $"{level}%" });
            var savedBattery = current.GetProperty("battery_level").GetInt32();
            battery.SelectedIndex = savedBattery + 1;
            translate.Add(() =>
            {
                battery.Header = Text["battery_level"];
                ((ComboBoxItem)battery.Items[0]).Content = Text["battery_default"];
                AutomationProperties.SetName(battery, Text["battery_level"]);
            });
            battery.SelectionChanged += async (_, _) =>
            {
                if (updating || battery.SelectedIndex < 0) return;
                var requested = battery.SelectedIndex - 1;
                await ChangeAsync(battery, async () =>
                {
                    try
                    {
                        await backend.CallAsync("settings.set", new { key = "battery_level", value = requested });
                        savedBattery = requested;
                        await App.Instance.RefreshBatteryAsync(backend, requested);
                    }
                    catch { updating = true; battery.SelectedIndex = savedBattery + 1; updating = false; throw; }
                });
            };
            form.Children.Add(battery);
            form.Children.Add(Heading("battery_live", 14));
            savedTime = current.GetProperty("network_start_time").GetString() ?? "";
            networkTime.Text = savedTime;
            translate.Add(() =>
            {
                networkTime.Header = Text["network_start_time"]; networkTime.PlaceholderText = Text["time_format"];
                AutomationProperties.SetName(networkTime, Text["network_start_time"]);
            });
            networkTime.LostFocus += async (_, _) => await SaveTimeAsync();
            networkTime.KeyDown += async (_, args) =>
            {
                if (args.Key == VirtualKey.Enter) { args.Handled = true; await SaveTimeAsync(); }
            };
            form.Children.Add(networkTime);
            form.Children.Add(timeError);
            form.Children.Add(Heading("network_time_source_notice", 14));
            AutomationProperties.SetLiveSetting(timeError, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
            translate.Add(() =>
            {
                if (timeError.Visibility == Visibility.Visible) SetTimeError(Text["network_time_error"]);
            });
            var languages = new[] { "auto", "ko", "en" };
            form.Children.Add(Heading("appearance_notice", 14));
            savedLanguage = current.GetProperty("ui_language").GetString();
            var language = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
            foreach (var _ in languages) language.Items.Add(new ComboBoxItem());
            translate.Add(() =>
            {
                var selected = Math.Max(0, Array.IndexOf(languages, savedLanguage));
                language.SelectedIndex = -1;
                language.Header = Text["ui_language"];
                var names = new[] { Text["default_language"], "한국어", "English" };
                for (var i = 0; i < names.Length; i++) ((ComboBoxItem)language.Items[i]).Content = names[i];
                language.SelectedIndex = selected; AutomationProperties.SetName(language, Text["ui_language"]);
            });
            language.SelectionChanged += async (_, _) =>
            {
                if (updating || language.SelectedIndex < 0) return;
                var requested = languages[language.SelectedIndex];
                await ChangeAsync(language, async () =>
                {
                    try
                    {
                        await backend.CallAsync("settings.set", new { key = "ui_language", value = requested });
                        savedLanguage = requested;
                        await App.Instance.RefreshLanguagesAsync();
                    }
                    catch { updating = true; language.SelectedIndex = Math.Max(0, Array.IndexOf(languages, savedLanguage)); updating = false; throw; }
                });
            };
            form.Children.Add(language);
            var icon = new ComboBox { HorizontalAlignment = HorizontalAlignment.Stretch };
            icon.Items.Add(new ComboBoxItem()); icon.Items.Add(new ComboBoxItem());
            translate.Add(() =>
            {
                icon.SelectedIndex = -1;
                icon.Header = Text["app_icon"];
                ((ComboBoxItem)icon.Items[0]).Content = Text["icon_full"]; ((ComboBoxItem)icon.Items[1]).Content = Text["icon_simple"];
                icon.SelectedIndex = WindowIcons.Simple ? 1 : 0; AutomationProperties.SetName(icon, Text["app_icon"]);
            });
            icon.SelectionChanged += async (_, _) =>
            {
                if (updating || icon.SelectedIndex < 0) return;
                var requested = icon.SelectedIndex == 1;
                await ChangeAsync(icon, () =>
                {
                    try { WindowIcons.SetSimple(requested); }
                    catch { updating = true; icon.SelectedIndex = WindowIcons.Simple ? 1 : 0; updating = false; throw; }
                    return Task.CompletedTask;
                });
            };
            form.Children.Add(icon);
            if (restart is not null)
            {
                form.Children.Add(Heading("hardware_settings"));
                form.Children.Add(hardwarePanel);
                var apply = new Button { HorizontalAlignment = HorizontalAlignment.Left };
                translate.Add(() => { apply.Content = Text["apply"]; AutomationProperties.SetName(apply, Text["apply"]); });
                apply.Click += async (_, _) => await ChangeAsync(apply, async () =>
                {
                    hardwareApplying = true;
                    foreach (var section in hardwarePanel.Children.OfType<Control>()) section.IsEnabled = false;
                    try
                    {
                        var values = hardware.ToDictionary(pair => pair.Key, pair => pair.Value());
                        if (values.TryGetValue("model", out var model) && string.IsNullOrWhiteSpace(model))
                            throw new FormatException(Text["validation_00"]);
                        await backend.CallAsync("session.apply_settings", new { values });
                        await restart();
                        await LoadHardwareAsync();
                    }
                    finally
                    {
                        hardwareApplying = false;
                        foreach (var section in hardwarePanel.Children.OfType<Control>()) section.IsEnabled = true;
                    }
                });
                form.Children.Add(apply);
                await LoadHardwareAsync();
            }
            Relabel();
        }
        finally { page.IsEnabled = true; }
    }

    private void AddUpdates()
    {
        var content = new StackPanel { Spacing = 16 };
        var section = new Expander { Content = content, HorizontalAlignment = HorizontalAlignment.Stretch, IsExpanded = true };
        var preferences = InstallPreferences.Load();
        var automatic = new ToggleSwitch { IsOn = preferences.Automatic };
        var check = new Button();
        AutomationProperties.SetAutomationId(check, "updates-check");
        AutomationProperties.SetAutomationId(automatic, "updates-automatic");
        var status = new TextBlock { TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetLiveSetting(status, Microsoft.UI.Xaml.Automation.Peers.AutomationLiveSetting.Polite);
        var restartUpdate = new Button { Visibility = DesktopUpdates.Instance.Ready ? Visibility.Visible : Visibility.Collapsed };
        AutomationProperties.SetAutomationId(restartUpdate, "updates-restart");
        translate.Add(() =>
        {
            section.Header = Text["updates"];
            automatic.Header = Text["update_automatic"];
            automatic.OnContent = Text["power_on"]; automatic.OffContent = Text["power_off"];
            check.Content = Text["update_check"];
            restartUpdate.Content = Text["update_restart"];
            AutomationProperties.SetName(automatic, Text["update_automatic"]);
        });
        automatic.Toggled += async (_, _) =>
        {
            if (updating) return;
            await ChangeAsync(automatic, () =>
            {
                try { preferences = preferences with { Automatic = automatic.IsOn }; preferences.Save(); }
                catch { updating = true; automatic.IsOn = !automatic.IsOn; updating = false; throw; }
                return Task.CompletedTask;
            });
        };
        check.Click += async (_, _) => await ChangeAsync(check, async () =>
        {
            status.Text = Text["update_checking"];
            try
            {
                var ready = await DesktopUpdates.Instance.CheckAsync();
                status.Text = Text[ready ? "update_ready" : "update_current"];
                restartUpdate.Visibility = ready ? Visibility.Visible : Visibility.Collapsed;
            }
            catch { status.Text = ""; throw; }
        });
        restartUpdate.Click += async (_, _) => await Guard(DesktopUpdates.Instance.RestartAsync);
        content.Children.Add(automatic); content.Children.Add(check); content.Children.Add(status); content.Children.Add(restartUpdate);
        form.Children.Add(section);
    }

    private void Relabel()
    {
        updating = true;
        try
        {
            Title = Text["settings"]; AutomationProperties.SetName(Commands, Text["settings"]);
            foreach (var update in translate) update();
        }
        finally { updating = false; }
    }

    internal async Task RefreshLanguageAsync()
    {
        await initialize;
        if (IsClosing) return;
        var language = (await backend.CallAsync("hello")).GetProperty("language").GetString() ?? "auto";
        if (language == Text.Language) return;
        savedLanguage = (await backend.CallAsync("settings.get")).GetProperty("ui_language").GetString();
        Text = new(language); Relabel();
        if (restart is not null) await LoadHardwareAsync(preserve: true);
    }

    private async Task LoadHardwareAsync(bool preserve = false)
    {
        var settings = (await backend.CallAsync("session.settings")).As<HardwareSettings>();
        if (IsClosing) return;
        var drafts = preserve ? hardware.ToDictionary(pair => pair.Key, pair => pair.Value()) : new Dictionary<string, string>();
        hardware.Clear(); hardwarePanel.Children.Clear();
        foreach (var section in settings.Sections)
        {
            var group = new StackPanel { Spacing = 12 };
            foreach (var field in section.Fields)
            {
                var value = drafts.GetValueOrDefault(field.Name, field.Value);
                if (field.Choices is { } choices)
                {
                    var values = choices.Contains(value) ? choices : choices.Prepend(value).ToArray();
                    var picker = new ComboBox { Header = field.Label, ItemsSource = values, SelectedItem = value, HorizontalAlignment = HorizontalAlignment.Stretch };
                    AutomationProperties.SetName(picker, field.Label); group.Children.Add(picker);
                    hardware[field.Name] = () => picker.SelectedItem?.ToString() ?? value;
                }
                else
                {
                    var input = new TextBox { Header = field.Label, Text = value };
                    AutomationProperties.SetName(input, field.Label); group.Children.Add(input);
                    hardware[field.Name] = () => input.Text;
                }
            }
            hardwarePanel.Children.Add(new Expander { IsEnabled = !hardwareApplying, Header = section.Title, Content = group, HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Stretch });
        }
    }

    private Task ChangeAsync(Control control, Func<Task> change)
    {
        var work = SaveAsync();
        pending = Task.WhenAll(pending, work);
        return work;
        async Task SaveAsync()
        {
            control.IsEnabled = false;
            await saving.WaitAsync();
            try { await Guard(async () => { await change(); Error.IsOpen = false; }); }
            finally { saving.Release(); control.IsEnabled = true; }
        }
    }

    private void SetTimeError(string? message)
    {
        var value = message ?? "";
        if (timeError.Text == value) return;
        timeError.Text = value;
        timeError.Visibility = message is null ? Visibility.Collapsed : Visibility.Visible;
        AutomationProperties.SetHelpText(networkTime, value);
        var peer = Microsoft.UI.Xaml.Automation.Peers.FrameworkElementAutomationPeer.FromElement(timeError)
            ?? Microsoft.UI.Xaml.Automation.Peers.FrameworkElementAutomationPeer.CreatePeerForElement(timeError);
        peer?.RaiseAutomationEvent(Microsoft.UI.Xaml.Automation.Peers.AutomationEvents.LiveRegionChanged);
    }

    private async Task SaveTimeAsync()
    {
        if (timeSaving) return;
        if (networkTime.Text == savedTime && !timeApplyPending) { SetTimeError(null); return; }
        var requested = networkTime.Text;
        if (!SettingsValidation.NetworkTime(requested)) { SetTimeError(Text["network_time_error"]); return; }
        SetTimeError(null);
        timeSaving = true;
        try
        {
            await ChangeAsync(networkTime, async () =>
            {
                if (requested != savedTime)
                {
                    await backend.CallAsync("settings.set", new { key = "network_start_time", value = requested });
                    savedTime = requested;
                    timeApplyPending = restart is not null;
                }
                if (timeApplyPending)
                {
                    try
                    {
                        var state = await backend.CallAsync("session.state");
                        if (state.GetProperty("running").GetBoolean())
                            await backend.CallAsync("session.network_time");
                        timeApplyPending = false;
                    }
                    catch (Exception error)
                    { throw new IOException(Text["network_time_apply_error"] + "\n" + error.Message, error); }
                }
            });
            if (timeApplyPending && !IsClosing)
                Error.ActionButton = Button(Text["retry"], SaveTimeAsync);
        }
        finally { timeSaving = false; }
    }

    protected override async Task<bool> CanCloseAsync()
    {
        if (closeWithoutWaiting) return true;
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            await initialize.WaitAsync(deadline.Token);
            await pending.WaitAsync(deadline.Token);
            await SaveTimeAsync().WaitAsync(deadline.Token);
        }
        catch (OperationCanceledException) when (deadline.IsCancellationRequested)
        {
            ShowError(new TimeoutException(Text["settings_wait_timeout"]));
            Error.ActionButton = Button(Text["close_without_waiting"], async () =>
            {
                closeWithoutWaiting = true;
                await ShutdownAndCloseAsync();
            });
            return false;
        }
        if (networkTime.Text == savedTime) return true;
        networkTime.StartBringIntoView();
        networkTime.Focus(FocusState.Programmatic);
        return false;
    }
}
