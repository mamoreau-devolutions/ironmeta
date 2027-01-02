using System.Collections.Immutable;
using Avalonia.Controls;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Ui;
using Devolutions.HvManager.Desktop.Windows;

namespace Devolutions.HvManager.Desktop.State;

/// <summary>The state of a server of the list at the left.</summary>
public abstract record ServerStatus
{
    private ServerStatus()
    {
    }

    public static ServerStatus Disconnected { get; } = new DisconnectedStatus();

    public static ServerStatus Connecting { get; } = new ConnectingStatus();

    public bool IsConnected => this is ConnectedStatus;

    public sealed record DisconnectedStatus : ServerStatus;

    public sealed record ConnectingStatus : ServerStatus;

    public sealed record ConnectedStatus(string Transport) : ServerStatus;

    /// <summary>
    /// The connection could not be made: it is tried again only when the user asks, because a wrong password that is sent again
    /// and again locks the account.
    /// </summary>
    public sealed record FailedStatus(string Reason) : ServerStatus;

    /// <summary>The connection worked, then stopped to.</summary>
    public sealed record LostStatus(string Reason) : ServerStatus;
}

/// <summary>A Hyper-V host of the list at the left.</summary>
public sealed record ServerEntry
{
    public ServerEntry(ServerConnectionConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        Key = $"{config.Host.ToLowerInvariant()}::{config.Label}";
        Config = config;
    }

    public string Key { get; init; }

    public ServerConnectionConfig Config { get; init; }

    public ServerStatus Status { get; init; } = ServerStatus.Disconnected;

    public HostInfo? HostInfo { get; init; }

    public IReadOnlyList<VmSummary> Vms { get; init; } = [];

    /// <summary>Whether the main window shows it: not when only a console uses it.</summary>
    public bool IsListed { get; init; } = true;

    /// <summary>Whether the service that runs the virtual machines does.</summary>
    public bool IsServiceRunning => HostInfo is null || HostInfo.VmmsRunning;

    /// <summary>The virtual machines with these identifiers that are still there.</summary>
    public IReadOnlyList<VmSummary> Machines(IReadOnlyList<string> ids) => [.. Vms.Where(vm => ids.Contains(vm.Id))];

    public bool Equals(ServerEntry? other) =>
        other is not null && Key == other.Key && Config == other.Config && Status == other.Status
        && HostInfo == other.HostInfo && IsListed == other.IsListed && Vms.SequenceEqual(other.Vms);

    public override int GetHashCode() => HashCode.Combine(Key, Status);
}

/// <summary>The result of an operation: a value, or the exception that it ended with.</summary>
public readonly record struct Outcome<T>(T? Value, Exception? Error)
{
    public bool IsOk => Error is null;

    public static Outcome<T> Ok(T value) => new(value, null);

    public static Outcome<T> Fail(Exception error) => new(default, error);
}

/// <summary>What an operation that returns nothing returns.</summary>
public readonly record struct Unit;

/// <summary>The state of the application, shared by the main window and the dialogs.</summary>
public sealed class AppState
{
    /// <summary>How soon a host is read again while something changes on it.</summary>
    private static readonly TimeSpan ShortInterval = TimeSpan.FromSeconds(2);

    /// <summary>How many lines the error banner keeps.</summary>
    private const int ErrorLines = 4;

    /// <summary>The details read last of each virtual machine, to show until new ones are there.</summary>
    private readonly Dictionary<string, VmDetails> _knownDetails = [];

    /// <summary>The hosts that are being read, and whether they must be read once more after that.</summary>
    private readonly Dictionary<string, bool> _refreshes = [];

    private long _nextActivity;
    private DetailsRead _detailsRead;

    public AppState(AppPreferences preferences)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        Preferences = preferences;
        var servers = preferences.Servers.Select(config => new ServerEntry(config)).ToList();
        Servers = new(servers, SequenceComparer<ServerEntry>.Instance);
        SelectedServerKey = new(servers.FirstOrDefault()?.Key);
        SortColumn = new(VmColumns.FromKey(preferences.SortColumn) ?? VmColumn.Name);
        SortsDescending = new(preferences.SortsDescending);
        Columns = new(VmColumns.FromKeys(preferences.VisibleColumns), SequenceComparer<VmColumn>.Instance);
        ColumnWidths = new(
            preferences.ColumnWidths.ToImmutableSortedDictionary(StringComparer.Ordinal), DictionaryComparer.Instance);
        IsRefreshingItself = new(preferences.RefreshIntervalSecs > 0);
        ThemePref = new(preferences.Theme);
    }

    /// <summary>The effects of the application, which live as long as it.</summary>
    public Scope Scope { get; } = new();

    public Backend Backend { get; } = new();

    public Signal<IReadOnlyList<ServerEntry>> Servers { get; }

    public Signal<string?> SelectedServerKey { get; }

    public Signal<string> FilterText { get; } = new("");

    public Signal<VmColumn> SortColumn { get; }

    public Signal<bool> SortsDescending { get; }

    public Signal<IReadOnlyList<VmColumn>> Columns { get; }

    /// <summary>Those that the user changed, in thousandths of the width of an average column.</summary>
    public Signal<ImmutableSortedDictionary<string, uint>> ColumnWidths { get; }

    public Signal<bool> IsRefreshingItself { get; }

    public Signal<IReadOnlyList<string>> SelectedVmIds { get; } = new([], SequenceComparer<string>.Instance);

    /// <summary>Null also when the virtual machine as it is now is selected in the tree of checkpoints.</summary>
    public Signal<string?> SelectedCheckpointId { get; } = new(null);

    /// <summary>Of the selected virtual machine, when there is exactly one.</summary>
    public Signal<VmDetails?> Details { get; } = new(null);

    public Signal<CheckpointDetails?> CheckpointDetails { get; } = new(null);

    /// <summary>The virtual machines whose guests were asked to shut down and have not yet.</summary>
    public Signal<ImmutableSortedSet<string>> ShuttingDown { get; } = new(ImmutableSortedSet<string>.Empty);

    public Signal<string> StatusText { get; } = new("Ready");

    /// <summary>Operations started with <see cref="Run{T}"/> that have not finished, with their number.</summary>
    public Signal<IReadOnlyList<(long Id, string Label)>> Activities { get; } = new([]);

    public Signal<string?> ErrorBanner { get; } = new(null);

    public Signal<ThemePreference> ThemePref { get; }

    /// <summary>Kept in step with the file.</summary>
    public AppPreferences Preferences { get; }

    /// <summary>Set when the application closes: operations that end after that do nothing.</summary>
    public bool IsClosing { get; private set; }

    /// <summary>The window that dialogs belong to, when it is open.</summary>
    public Window? MainWindow { get; set; }

    // ---------------------------------------------------------------------
    // Servers
    // ---------------------------------------------------------------------

    /// <summary>Connect the saved servers that need no password.</summary>
    public void ConnectInitialServers()
    {
        foreach (var entry in Servers.GetUntracked())
        {
            var config = Credentials.Complete(entry.Config);
            if (config.UseCurrentUser || config.Password.Length > 0)
            {
                var key = PutServer(config, true);
                ConnectServer(key);
            }
        }
    }

    /// <summary>Add a server to the list, or change how it is connected to, and select it.</summary>
    public void AddAndConnectServer(ServerConnectionConfig config)
    {
        var key = PutServer(config, true);
        SelectServer(key);
        SaveServers();
        ConnectServer(key);
    }

    /// <summary>Returns its key.</summary>
    private string PutServer(ServerConnectionConfig config, bool isListed)
    {
        var entry = new ServerEntry(config);
        Servers.Update(list =>
        {
            var index = list.ToList().FindIndex(server => server.Key == entry.Key);
            if (index < 0)
            {
                return [.. list, entry with { IsListed = isListed }];
            }

            var changed = list.ToList();
            changed[index] = changed[index] with { Config = entry.Config, IsListed = changed[index].IsListed || isListed };
            return changed;
        });
        return entry.Key;
    }

    /// <summary>Connect to a server for a console only. Returns its key; <paramref name="done"/> gets why it failed.</summary>
    public string ConnectForConsole(ServerConnectionConfig config, Action<AppState, string?> done)
    {
        var key = PutServer(config, false);
        ConnectServerThen(key, done);
        return key;
    }

    public void RemoveServer(string serverKey)
    {
        Backend.Disconnect(serverKey);
        Servers.Update(list => [.. list.Where(server => server.Key != serverKey)]);
        if (SelectedServerKey.GetUntracked() == serverKey)
        {
            SelectedServerKey.Set(Servers.GetUntracked().FirstOrDefault()?.Key);
            SelectVms([]);
        }

        SaveServers();
    }

    public void SelectServer(string serverKey)
    {
        if (SelectedServerKey.GetUntracked() != serverKey)
        {
            SelectedServerKey.Set(serverKey);
            SelectVms([]);
        }
    }

    public void ConnectServer(string serverKey) =>
        ConnectServerThen(serverKey, (state, error) =>
        {
            if (error is not null)
            {
                state.ReportError(error);
            }
        });

    private void ConnectServerThen(string serverKey, Action<AppState, string?> done)
    {
        if (Server(serverKey) is not { } server || server.Status == ServerStatus.Connecting)
        {
            return;
        }

        UpdateServer(serverKey, server => server with { Status = ServerStatus.Connecting });
        var label = server.Config.Label;
        var connected = Backend.Connect(serverKey, server.Config);
        var activity = BeginActivity($"Connecting to {label}\u2026");
        _ = connected.ContinueWith(
            task => Dispatcher.UIThread.Post(() =>
            {
                if (IsClosing)
                {
                    return;
                }

                EndActivity(activity);
                if (task.IsCompletedSuccessfully)
                {
                    var content = task.Result;
                    UpdateServer(serverKey, server => server with
                    {
                        Status = new ServerStatus.ConnectedStatus(content.Info.TransportLabel),

                        // At once, for who looks for a virtual machine on a connected server.
                        Vms = content.Vms,
                    });
                    ShowContent(serverKey, content);
                    StatusText.Set($"Connected to {label}: {content.Vms.Count} virtual machines.");
                    done(this, null);
                }
                else
                {
                    var error = ErrorText(task.Exception?.InnerException ?? task.Exception);
                    UpdateServer(serverKey, server => server with { Status = new ServerStatus.FailedStatus(error) });
                    done(this, $"Cannot connect to {label}: {error}");
                }
            }),
            TaskScheduler.Default);
    }

    /// <summary>What the timer does: read the server again, without trying again what the user has to fix.</summary>
    public void RefreshOnTimer()
    {
        if (!IsRefreshingItself.GetUntracked() || ActiveServerUntracked() is not { } server)
        {
            return;
        }

        switch (server.Status)
        {
            case ServerStatus.ConnectedStatus:
                RefreshServer(server.Key);
                break;
            case ServerStatus.LostStatus:
                ConnectServer(server.Key);
                break;
        }
    }

    /// <summary>Read the virtual machines of a host again.</summary>
    public void RefreshServer(string serverKey)
    {
        if (_refreshes.ContainsKey(serverKey))
        {
            _refreshes[serverKey] = true;
            return;
        }

        _refreshes[serverKey] = false;
        RunQuietly(serverKey, Backend.ReadHostAsync, (state, result) =>
        {
            _refreshes.Remove(serverKey, out var isOutdated);
            if (result.IsOk)
            {
                var content = result.Value!;
                var changes = content.Vms.Any(IsChanging);
                state.ShowContent(serverKey, content);
                if (changes && !isOutdated)
                {
                    state.RefreshSoon(serverKey);
                }
            }
            else if (state.IsConnected(serverKey))
            {
                // It may have been removed or connected again meanwhile.
                var error = ErrorText(result.Error);
                state.UpdateServer(serverKey, server => server with
                {
                    Status = new ServerStatus.LostStatus(error),
                    Vms = [],
                });
                state.ReportError($"Cannot read the virtual machines: {error}");
            }

            if (isOutdated && state.IsConnected(serverKey))
            {
                state.RefreshServer(serverKey);
            }
        });
    }

    private void RefreshSoon(string serverKey) =>
        DispatcherTimer.RunOnce(
            () =>
            {
                if (!IsClosing && IsConnected(serverKey))
                {
                    RefreshServer(serverKey);
                }
            },
            ShortInterval);

    private void ShowContent(string serverKey, HostContent content)
    {
        UpdateServer(serverKey, server => server with { HostInfo = content.Info, Vms = content.Vms });
        if (SelectedServerKey.GetUntracked() != serverKey)
        {
            return;
        }

        var selected = SelectedVmIds.GetUntracked();
        var left = SelectedVmsUntracked();
        if (left.Count < selected.Count)
        {
            SelectVms([.. left.Select(vm => vm.Id)]);
        }
        else
        {
            LoadDetails();
        }
    }

    private void UpdateServer(string serverKey, Func<ServerEntry, ServerEntry> change)
    {
        var servers = Servers.GetUntracked().Select(server => server.Key == serverKey ? change(server) : server).ToList();
        Servers.SetChanged(servers);
    }

    public ServerEntry? Server(string serverKey) => Servers.GetUntracked().FirstOrDefault(server => server.Key == serverKey);

    private bool IsConnected(string serverKey) => Server(serverKey)?.Status.IsConnected == true;

    /// <summary>The selected server. Tracked.</summary>
    public ServerEntry? ActiveServer()
    {
        var key = SelectedServerKey.Get();
        return key is null ? null : Servers.Get().FirstOrDefault(server => server.Key == key);
    }

    public ServerEntry? ActiveServerUntracked() =>
        SelectedServerKey.GetUntracked() is { } key ? Server(key) : null;

    private void SaveServers()
    {
        var servers = Servers.GetUntracked().Where(server => server.IsListed).Select(server => server.Config).ToList();
        ChangePreferences(preferences => preferences.Servers = servers);
    }

    // ---------------------------------------------------------------------
    // Selection
    // ---------------------------------------------------------------------

    public void SelectVms(IEnumerable<string> ids)
    {
        // The same selection in a list that is sorted in another way.
        var sorted = ids.Order(StringComparer.Ordinal).ToList();
        if (SelectedVmIds.GetUntracked().SequenceEqual(sorted))
        {
            return;
        }

        SelectedCheckpointId.Set(null);
        CheckpointDetails.Set(null);
        var known = sorted.Count == 1 ? _knownDetails.GetValueOrDefault(sorted[0]) : null;
        Details.SetChanged(known);
        SelectedVmIds.Set(sorted);
        LoadDetails();
    }

    /// <summary>Null is the virtual machine as it is now.</summary>
    public void SelectCheckpoint(string? id)
    {
        if (SelectedCheckpointId.GetUntracked() != id)
        {
            CheckpointDetails.Set(null);
            SelectedCheckpointId.Set(id);
            LoadDetails();
        }
    }

    /// <summary>Tracked.</summary>
    public IReadOnlyList<VmSummary> SelectedVms()
    {
        var ids = SelectedVmIds.Get();
        return ActiveServer()?.Machines(ids) ?? [];
    }

    private IReadOnlyList<VmSummary> SelectedVmsUntracked()
    {
        var ids = SelectedVmIds.GetUntracked();
        return ActiveServerUntracked()?.Machines(ids) ?? [];
    }

    /// <summary>The selected virtual machine when there is exactly one. Tracked.</summary>
    public VmSummary? SelectedVm() => SelectedVms() is [var vm] ? vm : null;

    /// <summary>The selected checkpoint. Tracked.</summary>
    public CheckpointNode? SelectedCheckpoint()
    {
        if (SelectedCheckpointId.Get() is not { } id || Details.Get() is not { } details)
        {
            return null;
        }

        return details.Checkpoints.FirstOrDefault(checkpoint => checkpoint.Id == id);
    }

    private Shown? CurrentlyShown()
    {
        if (ActiveServerUntracked() is not { } server || SelectedVmIds.GetUntracked() is not [var vmId])
        {
            return null;
        }

        return server.Status.IsConnected ? new Shown(server.Key, vmId, SelectedCheckpointId.GetUntracked()) : null;
    }

    /// <summary>Read what the details pane shows.</summary>
    private void LoadDetails()
    {
        if (CurrentlyShown() is not { } shown)
        {
            return;
        }

        if (_detailsRead != DetailsRead.Idle)
        {
            _detailsRead = DetailsRead.Outdated;
            return;
        }

        _detailsRead = DetailsRead.Running;
        RunQuietly(
            shown.ServerKey,
            async client =>
            {
                var details = await client.VmDetailsAsync(shown.VmId).ConfigureAwait(false);
                var checkpoint = shown.CheckpointId is { } id && details.Checkpoints.Any(checkpoint => checkpoint.Id == id)
                    ? await client.CheckpointDetailsAsync(shown.VmId, id).ConfigureAwait(false)
                    : null;
                return (details, checkpoint);
            },
            (state, result) =>
            {
                var isOutdated = state._detailsRead == DetailsRead.Outdated;
                state._detailsRead = DetailsRead.Idle;
                if (result.IsOk)
                {
                    state.ShowDetails(shown, result.Value.details, result.Value.checkpoint);
                }
                else
                {
                    // A virtual machine that was deleted meanwhile, for example: the next refresh tells.
                    Log.Warn("Cannot read the details of a virtual machine", result.Error);
                }

                if (isOutdated)
                {
                    state.LoadDetails();
                }
            });
    }

    private void ShowDetails(Shown asked, VmDetails details, CheckpointDetails? checkpoint)
    {
        _knownDetails[details.VmId] = details;
        var now = CurrentlyShown();
        if (now is not null && now.VmId == asked.VmId)
        {
            Details.SetChanged(details);
        }

        if (now == asked)
        {
            if (checkpoint is null && asked.CheckpointId is not null)
            {
                // It was deleted.
                SelectCheckpoint(null);
            }
            else
            {
                CheckpointDetails.SetChanged(checkpoint);
            }
        }
    }

    /// <summary>The virtual machines of the list, filtered and sorted. Tracked.</summary>
    public IReadOnlyList<VmSummary> VisibleVms()
    {
        if (ActiveServer() is not { } server)
        {
            return [];
        }

        var wanted = FilterText.Get().Trim().ToLowerInvariant();
        bool IsWanted(VmSummary vm)
        {
            if (wanted.Length == 0)
            {
                return true;
            }

            IEnumerable<string> texts = [vm.Name, vm.StateLabel(), vm.GuestOs, vm.Notes, .. vm.IpAddresses.Select(a => a.ToString())];
            return texts.Any(text => text.ToLowerInvariant().Contains(wanted, StringComparison.Ordinal));
        }

        var vms = server.Vms.Where(IsWanted).ToList();
        var (column, descends) = (SortColumn.Get(), SortsDescending.Get());
        vms.Sort((a, b) =>
        {
            var order = column.Compare(a, b);
            order = descends ? -order : order;
            return order != 0 ? order : VmColumn.Name.Compare(a, b);
        });
        return vms;
    }

    /// <summary>Sort by this column, or the other way when the list already is.</summary>
    public void SortBy(VmColumn column)
    {
        var descends = SortColumn.GetUntracked() == column && !SortsDescending.GetUntracked();
        SortColumn.SetChanged(column);
        SortsDescending.SetChanged(descends);
        ChangePreferences(preferences =>
        {
            preferences.SortColumn = column.Key();
            preferences.SortsDescending = descends;
        });
    }

    public void SetColumns(IReadOnlyList<VmColumn> columns)
    {
        var keys = columns.Select(column => column.Key()).ToList();
        Columns.Set(columns);
        ChangePreferences(preferences => preferences.VisibleColumns = keys);
    }

    public void SetColumnWidths(IReadOnlyDictionary<string, uint> widths)
    {
        // Those of the columns that are not shown stay.
        var all = ColumnWidths.GetUntracked().SetItems(widths);
        ColumnWidths.SetChanged(all);
        ChangePreferences(preferences => preferences.ColumnWidths = new Dictionary<string, uint>(all));
    }

    // ---------------------------------------------------------------------
    // Operations
    // ---------------------------------------------------------------------

    /// <summary>
    /// Run <paramref name="work"/> on a connection of the host, then <paramref name="done"/> on the UI thread.
    /// <paramref name="label"/> is in the status bar meanwhile.
    /// </summary>
    public void Run<T>(
        string serverKey, Lane lane, string label, Func<HyperVClient, Task<T>> work, Action<AppState, Outcome<T>> done)
    {
        ArgumentNullException.ThrowIfNull(done);
        var activity = BeginActivity(label);
        Start(serverKey, lane, work, (state, result) =>
        {
            state.EndActivity(activity);
            done(state, result);
        });
    }

    public void Run(string serverKey, Lane lane, string label, Func<HyperVClient, Task> work, Action<AppState, Outcome<Unit>> done) =>
        Run(serverKey, lane, label, ToUnit(work), done);

    /// <summary>As <see cref="Run{T}"/> on the shared connection, for what the application does by itself.</summary>
    public void RunQuietly<T>(string serverKey, Func<HyperVClient, Task<T>> work, Action<AppState, Outcome<T>> done) =>
        Start(serverKey, Lane.Shared, work, done);

    private void Start<T>(string serverKey, Lane lane, Func<HyperVClient, Task<T>> work, Action<AppState, Outcome<T>> done)
    {
        ArgumentNullException.ThrowIfNull(work);
        Backend.Run(serverKey, lane, async (client, error) =>
        {
            Outcome<T> result;
            if (client is null)
            {
                result = Outcome<T>.Fail(error ?? new InvalidOperationException("There is no client."));
            }
            else
            {
                try
                {
                    result = Outcome<T>.Ok(await work(client).ConfigureAwait(false));
                }
                catch (Exception failure)
                {
                    result = Outcome<T>.Fail(failure);
                }
            }

            // The window that asked may be gone.
            Dispatcher.UIThread.Post(() =>
            {
                if (!IsClosing)
                {
                    done(this, result);
                }
            });
        });
    }

    private static Func<HyperVClient, Task<Unit>> ToUnit(Func<HyperVClient, Task> work)
    {
        ArgumentNullException.ThrowIfNull(work);
        return async client =>
        {
            await work(client).ConfigureAwait(false);
            return default;
        };
    }

    private long BeginActivity(string label)
    {
        var id = _nextActivity++;
        Activities.Update(list => [.. list, (id, label)]);
        return id;
    }

    private void EndActivity(long id) => Activities.Update(list => [.. list.Where(activity => activity.Id != id)]);

    /// <summary>Run an operation that returns nothing, then refresh the host.</summary>
    public void RunOperation(string serverKey, Lane lane, string label, string done, Func<HyperVClient, Task> work) =>
        FollowOperation(serverKey, lane, label, ToUnit(work), (state, result, what) =>
        {
            if (result.IsOk)
            {
                state.StatusText.Set(done);
            }
            else
            {
                state.ReportError($"{what}: {ErrorText(result.Error)}");
            }
        });

    /// <summary>
    /// As <see cref="Run{T}"/>, with the host read again while the operation runs and after it. <paramref name="done"/> gets
    /// the label without its ellipsis, to name what failed.
    /// </summary>
    public void FollowOperation<T>(
        string serverKey,
        Lane lane,
        string label,
        Func<HyperVClient, Task<T>> work,
        Action<AppState, Outcome<T>, string> done)
    {
        ArgumentNullException.ThrowIfNull(label);
        ArgumentNullException.ThrowIfNull(done);
        var what = label.TrimEnd('\u2026');
        Run(serverKey, lane, label, work, (state, result) =>
        {
            done(state, result, what);
            state.RefreshServer(serverKey);
        });
        if (lane == Lane.Dedicated)
        {
            RefreshSoon(serverKey);
        }
    }

    public void FollowOperation(
        string serverKey, Lane lane, string label, Func<HyperVClient, Task> work, Action<AppState, Outcome<Unit>, string> done) =>
        FollowOperation(serverKey, lane, label, ToUnit(work), done);

    /// <summary>Put text on the clipboard.</summary>
    public static async void CopyText(Window window, string text, Action<Exception?> done)
    {
        ArgumentNullException.ThrowIfNull(done);
        try
        {
            if (TopLevel.GetTopLevel(window)?.Clipboard is not { } clipboard)
            {
                throw new InvalidOperationException("There is no clipboard.");
            }

            await clipboard.SetTextAsync(text).ConfigureAwait(true);
            done(null);
        }
        catch (Exception error)
        {
            done(error);
        }
    }

    /// <summary>What an exception says to the user: the text of the Rust error.</summary>
    public static string ErrorText(Exception? error) => error?.Message ?? "unknown error";

    /// <summary>Show an error until the user dismisses it, under those that are shown already.</summary>
    public void ReportError(string message)
    {
        ArgumentNullException.ThrowIfNull(message);
        Log.Warn(message);
        var shown = ErrorBanner.GetUntracked() ?? "";
        ErrorBanner.SetChanged(AddError(shown, message));
        StatusText.Set(message);
    }

    /// <summary>Show why a window could not be opened.</summary>
    public void ReportFailure(Exception error) => ReportError($"Cannot open the window: {ErrorText(error)}");

    /// <summary>Open a window, or show why it could not be.</summary>
    public void ReportFailure(Action open)
    {
        ArgumentNullException.ThrowIfNull(open);
        try
        {
            open();
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException)
        {
            ReportFailure(error);
        }
    }

    /// <summary>Show a window of the application, above the main window when there is one.</summary>
    public void Mount(Window window)
    {
        ArgumentNullException.ThrowIfNull(window);
        if (MainWindow is { IsVisible: true } owner && !ReferenceEquals(owner, window))
        {
            window.Show(owner);
        }
        else
        {
            window.Show();
        }
    }

    /// <summary>Stop everything, when the application ends.</summary>
    public void Close()
    {
        IsClosing = true;
        Scope.Dispose();
        Backend.DisconnectAll();
    }

    // ---------------------------------------------------------------------
    // Preferences
    // ---------------------------------------------------------------------

    public void ChangePreferences(Action<AppPreferences> change)
    {
        ArgumentNullException.ThrowIfNull(change);
        change(Preferences);
        try
        {
            Preferences.Save();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
        {
            ReportError($"Cannot save the preferences: {error.Message}");
        }
    }

    public void SetTheme(ThemePreference theme)
    {
        ThemePref.Set(theme);
        Theme.SetRequestedTheme(theme);
        ChangePreferences(preferences => preferences.Theme = theme);
    }

    /// <summary>Whether the host is at work on a virtual machine, so that it will look different soon.</summary>
    private static bool IsChanging(VmSummary vm)
    {
        var isSettled = vm.State is VmState.Unknown or VmState.Running or VmState.Off or VmState.Saved or VmState.Paused
            or VmState.FastSaved or VmState.Hibernated;
        return vm.Task is not null || !isSettled;
    }

    internal static string AddError(string shown, string message)
    {
        var lines = shown.Split('\n', StringSplitOptions.RemoveEmptyEntries)
            .Where(line => line != message)
            .Concat(message.Split('\n'))
            .ToList();
        return string.Join('\n', lines.Skip(Math.Max(0, lines.Count - ErrorLines)));
    }

    /// <summary>What the details pane is about.</summary>
    private sealed record Shown(string ServerKey, string VmId, string? CheckpointId);

    private enum DetailsRead
    {
        Idle,
        Running,

        /// <summary>Running, for something that is not shown anymore or that changed.</summary>
        Outdated,
    }

    private sealed class DictionaryComparer : IEqualityComparer<ImmutableSortedDictionary<string, uint>>
    {
        public static DictionaryComparer Instance { get; } = new();

        public bool Equals(ImmutableSortedDictionary<string, uint>? x, ImmutableSortedDictionary<string, uint>? y) =>
            ReferenceEquals(x, y) || (x is not null && y is not null && x.Count == y.Count && x.SequenceEqual(y));

        public int GetHashCode(ImmutableSortedDictionary<string, uint> obj) => obj?.Count ?? 0;
    }
}
