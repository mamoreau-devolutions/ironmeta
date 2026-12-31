using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Desktop.State;

internal enum ServerConnectionStatus
{
    Disconnected,
    Connecting,
    Connected,
    Error,
}

internal sealed class ServerEntry
{
    public ServerEntry(ServerConnectionConfig config)
    {
        Config = config;
        Key = $"{config.Host.ToLowerInvariant()}::{config.Label}";
    }

    public string Key { get; }
    public ServerConnectionConfig Config { get; set; }
    public ServerConnectionStatus Status { get; set; } = ServerConnectionStatus.Disconnected;
    public string TransportLabel { get; set; } = "";
    public string? ErrorMessage { get; set; }
    public HostInfo? HostInfo { get; set; }
    public List<VmSummary> Vms { get; set; } = [];
    public List<VirtualSwitchInfo> Switches { get; set; } = [];
}

internal enum SortColumn
{
    Name,
    State,
    CpuUsage,
    AssignedMemory,
    Uptime,
    Status,
    Version,
    Generation,
    ReplicationHealth,
    GuestOs,
    IpAddresses,
}

internal sealed class HvManagerController : IAsyncDisposable
{
    private sealed class ServerSession
    {
        public SemaphoreSlim Gate { get; } = new(1, 1);
        public HyperVClient? Client { get; set; }
    }

    private readonly Action<ThemePreference> _applyTheme;
    private readonly Dictionary<string, ServerSession> _sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, VmThumbnail> _thumbnailCache = new(StringComparer.OrdinalIgnoreCase);

    public HvManagerController(AppPreferences preferences, Action<ThemePreference> applyTheme)
    {
        Preferences = preferences;
        _applyTheme = applyTheme;
        if (preferences.VisibleColumns.Count == 0)
        {
            preferences.VisibleColumns = AppPreferences.CreateDefault().VisibleColumns;
        }

        foreach (var cfg in preferences.Servers)
        {
            Servers.Add(new ServerEntry(cfg));
        }

        SelectedServerKey = Servers.FirstOrDefault()?.Key;
        AutoRefreshEnabled = preferences.RefreshIntervalSecs > 0;
    }

    public event Action? StateChanged;

    public AppPreferences Preferences { get; }
    public List<ServerEntry> Servers { get; } = [];
    public string? SelectedServerKey { get; private set; }
    public string FilterText { get; private set; } = "";
    public SortColumn SortColumn { get; private set; } = SortColumn.Name;
    public bool SortAscending { get; private set; } = true;
    public bool AutoRefreshEnabled { get; set; }

    public string? SelectedVmId { get; private set; }
    public List<CheckpointNode> Checkpoints { get; private set; } = [];
    public string? SelectedCheckpointId { get; private set; }
    public VmMemoryDetails? VmMemory { get; private set; }
    public List<VmNetworkAdapterInfo> VmAdapters { get; private set; } = [];
    public VmReplicationInfo? VmReplication { get; private set; }
    public VmThumbnail? VmThumbnail { get; private set; }

    public string StatusText { get; private set; } = "Ready";
    public string? BusyMessage { get; private set; }
    public string? ErrorBanner { get; private set; }

    public ServerEntry? ActiveServer =>
        SelectedServerKey is null ? null : Servers.FirstOrDefault(s => s.Key == SelectedServerKey);

    public VmSummary? ActiveVm =>
        SelectedVmId is null ? null : ActiveServer?.Vms.FirstOrDefault(v => v.Id == SelectedVmId);

    public CheckpointNode? ActiveCheckpoint =>
        SelectedCheckpointId is null ? null : Checkpoints.FirstOrDefault(c => c.Id == SelectedCheckpointId);

    public IReadOnlyList<VmSummary> GetVisibleVms()
    {
        var srv = ActiveServer;
        if (srv is null)
        {
            return [];
        }

        var q = FilterText.Trim();
        IEnumerable<VmSummary> items = srv.Vms;
        if (q.Length > 0)
        {
            items = items.Where(v =>
                v.Name.Contains(q, StringComparison.OrdinalIgnoreCase)
                || v.State.Label().Contains(q, StringComparison.OrdinalIgnoreCase)
                || v.GuestOs.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        var list = items.ToList();
        list.Sort((a, b) =>
        {
            var cmp = SortColumn switch
            {
                SortColumn.Name => string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase),
                SortColumn.State => string.Compare(a.State.Label(), b.State.Label(), StringComparison.OrdinalIgnoreCase),
                SortColumn.CpuUsage => a.CpuUsage.CompareTo(b.CpuUsage),
                SortColumn.AssignedMemory => a.AssignedMemoryMb.CompareTo(b.AssignedMemoryMb),
                SortColumn.Uptime => a.Uptime.CompareTo(b.Uptime),
                SortColumn.Status => string.Compare(a.Status, b.Status, StringComparison.OrdinalIgnoreCase),
                SortColumn.Version => string.Compare(a.ConfigurationVersion, b.ConfigurationVersion, StringComparison.OrdinalIgnoreCase),
                SortColumn.Generation => a.Generation.CompareTo(b.Generation),
                SortColumn.ReplicationHealth => string.Compare(a.ReplicationHealth, b.ReplicationHealth, StringComparison.OrdinalIgnoreCase),
                SortColumn.GuestOs => string.Compare(a.GuestOs, b.GuestOs, StringComparison.OrdinalIgnoreCase),
                SortColumn.IpAddresses => string.Compare(
                    a.IpAddresses.FirstOrDefault()?.ToString() ?? "",
                    b.IpAddresses.FirstOrDefault()?.ToString() ?? "",
                    StringComparison.OrdinalIgnoreCase),
                _ => 0,
            };
            return SortAscending ? cmp : -cmp;
        });
        return list;
    }

    public void NotifyChanged()
    {
        if (Dispatcher.UIThread.CheckAccess())
        {
            StateChanged?.Invoke();
        }
        else
        {
            Dispatcher.UIThread.Post(() => StateChanged?.Invoke());
        }
    }

    public void SetFilterText(string text)
    {
        FilterText = text;
        NotifyChanged();
    }

    public void ToggleSort(SortColumn col)
    {
        if (SortColumn == col)
        {
            SortAscending = !SortAscending;
        }
        else
        {
            SortColumn = col;
            SortAscending = true;
        }

        NotifyChanged();
    }

    public void DismissError()
    {
        ErrorBanner = null;
        NotifyChanged();
    }

    public void SetStatus(string status)
    {
        StatusText = status;
        NotifyChanged();
    }

    public void SetTheme(ThemePreference pref)
    {
        Preferences.Theme = pref;
        _applyTheme(pref);
        SavePreferencesSafe();
        StatusText = $"Theme: {pref.Label()}";
        NotifyChanged();
    }

    public void CycleTheme() => SetTheme(Preferences.Theme.Cycle());

    public void SetVisibleColumns(List<string> cols)
    {
        Preferences.VisibleColumns = cols;
        SavePreferencesSafe();
        NotifyChanged();
    }

    public void SavePreferencesSafe()
    {
        try
        {
            Preferences.Servers = [.. Servers.Select(s => s.Config)];
            Preferences.Save();
        }
        catch
        {
        }
    }

    public void SelectServer(string serverKey)
    {
        SelectedServerKey = serverKey;
        ClearVmSelection();
    }

    public void SelectCheckpoint(string? checkpointId)
    {
        SelectedCheckpointId = checkpointId;
        NotifyChanged();
    }

    public void ClearVmSelection()
    {
        SelectedVmId = null;
        SelectedCheckpointId = null;
        Checkpoints = [];
        VmMemory = null;
        VmAdapters = [];
        VmReplication = null;
        VmThumbnail = null;
        NotifyChanged();
    }

    public void SelectVm(string? vmId)
    {
        SelectedVmId = vmId;
        SelectedCheckpointId = null;
        if (vmId is null)
        {
            ClearVmSelection();
            return;
        }

        _ = _thumbnailCache.TryGetValue(vmId, out var cached);
        VmThumbnail = cached;
        NotifyChanged();

        var srv = ActiveServer;
        if (srv is not null && srv.Status == ServerConnectionStatus.Connected)
        {
            var assigned = srv.Vms.FirstOrDefault(v => v.Id == vmId)?.AssignedMemoryMb ?? 0;
            _ = LoadVmDetailsAsync(srv.Key, vmId, assigned);
        }
    }

    public void ConnectInitialServers()
    {
        foreach (var entry in Servers.ToList())
        {
            if (entry.Config.UseCurrentUser || !string.IsNullOrEmpty(entry.Config.Password))
            {
                _ = ConnectServerAsync(entry.Key);
            }
        }
    }

    public void AddAndConnectServer(ServerConnectionConfig config)
    {
        var entry = new ServerEntry(config);
        var existing = Servers.FirstOrDefault(s => s.Key == entry.Key);
        if (existing is not null)
        {
            existing.Config = config;
        }
        else
        {
            Servers.Add(entry);
        }

        SelectedServerKey = entry.Key;
        SavePreferencesSafe();
        NotifyChanged();
        _ = ConnectServerAsync(entry.Key);
    }

    public async Task RemoveServerAsync(string serverKey)
    {
        if (_sessions.TryGetValue(serverKey, out var sess))
        {
            _sessions.Remove(serverKey);
            await sess.Gate.WaitAsync().ConfigureAwait(false);
            try
            {
                if (sess.Client is not null)
                {
                    await sess.Client.DisposeAsync().ConfigureAwait(false);
                    sess.Client = null;
                }
            }
            finally
            {
                sess.Gate.Release();
            }
        }

        await Dispatcher.UIThread.InvokeAsync(() =>
        {
            Servers.RemoveAll(s => s.Key == serverKey);
            if (SelectedServerKey == serverKey)
            {
                SelectedServerKey = Servers.FirstOrDefault()?.Key;
                ClearVmSelection();
            }

            SavePreferencesSafe();
            NotifyChanged();
        });
    }

    public async Task ConnectServerAsync(string serverKey)
    {
        var entry = Servers.FirstOrDefault(s => s.Key == serverKey);
        if (entry is null)
        {
            return;
        }

        var cfg = entry.Config;
        entry.Status = ServerConnectionStatus.Connecting;
        entry.ErrorMessage = null;
        BusyMessage = $"Connecting to {cfg.Label}...";
        NotifyChanged();

        var sess = GetOrCreateSession(serverKey);
        await sess.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (sess.Client is not null)
            {
                await sess.Client.DisposeAsync().ConfigureAwait(false);
                sess.Client = null;
            }

            var client = await HyperVClient.ConnectAsync(cfg).ConfigureAwait(false);
            sess.Client = client;

            var hostInfo = await client.GetHostInfoAsync().ConfigureAwait(false);
            var vms = (await client.ListVmsAsync().ConfigureAwait(false)).ToList();
            var switches = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();

            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                entry.Status = ServerConnectionStatus.Connected;
                entry.TransportLabel = hostInfo.TransportLabel;
                entry.HostInfo = hostInfo;
                entry.Vms = vms;
                entry.Switches = switches;
                ErrorBanner = null;
                BusyMessage = null;
                StatusText = $"Connected to {hostInfo.HostName} via {hostInfo.TransportLabel} ({vms.Count} virtual machines)";
                NotifyChanged();
                if (SelectedServerKey == serverKey && SelectedVmId is not null)
                {
                    SelectVm(SelectedVmId);
                }
            });
        }
        catch (Exception ex)
        {
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                entry.Status = ServerConnectionStatus.Error;
                entry.ErrorMessage = ex.Message;
                BusyMessage = null;
                ErrorBanner = $"Connection failed: {ex.Message}";
                StatusText = $"Connection failed: {ex.Message}";
                NotifyChanged();
            });
        }
        finally
        {
            sess.Gate.Release();
        }
    }

    public async Task RefreshServerAsync(string serverKey)
    {
        var entry = Servers.FirstOrDefault(s => s.Key == serverKey);
        if (entry is null)
        {
            return;
        }

        if (entry.Status != ServerConnectionStatus.Connected)
        {
            await ConnectServerAsync(serverKey).ConfigureAwait(false);
            return;
        }

        await RunOnClientAsync(
            serverKey,
            $"Refreshing {entry.Config.Label}...",
            async client =>
            {
                var hostInfo = await client.GetHostInfoAsync().ConfigureAwait(false);
                var vms = (await client.ListVmsAsync().ConfigureAwait(false)).ToList();
                var switches = (await client.ListSwitchesAsync().ConfigureAwait(false)).ToList();
                await Dispatcher.UIThread.InvokeAsync(() =>
                {
                    entry.HostInfo = hostInfo;
                    entry.Vms = vms;
                    entry.Switches = switches;
                    StatusText = $"Refreshed {hostInfo.HostName} ({vms.Count} virtual machines)";
                    if (SelectedServerKey == serverKey && SelectedVmId is not null)
                    {
                        if (vms.Any(v => v.Id == SelectedVmId))
                        {
                            SelectVm(SelectedVmId);
                        }
                        else
                        {
                            ClearVmSelection();
                        }
                    }

                    NotifyChanged();
                });
            },
            refreshAfter: false).ConfigureAwait(false);
    }

    public Task RefreshSelectedServerAsync() =>
        SelectedServerKey is { } key ? RefreshServerAsync(key) : Task.CompletedTask;

    private async Task LoadVmDetailsAsync(string serverKey, string vmId, ulong assignedMb)
    {
        if (!_sessions.TryGetValue(serverKey, out var sess))
        {
            return;
        }

        await sess.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (sess.Client is null)
            {
                return;
            }

            var details = await sess.Client.GetVmDetailsAsync(vmId, assignedMb).ConfigureAwait(false);
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                if (SelectedServerKey == serverKey && SelectedVmId == vmId)
                {
                    Checkpoints = [.. details.Checkpoints];
                    VmMemory = details.Memory;
                    VmAdapters = [.. details.Adapters];
                    VmReplication = details.Replication;
                    if (details.Thumbnail is not null)
                    {
                        _thumbnailCache[vmId] = details.Thumbnail;
                    }

                    VmThumbnail = details.Thumbnail;
                    NotifyChanged();
                }
            });
        }
        catch
        {
        }
        finally
        {
            sess.Gate.Release();
        }
    }

    public async Task<T?> QueryClientAsync<T>(string serverKey, string busyLabel, Func<HyperVClient, Task<T>> action)
    {
        if (!_sessions.TryGetValue(serverKey, out var sess))
        {
            ReportError("Server is not connected.");
            return default;
        }

        SetBusy(busyLabel);
        await sess.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (sess.Client is null)
            {
                ReportError("Server is not connected.");
                return default;
            }

            var result = await action(sess.Client).ConfigureAwait(false);
            SetBusy(null);
            return result;
        }
        catch (Exception ex)
        {
            ReportError(ex.Message);
            return default;
        }
        finally
        {
            sess.Gate.Release();
        }
    }

    public async Task RunOnClientAsync(
        string serverKey,
        string busyLabel,
        Func<HyperVClient, Task> action,
        string? completedMessage = null,
        bool refreshAfter = true)
    {
        if (!_sessions.TryGetValue(serverKey, out var sess))
        {
            ReportError("Server is not connected.");
            return;
        }

        SetBusy(busyLabel);
        var ok = false;
        await sess.Gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (sess.Client is null)
            {
                ReportError("Server is not connected.");
                return;
            }

            await action(sess.Client).ConfigureAwait(false);
            ok = true;
            await Dispatcher.UIThread.InvokeAsync(() =>
            {
                BusyMessage = null;
                ErrorBanner = null;
                if (completedMessage is not null)
                {
                    StatusText = completedMessage;
                }

                NotifyChanged();
            });
        }
        catch (Exception ex)
        {
            ReportError(ex.Message);
        }
        finally
        {
            sess.Gate.Release();
        }

        if (ok && refreshAfter)
        {
            await RefreshServerAsync(serverKey).ConfigureAwait(false);
        }
    }

    public Task VmPowerAsync(string serverKey, string vmId, string vmName, VirtualMachineAction action) =>
        RunOnClientAsync(
            serverKey,
            $"{action} '{vmName}'...",
            c => c.VmPowerActionAsync(vmId, action),
            $"{action} completed for '{vmName}'.");

    public Task VmShutDownAsync(string serverKey, string vmId, string vmName, bool force = false) =>
        RunOnClientAsync(
            serverKey,
            $"Shutting down '{vmName}'...",
            c => c.VmShutDownAsync(vmId, force, "Hyper-V Manager"),
            $"Shut down initiated for '{vmName}'.");

    public Task VmRestartGuestAsync(string serverKey, string vmId, string vmName, bool force = false) =>
        RunOnClientAsync(
            serverKey,
            $"Restarting guest OS of '{vmName}'...",
            c => c.VmRestartGuestAsync(vmId, force, "Hyper-V Manager"),
            $"Restart requested for '{vmName}'.",
            refreshAfter: false);

    private void SetBusy(string? message)
    {
        Dispatcher.UIThread.Post(() =>
        {
            BusyMessage = message;
            NotifyChanged();
        });
    }

    private void ReportError(string message)
    {
        Dispatcher.UIThread.Post(() =>
        {
            BusyMessage = null;
            ErrorBanner = message;
            StatusText = message;
            NotifyChanged();
        });
    }

    private ServerSession GetOrCreateSession(string serverKey)
    {
        if (!_sessions.TryGetValue(serverKey, out var sess))
        {
            sess = new ServerSession();
            _sessions[serverKey] = sess;
        }

        return sess;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var sess in _sessions.Values)
        {
            if (sess.Client is not null)
            {
                try
                {
                    await sess.Client.DisposeAsync().ConfigureAwait(false);
                }
                catch
                {
                }
            }
        }

        _sessions.Clear();
    }
}
