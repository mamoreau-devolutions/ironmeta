using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

/// <summary>What to know first about a server.</summary>
public sealed record ServerOverview
{
    /// <summary>The namespace that a client has to be on.</summary>
    public const string Namespace = @"root\cimv2";

    private const uint LocalMachine = 0x8000_0002;

    private ServerOverview()
    {
    }

    public required string Name { get; init; }

    /// <summary>The DNS name of its domain, or the name of its workgroup.</summary>
    public required string Domain { get; init; }

    public required bool IsInDomain { get; init; }

    /// <summary>Such as <c>Microsoft Windows Server 2025 Standard</c>.</summary>
    public required string System { get; init; }

    /// <summary>Such as <c>10.0.26100</c>.</summary>
    public required string Version { get; init; }

    public required string Manufacturer { get; init; }

    public required string Model { get; init; }

    public required int Processors { get; init; }

    /// <summary>In octets.</summary>
    public required long Memory { get; init; }

    /// <summary>In octets.</summary>
    public required long FreeMemory { get; init; }

    /// <summary>Null when the server does not tell a whole date.</summary>
    public required DateTimeOffset? Started { get; init; }

    public required TimeSpan Uptime { get; init; }

    /// <summary>Why the server has to restart; empty when it does not.</summary>
    public required IReadOnlyList<RestartReason> RestartReasons { get; init; }

    /// <summary>
    /// How many files are replaced or deleted at the next restart. Many programs leave some: they alone are no reason to restart.
    /// </summary>
    public required int PendingFileChanges { get; init; }

    /// <summary>
    /// The services that start by themselves and do not run: <see cref="StoppedService.IsProblem"/> says which ones should.
    /// </summary>
    public required IReadOnlyList<StoppedService> StoppedServices { get; init; }

    public required IReadOnlyList<InstalledUpdate> Updates { get; init; }

    /// <summary>Asks the server of a client, whatever its namespace.</summary>
    public static Task<ServerOverview> ReadAsync(WmiQueryClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        return ReadAsync(client.InNamespace(Namespace), cancellationToken);
    }

    /// <summary>
    /// Asks the server of a client on the namespace <see cref="Namespace"/>: four queries, five reads of the registry, and one
    /// more for each service that starts by itself and does not run.
    /// </summary>
    public static async Task<ServerOverview> ReadAsync(
        IWmiRowClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        var system = await OneAsync(
            "SELECT Caption, Version, CSName, LastBootUpTime, LocalDateTime, TotalVisibleMemorySize, FreePhysicalMemory "
            + "FROM Win32_OperatingSystem").ConfigureAwait(false);
        var computer = await OneAsync(
            "SELECT Domain, PartOfDomain, Manufacturer, Model, NumberOfLogicalProcessors FROM Win32_ComputerSystem")
            .ConfigureAwait(false);
        var services = await AllAsync(
            "SELECT Name, DisplayName, State, DelayedAutoStart, ExitCode, ServiceSpecificExitCode FROM Win32_Service "
            + "WHERE StartMode='Auto' AND State<>'Running'").ConfigureAwait(false);
        var updates = await AllAsync(
            "SELECT HotFixID, Description, InstalledOn, InstalledBy FROM Win32_QuickFixEngineering").ConfigureAwait(false);

        var stopped = new List<StoppedService>();
        foreach (var service in services)
        {
            const uint HasItsOwnCode = 1066;
            var name = service.GetString("Name") ?? "";
            var code = service.GetValue<uint>("ExitCode") ?? 0;
            stopped.Add(new(
                name,
                service.GetString("DisplayName") ?? "",
                service.GetString("State") ?? "",
                service.GetValue<bool>("DelayedAutoStart") ?? false,
                await HasKeyAsync($@"SYSTEM\CurrentControlSet\Services\{name}", "TriggerInfo", canBeDenied: true)
                    .ConfigureAwait(false),
                code == HasItsOwnCode ? service.GetValue<uint>("ServiceSpecificExitCode") ?? 0 : code));
        }

        const string Windows = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
        const string Control = @"SYSTEM\CurrentControlSet\Control";
        var reasons = new List<RestartReason>();
        if (await HasKeyAsync($@"{Windows}\Component Based Servicing", "RebootPending").ConfigureAwait(false))
        {
            reasons.Add(RestartReason.Components);
        }

        if (await HasKeyAsync($@"{Windows}\WindowsUpdate\Auto Update", "RebootRequired").ConfigureAwait(false))
        {
            reasons.Add(RestartReason.WindowsUpdate);
        }

        var active = await ValueAsync("GetStringValue", $@"{Control}\ComputerName\ActiveComputerName", "ComputerName")
            .ConfigureAwait(false);
        var next = await ValueAsync("GetStringValue", $@"{Control}\ComputerName\ComputerName", "ComputerName")
            .ConfigureAwait(false);
        if (!string.Equals(active.GetString("sValue"), next.GetString("sValue"), StringComparison.OrdinalIgnoreCase))
        {
            reasons.Add(RestartReason.NewName);
        }

        var changes = await ValueAsync("GetMultiStringValue", $@"{Control}\Session Manager", "PendingFileRenameOperations")
            .ConfigureAwait(false);
        var started = Date("LastBootUpTime");
        return new()
        {
            Name = system.GetString("CSName") ?? "",
            Domain = computer.GetString("Domain") ?? "",
            IsInDomain = computer.GetValue<bool>("PartOfDomain") ?? false,
            System = (system.GetString("Caption") ?? "").Trim(),
            Version = system.GetString("Version") ?? "",
            Manufacturer = computer.GetString("Manufacturer") ?? "",
            Model = computer.GetString("Model") ?? "",
            Processors = computer.GetValue<int>("NumberOfLogicalProcessors") ?? 0,
            Memory = (system.GetValue<long>("TotalVisibleMemorySize") ?? 0) * 1024,
            FreeMemory = (system.GetValue<long>("FreePhysicalMemory") ?? 0) * 1024,
            Started = started,
            Uptime = Date("LocalDateTime") - started ?? TimeSpan.Zero,
            RestartReasons = reasons,

            // Pairs: a file and its new name, or none for one to delete.
            PendingFileChanges = (changes.GetArray<string>("sValue").Count + 1) / 2,
            StoppedServices = stopped,
            Updates =
            [
                .. updates.Select(u => new InstalledUpdate(
                    u.GetString("HotFixID") ?? "",
                    u.GetString("Description") ?? "",
                    u.GetString("InstalledOn") ?? "",
                    u.GetString("InstalledBy") ?? "")),
            ],
        };

        DateTimeOffset? Date(string name) => system.TryGetValue(name, out var value) ? value as DateTimeOffset? : null;

        async Task<List<WmiRow>> AllAsync(string wql)
        {
            var rows = new List<WmiRow>();
            await foreach (var row in client.QueryRowsAsync(wql, cancellationToken).ConfigureAwait(false))
            {
                rows.Add(row);
            }

            return rows;
        }

        async Task<WmiRow> OneAsync(string wql) => (await AllAsync(wql).ConfigureAwait(false)).FirstOrDefault()
            ?? throw new WireFormatException("the server does not describe itself");

        // One that is not there has none.
        // Without the key when the user may not read it and that can be.
        async Task<bool> HasKeyAsync(string key, string name, bool canBeDenied = false)
        {
            const string Method = "EnumKey";
            const int AccessDenied = 5;
            var output = await client.InvokeRowAsync(
                "StdRegProv", Method, [("hDefKey", LocalMachine), ("sSubKeyName", key)], cancellationToken).ConfigureAwait(false);
            if (canBeDenied && output.GetValue<long>("ReturnValue") == AccessDenied)
            {
                return false;
            }

            CheckRegistry(Method, output);
            return output.GetArray<string>("sNames").Contains(name, StringComparer.OrdinalIgnoreCase);
        }

        Task<WmiRow> ValueAsync(string method, string key, string name) =>
            RegistryAsync(method, ("hDefKey", LocalMachine), ("sSubKeyName", key), ("sValueName", name));

        async Task<WmiRow> RegistryAsync(string method, params (string Name, object? Value)[] arguments)
        {
            var output = await client.InvokeRowAsync("StdRegProv", method, arguments, cancellationToken)
                .ConfigureAwait(false);
            CheckRegistry(method, output);
            return output;
        }

        static void CheckRegistry(string method, WmiRow output)
        {
            // 1: there is no such value; 2: no such key.
            if (output.GetValue<long>("ReturnValue") is not (1 or 2))
            {
                WmiMethodException.CheckRow(method, output);
            }
        }
    }
}

/// <summary>Why a server has to restart.</summary>
public enum RestartReason
{
    /// <summary>A role, a feature or an update was added or removed.</summary>
    Components,

    /// <summary>Windows Update installed something.</summary>
    WindowsUpdate,

    /// <summary>The server has another name from the next restart on.</summary>
    NewName,
}

/// <summary>A service that starts by itself and does not run.</summary>
/// <param name="Name">Its name.</param>
/// <param name="DisplayName">What people see.</param>
/// <param name="State">Such as <c>Stopped</c> or <c>Start Pending</c>.</param>
/// <param name="IsDelayed">Whether it starts some minutes after the server.</param>
/// <param name="IsTriggered">Whether it starts when something happens, and ends afterwards.</param>
/// <param name="ExitCode">
/// Why it ended: 0 for no error, 1077 when nobody started it since the server did.
/// </param>
public sealed record StoppedService(
    string Name, string DisplayName, string State, bool IsDelayed, bool IsTriggered, uint ExitCode)
{
    /// <summary>
    /// Whether it should run: neither one that waits for something to happen, nor a delayed one that ended without an error, as
    /// those that have nothing left to do.
    /// </summary>
    public bool IsProblem => !IsTriggered && (!IsDelayed || ExitCode != 0);
}

/// <summary>An update that is installed: <c>Win32_QuickFixEngineering</c>.</summary>
/// <param name="Id">Such as <c>KB5122871</c>.</param>
/// <param name="Kind">Such as <c>Security Update</c>.</param>
/// <param name="InstalledOn">
/// As the server writes it, such as <c>9/5/2026</c>; empty when it does not tell.
/// </param>
/// <param name="InstalledBy">Who installed it; often empty.</param>
public sealed record InstalledUpdate(string Id, string Kind, string InstalledOn, string InstalledBy);
