using System.Diagnostics;
using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// What the console of a virtual machine needs of its host: the Rust client/console.rs.
public sealed partial class HyperVClient
{
    /// <summary><c>JobType</c>s of the move of a virtual machine to another host, without and with its storage.</summary>
    internal static readonly ushort[] MoveJobs = [305, 306];

    /// <summary><c>EnhancedSessionTransportType</c> of a virtual machine whose sessions go through a Hyper-V socket.</summary>
    internal const ushort HyperVSocket = 1;

    /// <summary>
    /// <c>EnhancedSessionModeState</c> of a virtual machine that allows enhanced sessions, but whose guest is not ready for one.
    /// </summary>
    private const ushort NotReady = 6;

    /// <summary><c>ReturnValue</c> of the keyboard of a guest without the integration services when it does not have a character.</summary>
    private const uint UnknownCharacter = 32770;

    /// <summary><c>ReturnValue</c> of the keyboard when the guest has not read yet what was typed before.</summary>
    private const uint KeyboardFull = 32773;

    /// <summary>How many characters to type at a time: the keyboard holds 2047.</summary>
    private const int TypedAtOnce = 200;

    /// <summary>How often to ask a keyboard again that is busy for a moment, as after a key combination.</summary>
    private const int BusyTries = 3;

    private static readonly TimeSpan BusyPause = TimeSpan.FromMilliseconds(250);

    /// <summary>How long a guest may take to read what was typed. One without the integration services reads some 50 keys a second.</summary>
    private static readonly TimeSpan FullLimit = TimeSpan.FromSeconds(15);

    /// <summary>By identifier of virtual machine, in upper case.</summary>
    internal async Task<Dictionary<string, SessionFacts>> SessionFactsAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT Name, EnhancedSessionModeState, Shielded FROM Msvm_SummaryInformation", cancellationToken)
            .ConfigureAwait(false);
        var facts = new Dictionary<string, SessionFacts>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            facts[row.Text("Name").ToUpperInvariant()] = new SessionFacts(
                EnhancedSessionOf(row.Number<ushort>("EnhancedSessionModeState")), RowBool(row, "Shielded"));
        }

        return facts;
    }

    /// <summary>What tells that something changed, cheaply: a full refresh takes many queries.</summary>
    public async Task<ConsolePulse> ConsolePulseAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var id = vmId.ToUpperInvariant();
        List<WmiRow> rows;
        try
        {
            rows = await QueryAsync(
                $"SELECT EnabledState, EnhancedSessionModeState FROM Msvm_SummaryInformation WHERE Name='{id}'",
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // Older hosts do not tell about enhanced sessions.
            rows = await QueryAsync($"SELECT EnabledState FROM Msvm_ComputerSystem WHERE Name='{id}'", cancellationToken)
                .ConfigureAwait(false);
        }

        return rows.FirstOrDefault() is { } row
            ? new ConsolePulse(row.Number<ushort>("EnabledState"), EnhancedSessionOf(row.Number<ushort>("EnhancedSessionModeState")))
            : default;
    }

    public async Task<ConsoleFacts> ConsoleFactsAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var settings = await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false);
        ushort port;
        try
        {
            port = await ConsolePortAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read the port of the console service", e);
            port = ConsoleDefaults.DefaultConsolePort;
        }

        return new ConsoleFacts(
            port,
            settings.Number<ushort>("EnhancedSessionTransportType") == HyperVSocket,
            await IsClusteredAsync(vmId.ToUpperInvariant(), cancellationToken).ConfigureAwait(false));
    }

    private async Task<ushort> ConsolePortAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT ListenerPort FROM Msvm_TerminalServiceSettingData", cancellationToken)
            .ConfigureAwait(false);
        var port = rows.FirstOrDefault()?.Number<ushort>("ListenerPort") ?? 0;
        return port == 0 ? ConsoleDefaults.DefaultConsolePort : port;
    }

    /// <summary>Whether somebody looks at the console of a virtual machine, whom a new basic session would disconnect.</summary>
    public async Task<bool> IsConsoleInUseAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var vm = await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
        var connections = await AssociatorsAsync(
            vm.Path, "Msvm_SystemTerminalConnection", "Msvm_TerminalConnection", cancellationToken).ConfigureAwait(false);
        return connections.Count > 0;
    }

    /// <summary>The drives of a virtual machine for discs, with what is in them.</summary>
    public async Task<ConsoleMedia> ConsoleMediaAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        const string FloppyDrive = "Microsoft:Hyper-V:Synthetic Diskette Drive";
        const string FloppyDisk = "Microsoft:Hyper-V:Virtual Floppy Disk";

        var id = vmId.ToUpperInvariant();
        var controllers = await LoadStorageControllersAsync(id, cancellationToken).ConfigureAwait(false);
        var drives = controllers.SelectMany(controller => controller.Drives).Where(drive => drive.Kind == DriveKind.DvdDrive);
        var devices = await DeviceRowsAsync("Msvm_ResourceAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        string? floppy = null;
        if (devices.Any(row => row.Text("ResourceSubType") == FloppyDrive))
        {
            var disks = await DeviceRowsAsync("Msvm_StorageAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
            var disk = disks.FirstOrDefault(row => row.Text("ResourceSubType") == FloppyDisk);
            floppy = (disk is null ? null : FirstStringInArray(disk, "HostResource")) ?? "";
        }

        return new ConsoleMedia
        {
            DvdDrives = [.. drives],
            Floppy = floppy,
            HostDvdDrives = await HostDvdDrivesAsync(cancellationToken).ConfigureAwait(false),
        };
    }

    private async Task<WmiRow> KeyboardAsync(string vmId, CancellationToken cancellationToken)
    {
        var id = vmId.ToUpperInvariant();
        var rows = await QueryAsync($"SELECT * FROM Msvm_Keyboard WHERE SystemName='{id}'", cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() ?? throw HvException.NotFound("keyboard of the virtual machine", id);
    }

    /// <summary>Press Ctrl+Alt+Delete in the guest.</summary>
    public Task TypeCtrlAltDeleteAsync(string vmId, CancellationToken cancellationToken = default) =>
        CallKeyboardAsync(vmId, "TypeCtrlAltDel", [], cancellationToken);

    /// <summary>Type a text in the guest, by its keyboard.</summary>
    public async Task TypeTextAsync(string vmId, string text, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(text);

        // A line ends with the Enter key.
        var typed = text.Replace("\r\n", "\r", StringComparison.Ordinal).Replace('\n', '\r');
        if (typed.Length == 0)
        {
            return;
        }

        // By characters, as Rust counts them: a pair of surrogates is one.
        var characters = new List<string>();
        for (var i = 0; i < typed.Length;)
        {
            var length = char.IsSurrogatePair(typed, i) ? 2 : 1;
            characters.Add(typed.Substring(i, length));
            i += length;
        }

        foreach (var piece in characters.Chunk(TypedAtOnce))
        {
            await CallKeyboardAsync(vmId, "TypeText", [("AsciiText", string.Concat(piece))], cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private async Task CallKeyboardAsync(
        string vmId,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        var keyboard = RowPath(await KeyboardAsync(vmId, cancellationToken).ConfigureAwait(false));
        var start = Stopwatch.GetTimestamp();
        var tries = 0;
        uint code;
        while (true)
        {
            try
            {
                var output = await _wmi.InvokeAsync(keyboard, method, arguments, cancellationToken).ConfigureAwait(false);
                code = CodeOf(output.ReturnValue() ?? 0);
                if (code != KeyboardFull || Stopwatch.GetElapsedTime(start) > FullLimit)
                {
                    break;
                }
            }
            catch (Exception e) when (e is not OperationCanceledException && tries < BusyTries)
            {
                Log.Debug("The keyboard of the virtual machine refused", e);
                tries++;
            }

            await Task.Delay(BusyPause, cancellationToken).ConfigureAwait(false);
        }

        var message = code switch
        {
            0 => null,
            UnknownCharacter => "The keyboard of the virtual machine does not have one of the characters.",
            KeyboardFull => "The operating system of the virtual machine does not read its keyboard.",
            _ => $"The keyboard of the virtual machine answered with the code {code}.",
        };
        if (message is not null)
        {
            throw HvException.OperationFailed(method, code, message);
        }
    }

    /// <summary>The host that a virtual machine, which is not here anymore, moved to.</summary>
    public async Task<string?> MovedToAsync(string vmId, string vmName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var jobs = await QueryAsync(
            $"SELECT * FROM Msvm_MigrationJob WHERE JobType={MoveJobs[0]} OR JobType={MoveJobs[1]}",
            cancellationToken).ConfigureAwait(false);
        var last = jobs
            .Where(job => job.Text("VirtualSystemName") is var name
                && (name.Equals(vmId, StringComparison.OrdinalIgnoreCase) || name == vmName))
            .OrderBy(job => job.Text("StartTime"), StringComparer.Ordinal)
            .LastOrDefault();
        return last?.Text("DestinationHost") is { Length: > 0 } host ? host : null;
    }

    /// <summary>Wait until a virtual machine that moved is there, on a connection to its new host.</summary>
    public async Task WaitForVmAsync(string vmId, CancellationToken cancellationToken = default)
    {
        const int Tries = 5;

        for (var i = 1; i < Tries; i++)
        {
            try
            {
                await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
                return;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                await Task.Delay(TimeSpan.FromSeconds(1), cancellationToken).ConfigureAwait(false);
            }
        }

        await RequireVmAsync(vmId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The configuration to reach the new host of a virtual machine with.</summary>
    public ServerConnectionConfig ConfigFor(string host) => _config.ForHost(host);

    internal static EnhancedSession EnhancedSessionOf(ushort code) => code switch
    {
        Enabled => EnhancedSession.Ready,
        Disabled => EnhancedSession.Disabled,
        NotReady => EnhancedSession.NotReady,
        _ => EnhancedSession.Unknown,
    };

    /// <summary>What the list tells about the sessions of a virtual machine.</summary>
    internal readonly record struct SessionFacts(EnhancedSession Enhanced, bool IsShielded);
}
