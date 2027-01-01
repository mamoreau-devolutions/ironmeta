using System.Net;
using Devolutions.IronWmi;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.HvManager.Core;

// What the details pane shows about one virtual machine or checkpoint: the Rust client/details.rs.
public sealed partial class HyperVClient
{
    /// <summary><c>MemoryAvailable</c> and <c>AvailableMemoryBuffer</c> of a virtual machine for which Hyper-V does not know them.</summary>
    private const long Unknown = int.MaxValue;

    /// <summary>Width and height to ask for, which an answer of WinRM has room for.</summary>
    private static readonly (ushort Width, ushort Height) PictureSize = (320, 240);

    /// <summary>Octets of a pixel: five bits of red, six of green, five of blue.</summary>
    private const int Pixel = 2;
    private const string NoMacAddress = "000000000000";

    /// <summary>What the details pane shows about a virtual machine, with its checkpoints.</summary>
    public async Task<VmDetails> VmDetailsAsync(string vmId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(vmId);
        var id = vmId.ToUpperInvariant();
        var vm = await RequireVmAsync(id, cancellationToken).ConfigureAwait(false);
        var state = StateOf(vm);
        var devices = await DeviceDetailsAsync(id, cancellationToken).ConfigureAwait(false);

        if (state.UsesHost())
        {
            var query = "SELECT Name, MemoryUsage, MemoryAvailable, AvailableMemoryBuffer, SwapFilesInUse, "
                + $"MemorySpansPhysicalNumaNodes FROM Msvm_SummaryInformation WHERE Name='{id}'";
            var rows = await QueryAsync(query, cancellationToken).ConfigureAwait(false);
            if (rows.Count > 0)
            {
                var row = rows[0];
                long? Known(string name) => row.TryGetValue(name, out var value) && AsInt64(value) is { } number && number != Unknown
                    ? number
                    : null;
                ulong? demand = null;
                if (Known("MemoryAvailable") is { } available)
                {
                    var assigned = row.Number<long>("MemoryUsage");
                    var value = assigned * (100 - available) / 100;
                    demand = value >= 0 ? (ulong)value : null;
                }

                int? buffer = Known("AvailableMemoryBuffer") is { } known && known >= int.MinValue && known <= int.MaxValue
                    ? (int)known
                    : null;
                devices = devices with
                {
                    Memory = devices.Memory with
                    {
                        DemandMb = demand,
                        Status = MemoryStatuses.Read(
                            state,
                            devices.Memory.IsDynamic,
                            buffer,
                            RowBool(row, "SwapFilesInUse"),
                            RowBool(row, "MemorySpansPhysicalNumaNodes")),
                    },
                };
            }
        }

        VmReplicationInfo replication;
        try
        {
            replication = await VmReplicationInfoAsync(id, cancellationToken).ConfigureAwait(false);
        }
        catch (HvException e)
        {
            Log.Warn("Cannot read the replication of a virtual machine", e);
            replication = new();
        }

        return new VmDetails
        {
            Checkpoints = await ListCheckpointsAsync(id, cancellationToken).ConfigureAwait(false),
            IsClustered = await IsClusteredAsync(id, cancellationToken).ConfigureAwait(false),
            Thumbnail = state.IsRunning() || state.IsPaused()
                ? await VmThumbnailAsync(id, cancellationToken).ConfigureAwait(false)
                : null,
            VmId = id,
            Devices = devices,
            Replication = replication,
        };
    }

    /// <summary>What the details pane shows about a checkpoint.</summary>
    public async Task<CheckpointDetails> CheckpointDetailsAsync(
        string vmId, string checkpointId, CancellationToken cancellationToken = default)
    {
        var checkpoint = await FindCheckpointAsync(vmId, checkpointId, cancellationToken).ConfigureAwait(false);
        var id = checkpoint.Id;
        while (id.StartsWith("Microsoft:", StringComparison.Ordinal))
        {
            id = id["Microsoft:".Length..];
        }

        return new CheckpointDetails
        {
            Devices = await DeviceDetailsAsync(id.ToUpperInvariant(), cancellationToken).ConfigureAwait(false),

            // Only a checkpoint of a system that ran has one.
            Thumbnail = RowBool(checkpoint.Row, "IsSaved")
                ? await ThumbnailOfAsync(checkpoint.Path, cancellationToken).ConfigureAwait(false)
                : null,
            CheckpointId = checkpoint.Id,
        };
    }

    /// <summary>The screen of a virtual machine that runs.</summary>
    public async Task<VmThumbnail?> VmThumbnailAsync(string vmId, CancellationToken cancellationToken = default)
    {
        var path = RowPath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        return await ThumbnailOfAsync(path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>As <see cref="VmThumbnailAsync"/>, in a size that is that of the screen of the guest.</summary>
    public async Task<VmThumbnail?> VmPictureAsync(
        string vmId, (ushort Width, ushort Height) size, CancellationToken cancellationToken = default)
    {
        var path = RowPath(await RealizedVssdAsync(vmId, cancellationToken).ConfigureAwait(false));
        return await ReadThumbnailAsync(path, size, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The picture of a virtual machine or of a checkpoint, from the path of its settings. The reasons not to have one are many,
    /// and none matters to the user.
    /// </summary>
    private async Task<VmThumbnail?> ThumbnailOfAsync(string settingsPath, CancellationToken cancellationToken)
    {
        try
        {
            return await ReadThumbnailAsync(settingsPath, PictureSize, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Debug("No picture", e);
            return null;
        }
    }

    private async Task<VmThumbnail?> ReadThumbnailAsync(
        string settingsPath, (ushort Width, ushort Height) size, CancellationToken cancellationToken)
    {
        var (width, height) = size;
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        var pixels = await CallForOctetsAsync(
            service,
            "GetVirtualSystemThumbnailImage",
            [
                ("TargetSystem", new CimValue.Reference(settingsPath)),
                ("WidthPixels", new CimValue.Uint16(width)),
                ("HeightPixels", new CimValue.Uint16(height)),
            ],
            ["ImageData"],
            cancellationToken).ConfigureAwait(false);
        var length = width * height * Pixel;
        if (pixels is null || pixels.Length < length)
        {
            return null;
        }

        var picture = new VirtualMachineThumbnail(width, height, pixels.AsMemory(0, length));
        return new VmThumbnail(width, height, picture.ToRgba());
    }

    /// <summary>Whether a failover cluster manages it, which the cluster writes in the items that the guest can read.</summary>
    internal async Task<bool> IsClusteredAsync(string id, CancellationToken cancellationToken)
    {
        const string Item = "VirtualMachineIsClustered";
        List<WmiRow> rows;
        try
        {
            rows = await DeviceRowsAsync("Msvm_KvpExchangeComponentSettingData", id, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            rows = [];
        }

        return rows.Any(row => ArrayStrings(row, "HostOnlyItems").Any(item =>
            (ExtractCimXmlProp(item, "Name") ?? "") == Item
            && (ExtractCimXmlProp(item, "Data") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>The memory and the network adapters of the settings <paramref name="id"/>: those of a virtual machine or of a checkpoint.</summary>
    private async Task<DeviceDetails> DeviceDetailsAsync(string id, CancellationToken cancellationToken)
    {
        var memoryRows = await DeviceRowsAsync("Msvm_MemorySettingData", id, cancellationToken).ConfigureAwait(false);
        var memory = memoryRows.Count == 0
            ? new MemoryDetails()
            : new MemoryDetails
            {
                StartupMb = memoryRows[0].Number<ulong>("VirtualQuantity"),
                IsDynamic = RowBool(memoryRows[0], "DynamicMemoryEnabled"),
                MinimumMb = memoryRows[0].Number<ulong>("Reservation"),
                MaximumMb = memoryRows[0].Number<ulong>("Limit"),
            };
        var adapters = new List<(WmiRow Row, bool IsLegacy)>();
        foreach (var (className, isLegacy) in new[]
        {
            ("Msvm_SyntheticEthernetPortSettingData", false),
            ("Msvm_EmulatedEthernetPortSettingData", true),
        })
        {
            var rows = await DeviceRowsAsync(className, id, cancellationToken).ConfigureAwait(false);
            adapters.AddRange(rows.Select(row => (row, isLegacy)));
        }

        if (adapters.Count == 0)
        {
            return new DeviceDetails { Memory = memory };
        }

        var connections = await DeviceRowsAsync("Msvm_EthernetPortAllocationSettingData", id, cancellationToken).ConfigureAwait(false);
        var vlans = await DeviceRowsAsync(Feature.Vlan, id, cancellationToken).ConfigureAwait(false);
        var switches = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var row in await QueryAsync("SELECT Name, ElementName FROM Msvm_VirtualEthernetSwitch", cancellationToken).ConfigureAwait(false))
        {
            switches[row.Text("Name").ToUpperInvariant()] = row.Text("ElementName");
        }

        // Only those of a virtual machine that runs; the checkpoint of one has none.
        var endpoints = await QueryAsync($"SELECT * FROM Msvm_LANEndpoint WHERE SystemName='{id}'", cancellationToken).ConfigureAwait(false);
        var guests = endpoints.Count == 0
            ? []
            : await QueryOrEmptyAsync(
                "SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration "
                    + $"WHERE InstanceID LIKE 'Microsoft:GuestNetwork\\\\{id}%'",
                cancellationToken).ConfigureAwait(false);
        var accelerations = endpoints.Count == 0
            ? []
            : (await QueryOrEmptyAsync("SELECT * FROM Msvm_EthernetSwitchPortOffloadData", cancellationToken).ConfigureAwait(false))
                .Where(row => AccelerationOf(row) != Acceleration.None)
                .ToList();

        var details = new List<AdapterDetails>(adapters.Count);
        foreach (var (row, isLegacy) in adapters)
        {
            var instance = row.Text("InstanceID");
            var device = instance[(instance.LastIndexOf('\\') + 1)..];
            var connection = connections.FirstOrDefault(c => ParentInstanceId(c).Equals(instance, StringComparison.OrdinalIgnoreCase));
            var endpoint = endpoints.FirstOrDefault(e => EndsWith(e.Text("Name"), device) && RowBool(e, "Connected"));
            AdapterStatus? status = null;
            if (endpoint is not null)
            {
                var acceleration = connection is not null && !isLegacy && accelerations.Count != 0
                    ? await AccelerationOfAsync(connection, accelerations, cancellationToken).ConfigureAwait(false)
                    : Acceleration.None;
                status = new AdapterStatus(AdapterHealths.FromCodes(Codes(endpoint, "OperationalStatus")), acceleration);
            }

            var address = row.Text("Address");
            details.Add(new AdapterDetails
            {
                Name = NonEmpty(row.Text("ElementName"), "Network Adapter"),
                IsLegacy = isLegacy,
                MacAddress = address == NoMacAddress ? "" : Format.FormatMacAddress(address),
                HasStaticMac = RowBool(row, "StaticMacAddress"),
                Vlan = PartOf(vlans, instance) is { } vlan ? VlanOf(vlan) : Vlan.None,
                Connection = connection is null ? AdapterConnection.Disconnected : ConnectedTo(connection, switches),
                Addresses =
                [
                    .. guests
                        .Where(guest => EndsWith(guest.Text("InstanceID"), device))
                        .SelectMany(guest => ArrayStrings(guest, "IPAddresses"))
                        .Select(text => IPAddress.TryParse(text, out var ip) ? ip : null)
                        .OfType<IPAddress>(),
                ],
                Status = status,
            });
        }

        details.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
        return new DeviceDetails { Memory = memory, Adapters = details };
    }

    private async Task<List<WmiRow>> QueryOrEmptyAsync(string wql, CancellationToken cancellationToken)
    {
        try
        {
            return await QueryAsync(wql, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return [];
        }
    }

    /// <summary>What the physical adapter does for the port of a connection.</summary>
    private async Task<Acceleration> AccelerationOfAsync(
        WmiRow connection, List<WmiRow> accelerations, CancellationToken cancellationToken)
    {
        if (connection.Path is not { } path)
        {
            return Acceleration.None;
        }

        var ports = await QueryOrEmptyAsync(
            $"ASSOCIATORS OF {{{RelativeObjectPath(path)}}} WHERE ResultClass=Msvm_EthernetSwitchPort", cancellationToken)
            .ConfigureAwait(false);
        foreach (var port in ports)
        {
            var name = port.Text("Name");
            if (accelerations.Find(row => row.Text("DeviceID").Equals(name, StringComparison.OrdinalIgnoreCase)) is { } found)
            {
                return AccelerationOf(found);
            }
        }

        return Acceleration.None;
    }

    private static bool EndsWith(string text, string device) =>
        device.Length != 0 && text.ToUpperInvariant().EndsWith(device.ToUpperInvariant(), StringComparison.Ordinal);

    private static long? AsInt64(object? value) => value switch
    {
        sbyte or byte or short or ushort or int or uint or long => Convert.ToInt64(value, System.Globalization.CultureInfo.InvariantCulture),
        ulong n when n <= long.MaxValue => (long)n,
        _ => null,
    };

    internal static List<ushort> Codes(WmiRow row, string property)
    {
        var codes = new List<ushort>();
        if (row.TryGetValue(property, out var value) && value is Array items)
        {
            foreach (var item in items)
            {
                if (AsInt64(item) is { } code and >= 0 and <= ushort.MaxValue)
                {
                    codes.Add((ushort)code);
                }
            }
        }

        return codes;
    }

    private static Acceleration AccelerationOf(WmiRow row) =>
        RowBool(row, "IovVfDataPathActive") ? Acceleration.Sriov
        : row.Number<uint>("IovOffloadUsage") > 0 ? Acceleration.SriovIdle
        : row.Number<uint>("VMQOffloadUsage") > 0 ? Acceleration.Queue
        : Acceleration.None;

    private static AdapterConnection ConnectedTo(WmiRow row, Dictionary<string, string> switches)
    {
        if (row.Number<ushort>("EnabledState") != Enabled)
        {
            return AdapterConnection.Disconnected;
        }

        return FirstStringInArray(row, "HostResource") switch
        {
            null => AdapterConnection.Pool(row.Text("PoolID")),
            var path => ExtractGuid(path) is { } id && switches.TryGetValue(id.ToUpperInvariant(), out var name)
                ? AdapterConnection.Switch(name)
                : AdapterConnection.Missing,
        };
    }

    private static Vlan VlanOf(WmiRow row)
    {
        switch (row.Number<uint>("OperationMode"))
        {
            case 1:
                return Vlan.Access(row.Number<ushort>("AccessVlanId"));
            case 2:
                return Vlan.Trunk(row.Number<ushort>("NativeVlanId"), Codes(row, "TrunkVlanIdArray"));
            case 3:
                var mode = PrivateVlanModes.FromCode(row.Number<ushort>("PvlanMode"));
                return Vlan.Private(
                    row.Number<ushort>("PrimaryVlanId"),
                    mode == PrivateVlanMode.Promiscuous ? Codes(row, "SecondaryVlanIdArray") : [row.Number<ushort>("SecondaryVlanId")],
                    mode);
            default:
                return Vlan.None;
        }
    }
}
