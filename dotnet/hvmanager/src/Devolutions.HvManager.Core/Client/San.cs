using Devolutions.IronWmi;

namespace Devolutions.HvManager.Core;

// Virtual Fibre Channel SANs: pools of the ports of the host, with Msvm_ResourcePoolConfigurationService: the Rust client/san.rs.
public sealed partial class HyperVClient
{
    /// <summary>Fibre Channel in <c>ResourceType</c>.</summary>
    private const ushort FibreChannelResource = 7;

    /// <summary><c>OperationalStatus</c> of a port whose adapter is not in the host any more.</summary>
    private const ushort Dormant = 15;

    private const string ConnectedBy = "Msvm_FcDeviceSAPImplementation";

    /// <summary>The virtual Fibre Channel SANs of the host, in the order of their names.</summary>
    public async Task<IReadOnlyList<VirtualSan>> ListVirtualSansAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync(
            $"SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='{Subtype.FibreChannelConnection}'", cancellationToken)
            .ConfigureAwait(false);
        var sans = new List<VirtualSan>();
        foreach (var row in rows)
        {
            if (RowBool(row, "Primordial"))
            {
                continue;
            }

            var path = RowPath(row);
            var settings = await PoolSettingsAsync(path, cancellationToken).ConfigureAwait(false);
            var allocation = await PoolAllocationAsync(path, cancellationToken).ConfigureAwait(false);
            var id = row.Text("PoolID");
            sans.Add(new VirtualSan
            {
                Id = id,
                Path = path,
                Name = id,
                Notes = settings.Text("Notes"),
                Ports = PortsOf(allocation),
            });
        }

        return [.. sans.OrderBy(san => san.Name.ToLowerInvariant(), StringComparer.Ordinal)];
    }

    private Task<WmiRow> PoolSettingsAsync(string pool, CancellationToken cancellationToken) =>
        PoolStateAsync(pool, "Msvm_ResourcePoolSettingData", cancellationToken);

    private Task<WmiRow> PoolAllocationAsync(string pool, CancellationToken cancellationToken) =>
        PoolStateAsync(pool, "CIM_ResourceAllocationSettingData", cancellationToken);

    private async Task<WmiRow> PoolStateAsync(string pool, string className, CancellationToken cancellationToken)
    {
        var rows = await RelatedAsync(pool, "Msvm_SettingsDefineState", className, cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() ?? throw HvException.NotFound("Settings of the virtual SAN", ObjectName(pool));
    }

    /// <summary>The virtual SANs, the names that the host gives, and the ports that the SANs can use.</summary>
    public async Task<(SanSettings Settings, IReadOnlyList<FibreChannelHostPort> Ports)> SanSettingsAsync(
        CancellationToken cancellationToken = default)
    {
        var service = await ServiceSettingsAsync(cancellationToken).ConfigureAwait(false);
        var settings = new SanSettings
        {
            Sans = [.. await ListVirtualSansAsync(cancellationToken).ConfigureAwait(false)],
            NodeName = service.Text("CurrentWWNNAddress"),
            MinPortName = service.Text("MinimumWWPNAddress"),
            MaxPortName = service.Text("MaximumWWPNAddress"),
        };
        var ports = new List<FibreChannelHostPort>();
        foreach (var row in await QueryAsync("SELECT * FROM Msvm_ExternalFcPort", cancellationToken).ConfigureAwait(false))
        {
            // Hyper-V makes a virtual switch for each port.
            if (await SwitchOfPortAsync(RowPath(row), cancellationToken).ConfigureAwait(false) is not { } fcSwitch)
            {
                continue;
            }

            ports.Add(new FibreChannelHostPort
            {
                Switch = fcSwitch.Text("Name"),
                SwitchPath = FullObjectPath(fcSwitch) ?? "",
                NodeName = row.Text("WWNN"),
                PortName = row.Text("WWPN"),
                IsPresent = !FirstStatusIs(row, Dormant),
                IsSupported = RowBool(row, "IsHyperVCapable"),
            });
        }

        return (settings, [.. ports.OrderBy(p => p.NodeName, StringComparer.Ordinal).ThenBy(p => p.PortName, StringComparer.Ordinal)]);
    }

    private async Task<WmiRow?> SwitchOfPortAsync(string port, CancellationToken cancellationToken)
    {
        // The port, its end of the connection, the other end, the port of the switch, the switch.
        (string Association, string ClassName)[] steps =
        [
            (ConnectedBy, "Msvm_FcEndpoint"),
            ("Msvm_FcActiveConnection", "Msvm_FcEndpoint"),
            (ConnectedBy, "Msvm_FcSwitchPort"),
            ("Msvm_SystemDevice", "Msvm_VirtualFcSwitch"),
        ];
        var path = port;
        WmiRow? found = null;
        foreach (var (association, className) in steps)
        {
            var rows = await RelatedAsync(path, association, className, cancellationToken).ConfigureAwait(false);
            if (rows.FirstOrDefault() is not { } row)
            {
                return null;
            }

            path = RowPath(row);
            found = row;
        }

        return found;
    }

    /// <summary>
    /// Save the virtual SANs. Those that are created or renamed get their identifiers in <paramref name="wanted"/>, and what
    /// is done already is skipped: after an error, the same settings can be saved again.
    /// </summary>
    public async Task SaveSanSettingsAsync(SanSettings old, SanSettings wanted, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(old);
        ArgumentNullException.ThrowIfNull(wanted);
        if (wanted.Problem() is not null)
        {
            throw HvException.InvalidInput("These virtual SANs are not valid.");
        }

        var (live, ports) = await SanSettingsAsync(cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(ResourcePoolService, cancellationToken).ConfigureAwait(false);
        foreach (var san in old.Sans)
        {
            if (wanted.San(san.Id) is null && live.San(san.Id) is not null)
            {
                await RunJobAsync(service, "DeletePool", [("Pool", san.Path)], cancellationToken).ConfigureAwait(false);
            }
        }

        // A port is in one SAN: take the ports away before any SAN gets them.
        var assigned = new List<List<string>>(wanted.Sans.Count);
        foreach (var san in wanted.Sans)
        {
            if (live.San(san.Id) is not { } liveSan)
            {
                assigned.Add([]);
                continue;
            }

            List<string> kept = [.. liveSan.Ports.Where(san.Ports.Contains)];
            if (kept.Count != liveSan.Ports.Count)
            {
                await AssignPoolPortsAsync(service, san.Path, ports, kept, cancellationToken).ConfigureAwait(false);
            }

            assigned.Add(kept);
        }

        for (var index = 0; index < assigned.Count; index++)
        {
            var target = wanted.Sans[index];
            var san = target.Copy();
            var name = san.Name.Trim();
            if (san.Path.Length == 0)
            {
                target.Path = await CreateVirtualSanAsync(service, san, ports, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                var liveSan = live.San(san.Id) ?? throw HvException.NotFound("Virtual SAN", san.Name);
                if (assigned[index].Count != san.Ports.Count)
                {
                    await AssignPoolPortsAsync(service, san.Path, ports, san.Ports, cancellationToken).ConfigureAwait(false);
                }

                if (liveSan.Name != name || liveSan.Notes != san.Notes)
                {
                    await RenameVirtualSanAsync(service, san, cancellationToken).ConfigureAwait(false);
                }
            }

            target.Id = name;
            target.Name = name;
        }

        static (string, string, string) Names(SanSettings settings) =>
            (HexDigits(settings.NodeName), HexDigits(settings.MinPortName), HexDigits(settings.MaxPortName));
        if (Names(live) != Names(wanted))
        {
            var (node, first, last) = Names(wanted);
            await ModifyServiceSettingsAsync(
                [("CurrentWWNNAddress", node), ("MinimumWWPNAddress", first), ("MaximumWWPNAddress", last)],
                cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The pool of all Fibre Channel ports, which the SANs take theirs from: an array of one reference.</summary>
    private async Task<string[]> FibreChannelRootPoolAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync(
            $"SELECT * FROM Msvm_ResourcePool WHERE ResourceSubType='{Subtype.FibreChannelConnection}' AND Primordial=TRUE",
            cancellationToken).ConfigureAwait(false);
        var root = rows.FirstOrDefault() ?? throw HvException.NotFound("Resource pool", Subtype.FibreChannelConnection);
        return [RowPath(root)];
    }

    private async Task<string> CreateVirtualSanAsync(
        string service, VirtualSan san, IReadOnlyList<FibreChannelHostPort> ports, CancellationToken cancellationToken)
    {
        var settings = await _wmi.ToCimXmlAsync(
            "Msvm_ResourcePoolSettingData",
            [
                ("PoolID", san.Name.Trim()),
                ("Notes", san.Notes),
                ("ResourceType", FibreChannelResource),
                ("ResourceSubType", Subtype.FibreChannelConnection),
            ],
            cancellationToken).ConfigureAwait(false);
        var template = await DefaultResourceTemplateAsync(Subtype.FibreChannelConnection, cancellationToken).ConfigureAwait(false);
        var allocation = await _wmi.ToCimXmlAsync(template, [("HostResource", SwitchPaths(ports, san.Ports))], cancellationToken)
            .ConfigureAwait(false);
        var parents = await FibreChannelRootPoolAsync(cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(
            service,
            "CreatePool",
            [("PoolSettings", settings), ("ParentPools", parents), ("AllocationSettings", new[] { allocation })],
            cancellationToken).ConfigureAwait(false);
        if (output.GetReference("Pool") is { } path)
        {
            return path;
        }

        var sans = await ListVirtualSansAsync(cancellationToken).ConfigureAwait(false);
        var created = sans.FirstOrDefault(other => other.Name.Equals(san.Name.Trim(), StringComparison.OrdinalIgnoreCase));
        return created?.Path ?? throw HvException.NotFound("Virtual SAN", san.Name);
    }

    private async Task AssignPoolPortsAsync(
        string service,
        string pool,
        IReadOnlyList<FibreChannelHostPort> ports,
        IReadOnlyList<string> assigned,
        CancellationToken cancellationToken)
    {
        var allocation = await PoolAllocationAsync(pool, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(allocation, [("HostResource", SwitchPaths(ports, assigned))], cancellationToken)
            .ConfigureAwait(false);
        var parents = await FibreChannelRootPoolAsync(cancellationToken).ConfigureAwait(false);
        await RunJobAsync(
            service,
            "ModifyPoolResources",
            [("ChildPool", pool), ("ParentPools", parents), ("AllocationSettings", new[] { xml })],
            cancellationToken).ConfigureAwait(false);
    }

    private async Task RenameVirtualSanAsync(string service, VirtualSan san, CancellationToken cancellationToken)
    {
        var settings = await PoolSettingsAsync(san.Path, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(settings, [("PoolID", san.Name.Trim()), ("Notes", san.Notes)], cancellationToken)
            .ConfigureAwait(false);
        await RunJobAsync(service, "ModifyPoolSettings", [("ChildPool", san.Path), ("PoolSettings", xml)], cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>The virtual switches of the ports in a pool.</summary>
    private static List<string> PortsOf(WmiRow allocation) => [.. ArrayStrings(allocation, "HostResource").Select(ObjectName)];

    private static string[] SwitchPaths(IReadOnlyList<FibreChannelHostPort> ports, IReadOnlyList<string> assigned) =>
    [
        .. assigned.Select(id =>
            ports.FirstOrDefault(port => port.Switch == id)?.SwitchPath ?? throw HvException.NotFound("Fibre Channel port", id)),
    ];
}
