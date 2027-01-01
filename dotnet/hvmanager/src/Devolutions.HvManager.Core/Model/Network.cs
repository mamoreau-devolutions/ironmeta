namespace Devolutions.HvManager.Core;

// Virtual switches and virtual Fibre Channel SANs of a host, and what is refused when they are edited: the Rust model/network.rs.
//
// The settings that an editor changes (VirtualSwitch, SwitchSettings, VirtualSan, SanSettings) are mutable, as in Rust, with
// lists compared by their items and a deep Copy().

/// <summary>Constants of the network of a host.</summary>
public static class NetworkConstants
{
    /// <summary>Identifier of the switch that Windows makes itself, with network address translation.</summary>
    public const string DefaultSwitch = "C08CB7B8-9B3C-408E-8E30-5E16A3AEB444";

    internal const int MacDigits = 12;
    internal const int WorldWideNameDigits = 16;
    internal const int MaxSanName = 127;

    internal static bool IsAddress(string address, int length) => HyperVClient.HexDigits(address).Length == length;

    internal static string? RangeProblem(string first, string last, int length)
    {
        if (!IsAddress(first, length))
        {
            return "Correct the first address of the range.";
        }

        if (!IsAddress(last, length))
        {
            return "Correct the last address of the range.";
        }

        return string.CompareOrdinal(HyperVClient.HexDigits(first), HyperVClient.HexDigits(last)) > 0
            ? "The first address of the range is after the last one."
            : null;
    }
}

/// <summary>What a virtual switch is connected to.</summary>
public enum VirtualSwitchType
{
    External,
    Internal,
    Private,
}

public static class VirtualSwitchTypes
{
    /// <summary>The default of Rust: <see cref="VirtualSwitchType.Internal"/>.</summary>
    public const VirtualSwitchType Default = VirtualSwitchType.Internal;

    public static IReadOnlyList<VirtualSwitchType> All { get; } =
        [VirtualSwitchType.External, VirtualSwitchType.Internal, VirtualSwitchType.Private];

    public static string Label(this VirtualSwitchType type) => type switch
    {
        VirtualSwitchType.External => "External",
        VirtualSwitchType.Internal => "Internal",
        VirtualSwitchType.Private => "Private",
        _ => type.ToString(),
    };
}

/// <summary>A virtual switch, as the lists of switches show it.</summary>
public sealed record VirtualSwitchInfo
{
    /// <summary><c>Msvm_VirtualEthernetSwitch.Name</c>.</summary>
    public string Id { get; init; } = "";

    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public VirtualSwitchType SwitchType { get; init; } = VirtualSwitchTypes.Default;
}

/// <summary>A network adapter of the host that a virtual switch can use.</summary>
public sealed record PhysicalNetworkAdapter
{
    /// <summary><c>DeviceID</c>, which identifies it.</summary>
    public string Id { get; init; } = "";

    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public string MacAddress { get; init; } = "";

    public bool IsEnabled { get; init; }
}

/// <summary><c>ExtensionType</c> of <c>Msvm_EthernetSwitchExtension</c>.</summary>
public enum SwitchExtensionKind
{
    Other,
    Capture,
    Filter,
    Forwarding,
    Monitoring,
    Native,
}

public static class SwitchExtensionKinds
{
    public static SwitchExtensionKind FromCim(ushort code) => code switch
    {
        1 => SwitchExtensionKind.Capture,
        2 => SwitchExtensionKind.Filter,
        3 => SwitchExtensionKind.Forwarding,
        4 => SwitchExtensionKind.Monitoring,
        5 => SwitchExtensionKind.Native,
        _ => SwitchExtensionKind.Other,
    };

    public static string Label(this SwitchExtensionKind kind) => kind switch
    {
        SwitchExtensionKind.Capture => "Capturing",
        SwitchExtensionKind.Filter => "Filtering",
        SwitchExtensionKind.Forwarding => "Forwarding",
        SwitchExtensionKind.Monitoring => "Monitoring",
        SwitchExtensionKind.Native => "Built-in",
        _ => "Extension",
    };

    /// <summary>Whether the extensions of this kind can be put in another order.</summary>
    public static bool IsOrdered(this SwitchExtensionKind kind) => kind is SwitchExtensionKind.Capture or SwitchExtensionKind.Filter;
}

/// <summary>An extension of a virtual switch.</summary>
public sealed record SwitchExtension
{
    public string Id { get; init; } = "";

    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public string Description { get; init; } = "";

    public string Vendor { get; init; } = "";

    public string Version { get; init; } = "";

    public SwitchExtensionKind Kind { get; init; }

    public bool IsEnabled { get; init; }

    public bool IsRunning { get; init; }

    /// <summary>Identifier of the extension that it is a part of; empty for the others.</summary>
    public string Parent { get; init; } = "";
}

/// <summary>A virtual switch, as the host has it or as it is wanted.</summary>
public sealed record VirtualSwitch
{
    /// <summary>Identifier of the switch. That of a switch to create is only known by the editor.</summary>
    public string Id { get; set; } = "";

    /// <summary>Empty for a switch to create.</summary>
    public string Path { get; set; } = "";

    public string Name { get; set; } = "";

    public string Notes { get; set; } = "";

    public VirtualSwitchType SwitchType { get; set; } = VirtualSwitchTypes.Default;

    /// <summary><see cref="PhysicalNetworkAdapter.Id"/> of an external switch; empty for the others.</summary>
    public string Adapter { get; set; } = "";

    /// <summary>Whether the host uses the adapter of an external switch too.</summary>
    public bool IsShared { get; set; }

    /// <summary>Virtual LAN of the host on this switch.</summary>
    public ushort? VlanId { get; set; }

    public bool HasSriov { get; set; }

    /// <summary>Ports of the host. More than one is made by other tools only.</summary>
    public int HostPorts { get; set; }

    public bool HasTeaming { get; set; }

    /// <summary>In the order that the traffic goes through them, each one before its parts.</summary>
    public List<SwitchExtension> Extensions { get; set; } = [];

    public bool IsNew => Path.Length == 0;

    public bool IsDefaultSwitch => Id.Equals(NetworkConstants.DefaultSwitch, StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether the host is on the network of this switch.</summary>
    public bool ReachesHost => SwitchType switch
    {
        VirtualSwitchType.External => IsShared,
        VirtualSwitchType.Internal => true,
        _ => false,
    };

    /// <summary>Why this editor cannot change what the switch is connected to; null when it can.</summary>
    public string? LockedConnection
    {
        get
        {
            if (IsDefaultSwitch)
            {
                return "Windows manages this switch, which shares the network of the host with the virtual machines by address translation. It cannot be changed.";
            }

            if (HasTeaming)
            {
                return "The switch uses a team of network adapters. Only PowerShell can change its connection.";
            }

            return HostPorts > 1
                ? "The host has several adapters on this switch. Only PowerShell can change its connection."
                : null;
        }
    }

    /// <summary>A copy that shares nothing that can change with this one.</summary>
    public VirtualSwitch Copy() => this with { Extensions = [.. Extensions] };

    /// <summary>Move an extension before or after the next one of its kind, with its parts.</summary>
    public void MoveExtension(string id, bool isEarlier)
    {
        // Each extension with its parts.
        var groups = new List<List<SwitchExtension>>();
        foreach (var extension in Extensions)
        {
            if (groups.Count > 0 && extension.Parent.Length > 0)
            {
                groups[^1].Add(extension);
            }
            else
            {
                groups.Add([extension]);
            }
        }

        var index = groups.FindIndex(group => group[0].Id == id);
        var other = index < 0 ? -1 : isEarlier ? index - 1 : index + 1;
        if (index >= 0 && other >= 0 && other < groups.Count
            && groups[other][0].Kind == groups[index][0].Kind
            && groups[index][0].Kind.IsOrdered())
        {
            (groups[index], groups[other]) = (groups[other], groups[index]);
        }

        Extensions = [.. groups.SelectMany(group => group)];
    }

    public bool CanMoveExtension(string id, bool isEarlier)
    {
        var moved = Copy();
        moved.MoveExtension(id, isEarlier);
        return !moved.Extensions.SequenceEqual(Extensions);
    }

    /// <summary>The forwarding extension that keeps another one from being enabled: a switch has one at most.</summary>
    public SwitchExtension? BlockingExtension(string id)
    {
        var wanted = Extensions.FirstOrDefault(extension => extension.Id == id);
        if (wanted is null || wanted.Kind != SwitchExtensionKind.Forwarding)
        {
            return null;
        }

        return Extensions.FirstOrDefault(other =>
            other.Kind == SwitchExtensionKind.Forwarding
            && other.IsEnabled
            && other.Parent.Length == 0
            && other.Id != id
            && other.Id != wanted.Parent);
    }

    internal string? Problem()
    {
        if (Name.Trim().Length == 0)
        {
            return "Enter the name of the virtual switch.";
        }

        if (SwitchType == VirtualSwitchType.External && Adapter.Length == 0)
        {
            return "Choose the network adapter of the external switch.";
        }

        return VlanId is { } vlan && vlan is < 1 or > 4094 ? "The identifier of a virtual LAN is between 1 and 4094." : null;
    }

    public bool Equals(VirtualSwitch? other) =>
        other is not null
        && Id == other.Id
        && Path == other.Path
        && Name == other.Name
        && Notes == other.Notes
        && SwitchType == other.SwitchType
        && Adapter == other.Adapter
        && IsShared == other.IsShared
        && VlanId == other.VlanId
        && HasSriov == other.HasSriov
        && HostPorts == other.HostPorts
        && HasTeaming == other.HasTeaming
        && Extensions.SequenceEqual(other.Extensions);

    public override int GetHashCode() => HashCode.Combine(Id, Path, Name, SwitchType, Adapter, Extensions.Count);
}

/// <summary>What a change of the virtual switches can do to the network of the host, the worse last.</summary>
public enum NetworkDisruption
{
    /// <summary>The connections through an adapter can break for a moment.</summary>
    Interrupts,

    /// <summary>The host stops using an adapter.</summary>
    Disconnects,
}

/// <summary>What <see cref="SwitchSettings.Problem"/> is about.</summary>
public abstract record SwitchProblem
{
    private SwitchProblem()
    {
    }

    /// <summary>What is wrong with a switch.</summary>
    /// <param name="Id">The identifier of the switch.</param>
    /// <param name="Text">What is wrong with it.</param>
    public sealed record Switch(string Id, string Text) : SwitchProblem;

    /// <summary>What is wrong with the range of MAC addresses.</summary>
    public sealed record MacAddresses(string Text) : SwitchProblem;
}

/// <summary>The virtual switches of a host and the addresses that it gives.</summary>
public sealed record SwitchSettings
{
    public List<VirtualSwitch> Switches { get; set; } = [];

    public string MinMacAddress { get; set; } = "";

    public string MaxMacAddress { get; set; } = "";

    /// <summary>A copy that shares nothing that can change with this one.</summary>
    public SwitchSettings Copy() => this with { Switches = [.. Switches.Select(s => s.Copy())] };

    /// <summary>The switch with an identifier; null without.</summary>
    public VirtualSwitch? Switch(string id) => Switches.FirstOrDefault(s => s.Id == id);

    /// <summary>What Hyper-V would refuse; null when nothing.</summary>
    public SwitchProblem? Problem()
    {
        for (var index = 0; index < Switches.Count; index++)
        {
            var current = Switches[index];
            if (current.Problem() is { } text)
            {
                return new SwitchProblem.Switch(current.Id, text);
            }

            var other = Switches.Take(index).FirstOrDefault(o => o.Adapter.Length > 0 && o.Adapter == current.Adapter);
            if (other is not null)
            {
                return new SwitchProblem.Switch(current.Id, $"The network adapter is used by {other.Name} already.");
            }
        }

        return NetworkConstants.RangeProblem(MinMacAddress, MaxMacAddress, NetworkConstants.MacDigits) is { } range
            ? new SwitchProblem.MacAddresses($"{range} A MAC address has 12 hexadecimal digits.")
            : null;
    }

    /// <summary>What saving <paramref name="wanted"/> over these settings does to the network of the host.</summary>
    public NetworkDisruption? Disruption(SwitchSettings wanted)
    {
        ArgumentNullException.ThrowIfNull(wanted);
        const VirtualSwitchType external = VirtualSwitchType.External;

        var removed = Switches
            .Where(old => old.SwitchType == external && wanted.Switch(old.Id) is null)
            .Select(_ => (NetworkDisruption?)NetworkDisruption.Interrupts);
        var changed = wanted.Switches.Select(NetworkDisruption? (n) =>
        {
            var old = Switch(n.Id) is { SwitchType: external } o ? o : null;
            if (n.SwitchType != external)
            {
                return old is null ? null : NetworkDisruption.Interrupts;
            }

            if (old is not null && old.Adapter == n.Adapter && old.IsShared == n.IsShared)
            {
                static IEnumerable<(string, bool)> Traffic(VirtualSwitch s) => s.Extensions.Select(e => (e.Id, e.IsEnabled));
                var isChanged = !Traffic(old).SequenceEqual(Traffic(n)) || old.VlanId != n.VlanId;
                return isChanged ? NetworkDisruption.Interrupts : (NetworkDisruption?)null;
            }

            return n.IsShared ? NetworkDisruption.Interrupts : NetworkDisruption.Disconnects;
        });
        return removed.Concat(changed).Where(d => d is not null).Max();
    }

    public bool Equals(SwitchSettings? other) =>
        other is not null
        && MinMacAddress == other.MinMacAddress
        && MaxMacAddress == other.MaxMacAddress
        && Switches.SequenceEqual(other.Switches);

    public override int GetHashCode() => HashCode.Combine(MinMacAddress, MaxMacAddress, Switches.Count);
}

/// <summary>What the switches of a host can use.</summary>
public sealed record SwitchHost
{
    public string Name { get; init; } = "";

    public IReadOnlyList<PhysicalNetworkAdapter> Adapters { get; init; } = [];

    /// <summary>Windows clients have no single-root I/O virtualization.</summary>
    public bool SupportsSriov { get; init; }
}

/// <summary>A port of a Fibre Channel adapter of the host.</summary>
public sealed record FibreChannelHostPort
{
    /// <summary>Identifier of the virtual switch that Hyper-V makes for the port. The SANs are made of these.</summary>
    public string Switch { get; init; } = "";

    public string SwitchPath { get; init; } = "";

    public string NodeName { get; init; } = "";

    public string PortName { get; init; } = "";

    public bool IsPresent { get; init; }

    public bool IsSupported { get; init; }
}

/// <summary>A virtual Fibre Channel SAN: a pool of ports.</summary>
public sealed record VirtualSan
{
    /// <summary>The name of the SAN on the host, which identifies it. That of a SAN to create is only known by the editor.</summary>
    public string Id { get; set; } = "";

    /// <summary>Empty for a SAN to create.</summary>
    public string Path { get; set; } = "";

    public string Name { get; set; } = "";

    public string Notes { get; set; } = "";

    /// <summary><see cref="FibreChannelHostPort.Switch"/> of its ports.</summary>
    public List<string> Ports { get; set; } = [];

    /// <summary>A copy that shares nothing that can change with this one.</summary>
    public VirtualSan Copy() => this with { Ports = [.. Ports] };

    public bool Equals(VirtualSan? other) =>
        other is not null
        && Id == other.Id
        && Path == other.Path
        && Name == other.Name
        && Notes == other.Notes
        && Ports.SequenceEqual(other.Ports);

    public override int GetHashCode() => HashCode.Combine(Id, Path, Name, Notes, Ports.Count);
}

/// <summary>What <see cref="SanSettings.Problem"/> is about.</summary>
public abstract record SanProblem
{
    private SanProblem()
    {
    }

    /// <summary>What is wrong with a SAN.</summary>
    /// <param name="Id">The identifier of the SAN.</param>
    /// <param name="Text">What is wrong with it.</param>
    public sealed record San(string Id, string Text) : SanProblem;

    /// <summary>What is wrong with the World Wide Names.</summary>
    public sealed record WorldWideNames(string Text) : SanProblem;
}

/// <summary>The virtual Fibre Channel SANs of a host and the World Wide Names that it gives.</summary>
public sealed record SanSettings
{
    public List<VirtualSan> Sans { get; set; } = [];

    public string NodeName { get; set; } = "";

    public string MinPortName { get; set; } = "";

    public string MaxPortName { get; set; } = "";

    /// <summary>A copy that shares nothing that can change with this one.</summary>
    public SanSettings Copy() => this with { Sans = [.. Sans.Select(s => s.Copy())] };

    /// <summary>The SAN with an identifier; null without.</summary>
    public VirtualSan? San(string id) => Sans.FirstOrDefault(s => s.Id == id);

    /// <summary>Give a port to a SAN, or take it away.</summary>
    public void AssignPort(string san, string port, bool isAssigned)
    {
        if (San(san) is not { } found)
        {
            return;
        }

        found.Ports.RemoveAll(other => other == port);
        if (isAssigned)
        {
            found.Ports.Add(port);
        }
    }

    /// <summary>The SAN that has a port; null for none.</summary>
    public VirtualSan? Owner(string port) => Sans.FirstOrDefault(s => s.Ports.Contains(port));

    /// <summary>What Hyper-V would refuse; null when nothing.</summary>
    public SanProblem? Problem()
    {
        for (var index = 0; index < Sans.Count; index++)
        {
            var san = Sans[index];
            var name = san.Name.Trim();
            var isTaken = Sans.Take(index).Any(other => other.Name.Trim().Equals(name, StringComparison.OrdinalIgnoreCase));
            string? problem = null;
            if (name.Length == 0)
            {
                problem = "Enter the name of the virtual SAN.";
            }
            else if (name.EnumerateRunes().Count() > NetworkConstants.MaxSanName)
            {
                problem = "The name of a virtual SAN has 127 characters at most.";
            }
            else if (isTaken)
            {
                problem = "Another virtual SAN has this name.";
            }

            if (problem is not null)
            {
                return new SanProblem.San(san.Id, problem);
            }
        }

        var text = NetworkConstants.RangeProblem(MinPortName, MaxPortName, NetworkConstants.WorldWideNameDigits)
            ?? (NetworkConstants.IsAddress(NodeName, NetworkConstants.WorldWideNameDigits) ? null : "Correct the World Wide Node Name.");
        return text is null ? null : new SanProblem.WorldWideNames($"{text} A World Wide Name has 16 hexadecimal digits.");
    }

    public bool Equals(SanSettings? other) =>
        other is not null
        && NodeName == other.NodeName
        && MinPortName == other.MinPortName
        && MaxPortName == other.MaxPortName
        && Sans.SequenceEqual(other.Sans);

    public override int GetHashCode() => HashCode.Combine(NodeName, MinPortName, MaxPortName, Sans.Count);
}
