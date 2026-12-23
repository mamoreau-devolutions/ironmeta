using System.Net;

namespace Devolutions.IronMsrpc.Interfaces.DnsServer;

/// <summary>Where the server keeps a zone: a file, or a partition of the directory.</summary>
public abstract record ZoneStorage
{
    private ZoneStorage()
    {
    }

    /// <summary>
    /// A file in the folder of the server, by its name without a path; null for the name of the zone and <c>.dns</c>.
    /// </summary>
    public sealed record File(DnsText? Name = null) : ZoneStorage;

    /// <summary>All DNS servers of the domain.</summary>
    public sealed record DomainPartition : ZoneStorage;

    /// <summary>All DNS servers of the forest.</summary>
    public sealed record ForestPartition : ZoneStorage;

    /// <summary>All domain controllers of the domain, as Windows 2000 does.</summary>
    public sealed record LegacyPartition : ZoneStorage;

    /// <summary>An application partition, by its DNS name.</summary>
    public sealed record NamedPartition(DnsText Name) : ZoneStorage;
}

/// <summary>A zone to create, with <see cref="DnsClient.CreateZoneAsync"/>.</summary>
public sealed record NewZone
{
    private NewZone(DnsText name, DnsZoneType type, IEnumerable<IPAddress>? masters, ZoneStorage storage)
    {
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(storage);
        (Name, Type, Storage) = (name, type, storage);
        Masters = masters is null ? null : [.. masters];
    }

    public DnsText Name { get; }

    public DnsZoneType Type { get; }

    /// <summary>The servers that a secondary or stub zone comes from; null for a primary zone.</summary>
    public DnsList<IPAddress>? Masters { get; }

    public ZoneStorage Storage { get; }

    /// <summary>Secure updates need a zone in the directory.</summary>
    public DnsDynamicUpdate DynamicUpdate { get; init; }

    /// <summary>The server may delete records that are no longer refreshed.</summary>
    public bool Aging { get; init; }

    /// <summary>Take the zone from a file that is there already, rather than make a new one.</summary>
    public bool LoadExisting { get; init; }

    /// <summary>The mailbox in the SOA record; null for <c>hostmaster</c> in the zone.</summary>
    public DnsText? Administrator { get; init; }

    /// <summary>A primary zone, without dynamic updates or aging unless they are set.</summary>
    public static NewZone Primary(DnsText name, ZoneStorage storage) => new(name, DnsZoneType.Primary, null, storage);

    /// <summary>A copy that these servers transfer. Windows keeps secondary zones in files only.</summary>
    public static NewZone Secondary(DnsText name, IEnumerable<IPAddress> masters, ZoneStorage storage)
    {
        ArgumentNullException.ThrowIfNull(masters);
        return new(name, DnsZoneType.Secondary, masters, storage);
    }

    /// <summary>The name servers of a zone, from these servers.</summary>
    public static NewZone Stub(DnsText name, IEnumerable<IPAddress> masters, ZoneStorage storage)
    {
        ArgumentNullException.ThrowIfNull(masters);
        return new(name, DnsZoneType.Stub, masters, storage);
    }

    /// <summary>The structure for the call.</summary>
    public DnsZoneCreateInfo ToCreateInfo()
    {
        var info = new DnsZoneCreateInfo
        {
            Name = Name,
            Type = Type,
            DynamicUpdate = DynamicUpdate,
            Aging = Aging,
            LoadExisting = LoadExisting,
            Administrator = Administrator,
            Masters = Masters is null ? null : new DnsAddressArray(Masters),
            IsDsIntegrated = Storage is not ZoneStorage.File,
        };
        switch (Storage)
        {
            case ZoneStorage.File file:
                info.DataFile = file.Name ?? DefaultFile();
                break;
            case ZoneStorage.DomainPartition:
                info.PartitionFlags = DnsPartitionFlags.DomainDefault;
                break;
            case ZoneStorage.ForestPartition:
                info.PartitionFlags = DnsPartitionFlags.ForestDefault;
                break;
            case ZoneStorage.LegacyPartition:
                info.PartitionFlags = DnsPartitionFlags.Legacy;
                break;
            case ZoneStorage.NamedPartition named:
                info.Partition = named.Name;
                break;
        }

        return info;
    }

    private DnsText DefaultFile()
    {
        var name = Name.Span is [.. var rest, (byte)'.'] ? rest : Name.Span;
        return new DnsText([.. name, .. ".dns"u8]);
    }
}
