namespace Devolutions.IronWmi.SqlServer;

/// <summary>
/// A property of a protocol of an instance, of one of its IP addresses, or of a client protocol.
/// </summary>
public sealed record SqlProtocolProperty
{
    internal SqlProtocolProperty(WmiRow row, bool isClient)
    {
        Name = row.Required("PropertyName");
        PropertyType = row.RequiredNumber("PropertyType");

        // The types of the registry: DWORD in either order, and QWORD.
        Kind = (PropertyType, row.Number("PropertyValType")) switch
        {
            (0, _) => SqlPropertyKind.Flag,
            (_, 4 or 5 or 11) => SqlPropertyKind.Number,
            _ => SqlPropertyKind.Text,
        };
        Value = row.Value(Kind, "PropertyStrVal", "PropertyNumVal");
        ProtocolName = row.Required("ProtocolName");
        if (isClient)
        {
            Index = row.RequiredNumber("PropertyIdx");
        }
        else
        {
            InstanceName = row.Required("InstanceName");
            IPAddressName = row.Text("IPAddressName");
        }
    }

    public string Name { get; }

    public SqlPropertyKind Kind { get; }

    /// <summary>A <see cref="string"/>, a <see cref="bool"/> or a <see cref="uint"/>; null when the server gives none.</summary>
    public object? Value { get; }

    public string ProtocolName { get; }

    /// <summary>Null for a client protocol.</summary>
    public string? InstanceName { get; }

    /// <summary>Such as <c>IPAll</c>; empty for a property of the protocol itself.</summary>
    public string IPAddressName { get; } = "";

    /// <summary><c>PropertyType</c> of the class: 0 for a flag.</summary>
    internal uint PropertyType { get; }

    /// <summary>For a client protocol.</summary>
    internal uint Index { get; }
}

/// <summary>
/// An IP address of an instance (<c>ServerNetworkProtocolIPAddress</c>). <c>IPAll</c> stands for all of them, and counts when
/// <c>ListenOnAllIPs</c> is set.
/// </summary>
public sealed record SqlIPAddress
{
    internal SqlIPAddress(WmiRow row, IEnumerable<SqlProtocolProperty> properties)
    {
        Name = row.Required("IpAddressName");
        IsEnabled = row.GetValue<bool>("Enabled");
        Properties = [.. properties.Where(p => p.IPAddressName.Equals(Name, StringComparison.OrdinalIgnoreCase))];
    }

    public string Name { get; }

    /// <summary>Null for <c>IPAll</c>.</summary>
    public bool? IsEnabled { get; }

    public IReadOnlyList<SqlProtocolProperty> Properties { get; }

    /// <summary>The address itself; null for <c>IPAll</c>.</summary>
    public string? Address => Text("IpAddress");

    /// <summary>The ports, separated by commas; null without one.</summary>
    public string? TcpPort => Text("TcpPort");

    /// <summary>
    /// The ports that Windows chose, separated by commas; <c>0</c> when it chooses at the next start, null when it does not
    /// choose.
    /// </summary>
    public string? TcpDynamicPorts => Text("TcpDynamicPorts");

    /// <summary>The property of this name, or null.</summary>
    public SqlProtocolProperty? Property(string name) => Properties.Named(name);

    private string? Text(string name) => Property(name)?.Value is string { Length: > 0 } text ? text : null;
}

/// <summary>A network protocol of an instance (<c>ServerNetworkProtocol</c>).</summary>
public sealed record SqlServerProtocol
{
    /// <param name="row">The protocol.</param>
    /// <param name="addresses">The IP addresses of the instance.</param>
    /// <param name="properties">The properties of the instance.</param>
    internal SqlServerProtocol(WmiRow row, IEnumerable<WmiRow> addresses, IEnumerable<SqlProtocolProperty> properties)
    {
        Name = row.Required("ProtocolName");
        DisplayName = row.Text("ProtocolDisplayName");
        IsEnabled = row.Flag("Enabled");
        properties = [.. properties.Where(p => p.ProtocolName.Equals(Name, StringComparison.OrdinalIgnoreCase))];
        Properties = [.. properties.Where(p => p.IPAddressName.Length == 0)];
        IPAddresses = [.. addresses.Where(a => a.Is("ProtocolName", Name)).Select(a => new SqlIPAddress(a, properties))];
    }

    /// <summary><c>Tcp</c>, <c>Np</c> (named pipes) or <c>Sm</c> (shared memory).</summary>
    public string Name { get; }

    public string DisplayName { get; }

    public bool IsEnabled { get; }

    /// <summary>Without those of the IP addresses.</summary>
    public IReadOnlyList<SqlProtocolProperty> Properties { get; }

    /// <summary>Those of TCP: <c>IP1</c> and so on, then <c>IPAll</c>.</summary>
    public IReadOnlyList<SqlIPAddress> IPAddresses { get; }

    /// <summary>
    /// The property of this name, such as <c>ListenOnAllIPs</c>, <c>KeepAlive</c> or <c>PipeName</c>, or null.
    /// </summary>
    public SqlProtocolProperty? Property(string name) => Properties.Named(name);

    /// <summary>The IP address of this name, such as <c>IPAll</c>, or null.</summary>
    public SqlIPAddress? IPAddress(string name) =>
        IPAddresses.FirstOrDefault(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
}

/// <summary>An instance of the database engine, with its network protocols.</summary>
public sealed record SqlServerInstance
{
    internal SqlServerInstance(
        WmiRow row, IEnumerable<WmiRow> protocols, IEnumerable<WmiRow> addresses, IEnumerable<SqlProtocolProperty> properties)
    {
        Name = row.Required("InstanceName");
        properties = [.. properties.Where(p => Name.Equals(p.InstanceName, StringComparison.OrdinalIgnoreCase))];
        addresses = [.. addresses.Where(a => a.Is("InstanceName", Name))];
        Protocols =
        [
            .. protocols
                .Where(p => p.Is("InstanceName", Name))
                .Select(p => new SqlServerProtocol(p, addresses, properties)),
        ];
    }

    /// <summary><c>MSSQLSERVER</c> for the default instance.</summary>
    public string Name { get; }

    public IReadOnlyList<SqlServerProtocol> Protocols { get; }

    /// <summary>
    /// The protocol of this name, or null: <c>Tcp</c>, <c>Np</c> (named pipes) or <c>Sm</c> (shared memory).
    /// </summary>
    public SqlServerProtocol? Protocol(string name) =>
        Protocols.FirstOrDefault(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
}

/// <summary>A network protocol of the clients on the server (<c>ClientNetworkProtocol</c>).</summary>
public sealed record SqlClientProtocol
{
    internal SqlClientProtocol(WmiRow row, IEnumerable<SqlProtocolProperty> properties)
    {
        Name = row.Required("ProtocolName");
        DisplayName = row.Text("ProtocolDisplayName");
        Library = row.Text("ProtocolDLL");
        Order = row.Number("ProtocolOrder");
        Properties = [.. properties.Where(p => p.ProtocolName.Equals(Name, StringComparison.OrdinalIgnoreCase))];
    }

    public string Name { get; }

    public string DisplayName { get; }

    /// <summary>The library that has the protocol.</summary>
    public string Library { get; }

    /// <summary>The place in which clients try it, from 1; 0 when it is disabled.</summary>
    public uint Order { get; }

    public bool IsEnabled => Order > 0;

    public IReadOnlyList<SqlProtocolProperty> Properties { get; }

    /// <summary>The property of this name, or null.</summary>
    public SqlProtocolProperty? Property(string name) => Properties.Named(name);
}
