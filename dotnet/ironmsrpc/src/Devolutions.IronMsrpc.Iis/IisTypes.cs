namespace Devolutions.IronMsrpc.Iis;

/// <summary>The state of an application pool or a site.</summary>
public enum IisState
{
    /// <summary>The server does not know, as when its services are stopped.</summary>
    Unknown,
    Starting,
    Started,
    Stopping,
    Stopped,
}

/// <summary>What the processes of an application pool run as.</summary>
public enum PoolIdentityType
{
    /// <summary>A kind of identity that this library does not know.</summary>
    Other,
    LocalSystem,
    LocalService,
    NetworkService,

    /// <summary>The account of <see cref="ApplicationPool.UserName"/>.</summary>
    SpecificUser,

    /// <summary>The virtual account <c>IIS AppPool\pool</c>.</summary>
    ApplicationPoolIdentity,
}

public sealed record ApplicationPool
{
    public required string Name { get; init; }

    public IisState State { get; init; }

    public bool AutoStart { get; init; }

    /// <summary><c>Integrated</c> or <c>Classic</c>.</summary>
    public string PipelineMode { get; init; } = "";

    /// <summary><c>v4.0</c>, or empty without managed code.</summary>
    public string RuntimeVersion { get; init; } = "";

    public PoolIdentityType IdentityType { get; init; }

    /// <summary>The account of a <see cref="PoolIdentityType.SpecificUser"/>, or null.</summary>
    public string? UserName { get; init; }
}

/// <summary>A binding of a site, such as <c>http</c> and <c>*:80:</c>.</summary>
public sealed record SiteBinding(string Protocol, string Information);

public sealed record Site
{
    public required string Name { get; init; }

    public long Id { get; init; }

    public IisState State { get; init; }

    public bool AutoStart { get; init; }

    public IReadOnlyList<SiteBinding> Bindings { get; init; } = [];
}

public sealed record VirtualDirectory
{
    public required string Site { get; init; }

    /// <summary>The path of the application in the site, such as <c>/</c>.</summary>
    public required string Application { get; init; }

    /// <summary>The application pool of the application.</summary>
    public string ApplicationPool { get; init; } = "";

    /// <summary>The path of the directory in the application, such as <c>/</c>.</summary>
    public required string Path { get; init; }

    public string PhysicalPath { get; init; } = "";

    /// <summary>The account that reads the physical path, or empty.</summary>
    public string UserName { get; init; } = "";
}

/// <summary>Where the configuration of a server holds a user name and its password.</summary>
public abstract record IdentityPlace
{
    private protected IdentityPlace()
    {
    }

    public sealed record Pool(string Name) : IdentityPlace;

    /// <summary>What the application pools have that do not set it themselves.</summary>
    public sealed record PoolDefaults : IdentityPlace;

    /// <summary>A virtual directory, by its site, the path of its application and its own path.</summary>
    public sealed record Directory(string Site, string Application, string Path) : IdentityPlace;

    /// <summary>What the virtual directories have that do not set it themselves.</summary>
    public sealed record DirectoryDefaults : IdentityPlace;
}

/// <summary>An account that the configuration uses.</summary>
/// <param name="Place">Where.</param>
/// <param name="UserName">
/// As it is written there: <c>DOMAIN\user</c>, <c>user@domain</c>, <c>.\user</c> or <c>user</c>.
/// </param>
public sealed record IdentityUse(IdentityPlace Place, string UserName);
