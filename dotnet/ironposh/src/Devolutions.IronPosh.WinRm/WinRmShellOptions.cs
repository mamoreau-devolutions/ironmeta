using Devolutions.IronWmi.WinRm;

namespace Devolutions.IronPosh.WinRm;

/// <summary>How a <see cref="WinRmShellTransport"/> opens its session.</summary>
public sealed record WinRmShellOptions
{
    /// <summary>The configuration that servers have for Windows PowerShell, and the default one.</summary>
    public const string DefaultConfigurationName = "Microsoft.PowerShell";

    /// <summary>
    /// The server, the account and the connections. <see cref="WinRmOptions.MaxConnections"/> is one unless it is set,
    /// which works, but slowly: while the client waits for output it cannot send, for up to a second. Three or more also
    /// let it notice at once when the server ends the session. Give it one more for each pipeline that runs at the same
    /// time.
    /// </summary>
    /// <remarks>
    /// <see cref="WinRmOptions.Backend"/> chooses the security library of all of them, also of those that take the place of a lost
    /// one: the portable one, or that of Windows.
    /// </remarks>
    public required WinRmOptions Connection { get; init; }

    /// <summary>The session configuration: its name, such as <c>PowerShell.7</c>, or its whole URI.</summary>
    public string ConfigurationName { get; init; } = DefaultConfigurationName;

    /// <summary>The name of the session, which administrators see on the server.</summary>
    public string Name { get; init; } = "IronPosh";

    /// <summary>The largest message, in bytes. WinRM servers take 500 KB unless configured otherwise.</summary>
    public int MaxEnvelopeSize { get; init; } = 512_000;

    /// <summary>Does not load the profile of the user on the server.</summary>
    public bool NoProfile { get; init; }

    /// <summary>
    /// The culture that scripts run with, for their messages, numbers and dates, whatever that of the server is; such as
    /// <c>en-US</c> or <c>fr-CA</c>.
    /// </summary>
    public string Locale { get; init; } = "en-US";

    /// <summary>
    /// The time after which the server ends a session whose client is gone; null for its default, two hours.
    /// </summary>
    public TimeSpan? IdleTimeout { get; init; }

    /// <summary>The time the server has to create the session.</summary>
    public TimeSpan OpenTimeout { get; init; } = TimeSpan.FromMinutes(3);

    /// <summary>The time the server has for any other request. A pipeline may run for as long as it wants.</summary>
    public TimeSpan OperationTimeout { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// Goes on when a connection is lost with a request on it: the client asks for the answer over another connection, for up to
    /// three minutes, and nothing runs twice. Otherwise the session ends then. <see cref="WinRmOptions.RobustConnections"/> of
    /// <see cref="Connection"/> does the same.
    /// </summary>
    /// <remarks>
    /// The server must keep its answers for that, as Windows does since 2012. It keeps none for the requests that open the
    /// session, stop a pipeline or close the session: when the connection is lost during one of those, it fails, with an exception
    /// that says what may have become of it. It is not sent again.
    /// </remarks>
    public bool RobustConnections { get; init; }

    internal string ResourceUri => ConfigurationName.Contains("://", StringComparison.Ordinal)
        ? ConfigurationName
        : $"{Shell.PowerShellNamespace}/{ConfigurationName}";

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(Connection);
        ArgumentException.ThrowIfNullOrWhiteSpace(ConfigurationName);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxEnvelopeSize, 8 * 1024);
        ArgumentOutOfRangeException.ThrowIfLessThan(OpenTimeout, TimeSpan.FromSeconds(1));
        ArgumentOutOfRangeException.ThrowIfLessThan(OperationTimeout, TimeSpan.FromSeconds(1));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(OpenTimeout, TimeSpan.FromDays(1));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(OperationTimeout, TimeSpan.FromDays(1));
        if (IdleTimeout is { } idle)
        {
            ArgumentOutOfRangeException.ThrowIfLessThan(idle, TimeSpan.FromMinutes(1), nameof(IdleTimeout));
            ArgumentOutOfRangeException.ThrowIfGreaterThan(idle, TimeSpan.FromDays(24), nameof(IdleTimeout));
        }
    }
}
