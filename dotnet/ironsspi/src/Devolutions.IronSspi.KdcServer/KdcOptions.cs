namespace Devolutions.IronSspi.KdcServer;

/// <summary>A user that a <see cref="KeyDistributionCenter"/> knows.</summary>
public sealed class KdcUser
{
    /// <summary>The name with its realm, such as <c>alice@example.com</c>. Its case does not matter.</summary>
    public required string UserPrincipalName { get; init; }

    public required string Password { get; init; }

    /// <summary>
    /// What the key of the password is derived with, which the client is told: usually the realm and the name.
    /// </summary>
    public required string Salt { get; init; }
}

/// <summary>What a <see cref="KeyDistributionCenter"/> knows, and what it gives tickets for.</summary>
public sealed class KdcOptions
{
    /// <summary>The realm of the users and of the services. There are no referrals to others.</summary>
    public required string Realm { get; init; }

    public IReadOnlyList<KdcUser> Users { get; init; } = [];

    /// <summary>
    /// The service principal names that clients get tickets for, such as <c>TERMSRV/host.example.com</c> or
    /// <c>MSSQLSvc/host.example.com:1433</c>. Their case does not matter, but a port does.
    /// </summary>
    public IReadOnlyList<string> Services { get; init; } = [];

    /// <summary>
    /// The key of the KDC's own tickets, of <see cref="KeyDistributionCenter.KeyLength"/> random bytes. KDCs with the
    /// same one take each other's.
    /// </summary>
    public required ReadOnlyMemory<byte> TicketGrantingKey { get; init; }

    /// <summary>
    /// The AES-256 key of all the services: random bytes, or <see cref="KeyDistributionCenter.DeriveKey"/> for a server
    /// that has a password. Empty when all of them use user-to-user authentication.
    /// </summary>
    public ReadOnlyMemory<byte> ServiceKey { get; init; }

    /// <summary>
    /// The name of the user that the services run as, for user-to-user authentication: one of <see cref="Users"/>, or
    /// of a KDC with the same <see cref="TicketGrantingKey"/>. Null to refuse it.
    /// </summary>
    public string? ServiceUser { get; init; }

    /// <summary>How far the clocks of the clients may be off: at most a day.</summary>
    public TimeSpan MaxClockSkew { get; init; } = TimeSpan.FromMinutes(5);

    public TimeProvider Clock { get; init; } = TimeProvider.System;
}
