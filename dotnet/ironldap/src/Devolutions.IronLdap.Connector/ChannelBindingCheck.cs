namespace Devolutions.IronLdap.Connector;

/// <summary>
/// What a server, or a proxy that ends the binds, does with the channel binding of a client on TLS
/// (<c>LdapEnforceChannelBinding</c>).
/// </summary>
public enum ChannelBindingCheck
{
    /// <summary>Nothing.</summary>
    Never,

    /// <summary>Refuses a wrong one.</summary>
    WhenSupported,

    /// <summary>Also refuses a bind without one.</summary>
    Always,
}
