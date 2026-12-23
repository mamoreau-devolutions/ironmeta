using Devolutions.IronLdap.Connector;

namespace Devolutions.IronLdap;

/// <summary>
/// The connection is closed. The message says why, with the server's Notice of Disconnection if it sent one.
/// </summary>
public sealed class LdapConnectionClosedException : IOException
{
    public LdapConnectionClosedException(string reason, Exception? innerException = null)
        : base($"the LDAP connection is closed: {reason}", innerException)
    {
    }

    /// <summary>The same error, for another request that it ends.</summary>
    internal LdapConnectionClosedException(LdapConnectionClosedException error)
        : base(error.Message, error.InnerException)
    {
    }
}

/// <summary>
/// The results are more than <see cref="LdapClientOptions.MaxResults"/> or <see cref="LdapClientOptions.MaxResultBytes"/>:
/// the call gave the search up, and what it had gathered is lost.
/// </summary>
public sealed class LdapLimitExceededException(string message) : Exception(message);

/// <summary>A search ended with a result other than success, with what it found before.</summary>
public sealed class LdapSearchException : LdapResultException
{
    public LdapSearchException(LdapSearchResults results)
        : base("search", (results ?? throw new ArgumentNullException(nameof(results))).Result)
    {
        Results = results;
        Controls = results.Controls;
    }

    /// <summary>
    /// The results received: complete up to the size limit for <c>sizeLimitExceeded</c>, for example. For a paged
    /// search, those of every page.
    /// </summary>
    public LdapSearchResults Results { get; }
}
