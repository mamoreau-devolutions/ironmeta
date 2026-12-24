using System.Net.Security;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>Gets a token for a Microsoft Entra ID login.</summary>
public delegate ValueTask<EntraToken> EntraTokenProvider(EntraTokenRequest request, CancellationToken cancellationToken);

/// <summary>What an application supplies to connections, besides their settings.</summary>
public sealed record ClientOptions
{
    /// <summary>
    /// Opens the connections, to go through a tunnel or Devolutions Gateway. Without one: TCP, and named pipes. It gets the
    /// host and the port to reach; the certificate and the service principal name are still checked against the server's
    /// name.
    /// </summary>
    public IStreamConnector? StreamConnector { get; init; }

    /// <summary>
    /// Decides on the certificate of the server, with what was found wrong with it. It is not asked about certificates that
    /// need no decision: valid, pinned, or trusted by the settings. It may take its time, for instance to ask the user: the
    /// connect timeout stops meanwhile.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidation { get; init; }

    /// <summary>
    /// Gets tokens for logins with Microsoft Entra ID. One request at a time is made for an identity, so that a pool that
    /// fills up prompts once. The connect timeout stops meanwhile.
    /// </summary>
    public EntraTokenProvider? TokenProvider { get; init; }

    /// <summary>Creates the security contexts of Windows logins with given credentials.</summary>
    public ISecurityContextFactory SecurityContextFactory { get; init; } = SspiSecurityContextFactory.Instance;

    /// <summary>
    /// Makes the tokens of all Windows logins instead of <see cref="SecurityContextFactory"/>, that of the current user too.
    /// It gets no channel binding, and finds the KDC itself.
    /// </summary>
    public SspiContextProvider? SspiContextProvider { get; init; }

    /// <summary>
    /// The key stores of Always Encrypted, for connections with <c>Column Encryption Setting=Enabled</c>. Without them: the
    /// certificate store of Windows.
    /// </summary>
    public ColumnEncryption? ColumnEncryption { get; init; }

    /// <summary>
    /// How long the server has to acknowledge that a command was cancelled, or timed out, before the connection closes.
    /// </summary>
    public TimeSpan CancelTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>The most of a response that is held at once, which a row or a value has to fit in: an array holds no more.</summary>
    internal int MaxTokenLength { get; init; } = Array.MaxLength;
}
