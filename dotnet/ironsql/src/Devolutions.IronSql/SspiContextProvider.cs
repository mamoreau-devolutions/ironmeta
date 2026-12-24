using System.Buffers;

namespace Devolutions.IronSql;

/// <summary>
/// Makes the tokens of Windows logins, as the class of SqlClient with this name: a provider written for that one works here
/// once its <c>using</c> names this library. New code does better with <see cref="ClientOptions.SecurityContextFactory"/>,
/// which also has the KDC and the channel binding.
/// </summary>
public abstract class SspiContextProvider
{
    /// <summary>Makes the next token of a login.</summary>
    /// <param name="incomingBlob">The token of the server, empty at first.</param>
    /// <param name="outgoingBlobWriter">Where the token for the server goes, if there is one.</param>
    /// <param name="authParams">What the login is for: the same object for all the steps of one.</param>
    /// <returns>
    /// False when there is no context for <see cref="SspiAuthenticationParameters.Resource"/>: the server may have another
    /// name.
    /// </returns>
    protected abstract bool GenerateContext(
        ReadOnlySpan<byte> incomingBlob,
        IBufferWriter<byte> outgoingBlobWriter,
        SspiAuthenticationParameters authParams);

    internal bool Generate(byte[] token, IBufferWriter<byte> writer, SspiAuthenticationParameters parameters) =>
        GenerateContext(token, writer, parameters);
}

/// <summary>What a Windows login is for.</summary>
public sealed class SspiAuthenticationParameters(string serverName, string resource)
{
    /// <summary>The service principal name of the server.</summary>
    public string Resource { get; } = resource;

    public string ServerName { get; } = serverName;

    /// <summary>The account, with its domain if that was given apart; null for the current user.</summary>
    public string? UserId { get; set; }

    public string? DatabaseName { get; set; }

    public string? Password { get; set; }
}
