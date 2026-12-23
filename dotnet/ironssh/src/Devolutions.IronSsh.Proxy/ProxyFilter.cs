using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Proxy;

/// <summary>Where and how the proxy logs in for a client that it accepted.</summary>
/// <param name="Stream">The connection to the server, which the proxy disposes of.</param>
/// <param name="Config">
/// The login, whose credentials need not be those of the client. <see cref="ClientConfig.AskUser"/> and
/// <see cref="HostKeyPolicy.Ask"/> have no one to ask: they refuse.
/// </param>
public sealed record ProxyUpstream(Stream Stream, ClientConfig Config)
{
    /// <summary>An agent whose keys are tried too, before those of the credentials.</summary>
    public ISshAgent? Agent { get; init; }

    /// <summary>
    /// Creates the client side of a Kerberos exchange with the server, for <c>gssapi-with-mic</c>, such as
    /// <c>SshKerberosOptions.CreateContext</c> of the client. It is called during the login to the server, which may be on a
    /// thread without the impersonation of the caller: for the current Windows user, capture it first (<c>CapturedUser</c>).
    /// </summary>
    public Func<ISecurityContext>? Kerberos { get; init; }
}

/// <summary>Which way data goes.</summary>
public enum ProxyDirection
{
    ToServer,
    ToClient,
}

/// <summary>
/// What a proxy lets through, and what it is told of: one for each connection. The channels are those of the client's side, and
/// keep their number for as long as they are open. Only <see cref="AuthenticateAsync"/> has to be implemented: by default,
/// everything goes through.
/// </summary>
/// <remarks>The proxy makes one call at a time. An exception ends the connection.</remarks>
public abstract class ProxyFilter
{
    /// <summary>
    /// Judges a login of the client: a password, the answers to the prompts, or a key or a Kerberos principal that was
    /// verified. Accepting it gives the server to log in to, before the client is answered; null refuses it, and the client may
    /// try again.
    /// </summary>
    /// <remarks>
    /// With <see cref="AuthAttempt.GssapiWithMic"/>, any user of the realm, and of those it trusts, gets this far: compare the
    /// whole <c>user@REALM</c>, or a namesake in another realm gets the credentials of the server.
    /// </remarks>
    public abstract ValueTask<ProxyUpstream?> AuthenticateAsync(
        string userName, AuthAttempt attempt, CancellationToken cancellationToken);

    /// <summary>
    /// The login to the server failed. The client only learns that its login is refused, and may try again.
    /// </summary>
    public virtual void OnUpstreamLoginFailed(string reason)
    {
    }

    /// <summary>The login to the server succeeded, and the client is about to learn that its own did.</summary>
    /// <param name="isDelegated">
    /// Whether the server got what it needs to act as the user of <see cref="ProxyUpstream.Kerberos"/>, if that asked for it.
    /// </param>
    public virtual void OnUpstreamLoggedIn(bool isDelegated)
    {
    }

    /// <summary>Whether to let a channel open, from the client or from the server.</summary>
    public virtual bool AllowChannel(ChannelType type) => true;

    /// <summary>
    /// A channel that was let through opens. <see cref="OnChannelClosed"/> always follows, in the end. The client may still
    /// refuse one of the server.
    /// </summary>
    public virtual void OnChannelOpened(ChannelId channel, ChannelType type)
    {
    }

    /// <summary>Whether to pass on a request of the client on a channel, such as a command to run.</summary>
    public virtual bool AllowChannelRequest(ChannelId channel, ChannelRequestKind request) => true;

    /// <summary>Whether to pass on a request of the client for the connection, such as a port to forward.</summary>
    public virtual bool AllowGlobalRequest(GlobalRequestKind request) => true;

    /// <summary>Data that goes through.</summary>
    /// <param name="channel">The channel.</param>
    /// <param name="direction">Which way it goes.</param>
    /// <param name="isStandardError">Whether the server wrote it to its standard error.</param>
    /// <param name="data">The data, valid during the call only.</param>
    public virtual void OnData(ChannelId channel, ProxyDirection direction, bool isStandardError, ReadOnlySpan<byte> data)
    {
    }

    /// <summary>
    /// How a program ended: a <see cref="ChannelRequestKind.ExitStatus"/> or a <see cref="ChannelRequestKind.ExitSignal"/>.
    /// </summary>
    public virtual void OnChannelExit(ChannelId channel, ChannelRequestKind exit)
    {
    }

    /// <summary>
    /// Whether to pass on an SFTP request. The proxy answers one that is refused itself, with
    /// <see cref="SftpStatus.PermissionDenied"/>. The <c>sftp</c> subsystem is refused after other data on its channel, which
    /// this did not see.
    /// </summary>
    public virtual bool AllowSftpRequest(ChannelId channel, uint id, SftpRequest request) => true;

    /// <summary>An SFTP answer of the server.</summary>
    public virtual void OnSftpResponse(ChannelId channel, uint id, SftpResponse response)
    {
    }

    /// <summary>
    /// A channel is closed on both sides, or the connection ended. Called once for each <see cref="OnChannelOpened"/>.
    /// </summary>
    public virtual void OnChannelClosed(ChannelId channel)
    {
    }

    /// <summary>
    /// A <see cref="PolicyFilter"/> in front of this filter refused something, such as <c>exec rm -rf /</c>: this filter was not
    /// asked.
    /// </summary>
    public virtual void OnPolicyRefused(string what)
    {
    }
}
