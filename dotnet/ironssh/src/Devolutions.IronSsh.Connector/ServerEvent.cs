using System.Text;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>A login that the application decides on, in proxy mode. Printing it shows no password and no answer.</summary>
public abstract record AuthAttempt
{
    private AuthAttempt()
    {
    }

    /// <summary>The name of the method.</summary>
    public abstract string Method { get; }

    public sealed record Password(string Value) : AuthAttempt
    {
        public override string Method => AuthMethod.PasswordName;

        protected override bool PrintMembers(StringBuilder builder) => false;
    }

    /// <summary>A public key whose signature verified: the application judges the key itself.</summary>
    public sealed record PublicKey(string Algorithm, byte[] Key) : AuthAttempt
    {
        public override string Method => AuthMethod.PublicKeyName;
    }

    /// <summary>The answers to the prompts of <see cref="ServerConfig.KeyboardInteractive"/>, in order.</summary>
    public sealed record KeyboardInteractive(IReadOnlyList<string> Answers) : AuthAttempt
    {
        public override string Method => AuthMethod.KeyboardInteractiveName;

        protected override bool PrintMembers(StringBuilder builder) => false;
    }

    /// <summary>
    /// <c>gssapi-with-mic</c>, with the Kerberos principal whose ticket and signature verified (<c>user@REALM</c>).
    /// </summary>
    /// <remarks>
    /// It is not the user name of the login, which the client chooses. Compare all of it, with the realm: the KDC also gives
    /// tickets to the users of the realms it trusts, where someone else may have the same name.
    /// </remarks>
    public sealed record GssapiWithMic(string Principal) : AuthAttempt
    {
        public override string Method => AuthMethod.GssapiWithMicName;
    }
}

/// <summary>Something that happened on a server connection.</summary>
public abstract record ServerEvent
{
    private ServerEvent()
    {
    }

    /// <summary>A key exchange finished.</summary>
    public sealed record KeyExchangeDone : ServerEvent;

    /// <summary>
    /// <c>gssapi-with-mic</c>: run a step of the server's Kerberos context with this token of the client, and answer with
    /// <see cref="ServerConnector.GssapiStep"/> or <see cref="ServerConnector.GssapiFailed"/>. Nothing more is read until
    /// then.
    /// </summary>
    /// <param name="Token">The client's token.</param>
    /// <param name="IsFirst">Whether a new login attempt begins, which needs a new context.</param>
    public sealed record GssapiStep(byte[] Token, bool IsFirst) : ServerEvent;

    /// <summary>
    /// <c>gssapi-with-mic</c>: check this signature with the context. Answer with
    /// <see cref="ServerConnector.GssapiVerified"/> or <see cref="ServerConnector.GssapiFailed"/>.
    /// </summary>
    public sealed record GssapiMic(byte[] Data, byte[] Mic) : ServerEvent;

    /// <summary>
    /// Proxy mode: answer with <see cref="ServerConnector.AcceptAuth"/> or <see cref="ServerConnector.RejectAuth"/>.
    /// </summary>
    public sealed record AuthRequest(string UserName, AuthAttempt Attempt) : ServerEvent;

    public sealed record Authenticated(string UserName, string Method) : ServerEvent;

    /// <summary>
    /// Proxy mode: answer with <see cref="ServerConnector.AcceptChannel"/> or <see cref="ServerConnector.RejectChannel"/>.
    /// </summary>
    public sealed record ChannelOpenRequest(ChannelId Channel, ChannelType Type) : ServerEvent;

    /// <summary>The client opened a channel, already accepted: a session, or one to a configured target.</summary>
    public sealed record ChannelOpened(ChannelId Channel, ChannelType Type) : ServerEvent;

    /// <summary>
    /// A request on a channel. In proxy mode, answer those that want it with <see cref="ServerConnector.ReplyToRequest"/>,
    /// in order; otherwise it is already accepted, and answered.
    /// </summary>
    public sealed record ChannelRequest(ChannelId Channel, ChannelRequestKind Request, bool WantReply) : ServerEvent;

    /// <summary>
    /// A global request. In proxy mode, answer those that want it with <see cref="ServerConnector.ReplyToGlobalRequest"/>,
    /// in order; otherwise it is a forwarding already accepted, with the bound port, or one that ended.
    /// </summary>
    public sealed record GlobalRequest(GlobalRequestKind Request, bool WantReply) : ServerEvent;

    /// <summary>The client accepted a channel that this side opened.</summary>
    public sealed record ChannelConfirmed(ChannelId Channel) : ServerEvent;

    /// <summary>The client refused a channel that this side opened.</summary>
    public sealed record ChannelRefused(ChannelId Channel) : ServerEvent;

    /// <summary>
    /// The client's answer to a <see cref="ServerConnector.SendChannelRequest"/> that wanted one, in their order.
    /// </summary>
    public sealed record ChannelRequestResult(ChannelId Channel, bool Success) : ServerEvent;

    public sealed record ChannelData(ChannelId Channel, ReadOnlyMemory<byte> Data) : ServerEvent;

    public sealed record ChannelExtendedData(ChannelId Channel, uint DataType, ReadOnlyMemory<byte> Data) : ServerEvent;

    public sealed record ChannelEof(ChannelId Channel) : ServerEvent;

    /// <summary>Both sides closed the channel.</summary>
    public sealed record ChannelClosed(ChannelId Channel) : ServerEvent;
}
