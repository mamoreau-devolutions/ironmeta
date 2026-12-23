using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>A channel, by the number this side gave it. Numbers are not reused.</summary>
public readonly record struct ChannelId(uint Number)
{
    public override string ToString() => $"channel {Number}";
}

/// <summary>Something that happened on a client connection.</summary>
public abstract record ClientEvent
{
    private ClientEvent()
    {
    }

    /// <summary>
    /// With <see cref="HostKeyPolicy.Ask"/>: the server proved that it holds this key. Nothing goes on until
    /// <see cref="ClientConnector.AcceptHostKey"/>, or <see cref="ClientConnector.RejectHostKey"/>.
    /// </summary>
    public sealed record HostKeyReceived(HostKey Key, KnownHostStatus Status) : ClientEvent;

    /// <summary>A key exchange finished. The first one comes before the authentication.</summary>
    public sealed record KeyExchangeDone : ClientEvent;

    /// <summary>
    /// A message to show the user before the authentication. Those past a million characters in all are dropped.
    /// </summary>
    public sealed record Banner(string Text) : ClientEvent;

    /// <summary>
    /// With <see cref="ClientConfig.AskUser"/>: the password is missing, or was refused. Answer with
    /// <see cref="ClientConnector.ProvidePassword"/>.
    /// </summary>
    /// <param name="Attempt">1 the first time.</param>
    public sealed record PasswordRequest(int Attempt) : ClientEvent;

    /// <summary>
    /// With <see cref="ClientConfig.AskUser"/>: the prompts of <c>keyboard-interactive</c>, possibly none. Answer with
    /// <see cref="ClientConnector.AnswerPrompts"/>.
    /// </summary>
    public sealed record PromptRequest(string Name, string Instruction, IReadOnlyList<Prompt> Prompts) : ClientEvent;

    /// <summary>
    /// <c>gssapi-with-mic</c> needs the next token of the client's Kerberos context: run a step with
    /// <paramref name="ServerToken"/> (empty the first time), and answer with <see cref="ClientConnector.GssapiStep"/> or
    /// <see cref="ClientConnector.GssapiFailed"/>.
    /// </summary>
    public sealed record GssapiStep(byte[] ServerToken) : ClientEvent;

    /// <summary>
    /// <c>publickey</c> with one of <see cref="ClientCredentials.ExternalKeys"/> needs a signature. Answer with
    /// <see cref="ClientConnector.ProvideSignature"/>, or <see cref="ClientConnector.SignatureFailed"/> to skip the key.
    /// </summary>
    /// <param name="PublicKey">The key; for a certificate, sign with the key it certifies.</param>
    /// <param name="Algorithm">Such as <c>ssh-ed25519</c> or <c>rsa-sha2-512</c>.</param>
    /// <param name="Data">What to sign.</param>
    public sealed record SignRequest(byte[] PublicKey, string Algorithm, byte[] Data) : ClientEvent;

    /// <summary>The user is authenticated: channels can be opened.</summary>
    public sealed record Authenticated : ClientEvent;

    /// <summary>
    /// With <see cref="ClientConfig.UpdateHostKeys"/>: the blobs of every host key the server holds, each proven. Record
    /// them in place of the ones known for the server, so that a new key is trusted before the old one goes.
    /// </summary>
    public sealed record HostKeys(IReadOnlyList<byte[]> Keys) : ClientEvent;

    public sealed record ChannelOpened(ChannelId Channel) : ClientEvent;

    public sealed record ChannelOpenFailed(ChannelId Channel, ChannelOpenFailureReason Reason, string Description)
        : ClientEvent;

    /// <summary>The server opened a channel that the client asked for, by a forwarding request.</summary>
    /// <param name="Channel">The open channel.</param>
    /// <param name="Type">
    /// <see cref="ChannelType.ForwardedTcpip"/>, <see cref="ChannelType.ForwardedStreamlocal"/>,
    /// <see cref="ChannelType.X11"/> (replace the cookie with <see cref="X11Cookie.TryRewriteSetup"/>), or
    /// <see cref="ClientConnector.AgentChannel"/>.
    /// </param>
    public sealed record ServerChannelOpened(ChannelId Channel, ChannelType Type) : ClientEvent;

    public sealed record ChannelData(ChannelId Channel, ReadOnlyMemory<byte> Data) : ClientEvent;

    /// <summary>Extended data, such as the standard error (<see cref="ChannelExtendedData.Stderr"/>).</summary>
    public sealed record ChannelExtendedData(ChannelId Channel, uint DataType, ReadOnlyMemory<byte> Data) : ClientEvent;

    public sealed record ChannelEof(ChannelId Channel) : ClientEvent;

    /// <summary>The answer to a channel request, in the order they were sent.</summary>
    public sealed record ChannelRequestResult(ChannelId Channel, bool Success) : ClientEvent;

    public sealed record ExitStatus(ChannelId Channel, uint Status) : ClientEvent;

    public sealed record ExitSignal(ChannelId Channel, string Signal, bool CoreDumped, string Message) : ClientEvent;

    /// <summary>Both sides closed the channel.</summary>
    public sealed record ChannelClosed(ChannelId Channel) : ClientEvent;

    /// <summary>The answer to a global request, in the order they were sent.</summary>
    /// <param name="Success">Whether the server did it.</param>
    /// <param name="Data">What the request defines, such as the port of a forwarding.</param>
    public sealed record GlobalRequestResult(bool Success, byte[] Data) : ClientEvent;
}
