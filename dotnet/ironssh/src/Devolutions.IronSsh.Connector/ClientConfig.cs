using System.Text;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>How a client checks the server's host key.</summary>
public abstract record HostKeyPolicy
{
    /// <summary>
    /// Accepts any key: open to a man in the middle, so only for tests, or for a connection that is trusted already.
    /// </summary>
    public sealed record AcceptAny : HostKeyPolicy;

    /// <summary>Accepts the keys with one of these fingerprints, as <see cref="HostKey.Fingerprint"/> writes them.</summary>
    public sealed record Fingerprints(IReadOnlyCollection<string> Accepted) : HostKeyPolicy;

    /// <summary>
    /// Accepts the keys listed for a host. The key types listed for it are preferred, as by OpenSSH, so that the server
    /// presents a key that can be checked.
    /// </summary>
    /// <param name="KnownHosts">The trusted keys.</param>
    /// <param name="Host">The name of the server, which need not be where the connection goes.</param>
    /// <param name="Port">The port of the server.</param>
    public sealed record Known(KnownHosts KnownHosts, string Host, int Port) : HostKeyPolicy;

    /// <summary>
    /// Asks the application with <see cref="ClientEvent.HostKeyReceived"/>, whatever the known hosts say, before any
    /// credential is sent.
    /// </summary>
    /// <param name="KnownHosts">The trusted keys, possibly none, for the status to show.</param>
    /// <param name="Host">The name of the server, which need not be where the connection goes.</param>
    /// <param name="Port">The port of the server.</param>
    public sealed record Ask(KnownHosts KnownHosts, string Host, int Port) : HostKeyPolicy;

    internal (KnownHosts KnownHosts, string Name)? Lookup => this switch
    {
        Known known => (known.KnownHosts, KnownHosts.HostName(known.Host, known.Port)),
        Ask ask => (ask.KnownHosts, KnownHosts.HostName(ask.Host, ask.Port)),
        _ => null,
    };
}

/// <summary>The authentication methods a client can try.</summary>
public enum AuthMethodKind
{
    /// <summary><c>publickey</c> (RFC 4252 section 7), with each key in turn.</summary>
    PublicKey,

    /// <summary><c>password</c> (RFC 4252 section 8).</summary>
    Password,

    /// <summary><c>keyboard-interactive</c> (RFC 4256).</summary>
    KeyboardInteractive,

    /// <summary>
    /// <c>gssapi-with-mic</c> (RFC 4462) with Kerberos, which the application runs on <see cref="ClientEvent.GssapiStep"/>.
    /// Not in the default list.
    /// </summary>
    GssapiWithMic,
}

/// <summary>What a client authenticates with. Printing it shows only the user name.</summary>
public sealed record ClientCredentials(string UserName)
{
    /// <summary>For <c>password</c>, and for the hidden prompts of <c>keyboard-interactive</c>.</summary>
    public string? Password { get; init; }

    /// <summary>The keys for <c>publickey</c>, tried in order. The caller disposes of them.</summary>
    public IReadOnlyList<UserKey> PrivateKeys { get; init; } = [];

    /// <summary>
    /// The blobs of public keys, or of certificates, whose private half is elsewhere, such as in an agent: tried after
    /// <see cref="PrivateKeys"/>, each signature asked for with <see cref="ClientEvent.SignRequest"/>.
    /// </summary>
    public IReadOnlyList<byte[]> ExternalKeys { get; init; } = [];

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("UserName = ").Append(UserName);
        return true;
    }
}

/// <summary>The configuration of a <see cref="ClientConnector"/>.</summary>
public sealed record ClientConfig(ClientCredentials Credentials, HostKeyPolicy HostKeyPolicy)
{
    private readonly TimeSpan? _keepaliveInterval;

    /// <summary>The software version of the identification line, <c>SSH-2.0-...</c>.</summary>
    public string SoftwareVersion { get; init; } = "IronSSH_0.1";

    /// <summary>
    /// The algorithms offered, in order of preference. <c>NativeAlgorithms.Default</c> of <c>Devolutions.IronSsh.Native</c>
    /// adds Ed25519.
    /// </summary>
    public SshAlgorithms Algorithms { get; init; } = SshAlgorithms.Default;

    /// <summary>The host key algorithms offered; null for those of <see cref="Algorithms"/>.</summary>
    public NameList? HostKeyAlgorithms { get; init; }

    /// <summary>The compression methods offered, in order of preference.</summary>
    public IReadOnlyList<Compression> Compression { get; init; } = CompressionExtensions.Default;

    /// <summary>The authentication methods to try, in order, among those the server accepts.</summary>
    public IReadOnlyList<AuthMethodKind> AuthMethods { get; init; } =
        [AuthMethodKind.PublicKey, AuthMethodKind.Password, AuthMethodKind.KeyboardInteractive];

    /// <summary>
    /// Whether to ask the application, with <see cref="ClientEvent.PasswordRequest"/> for a missing or refused password,
    /// and with <see cref="ClientEvent.PromptRequest"/> for the prompts of <c>keyboard-interactive</c>. When off, the hidden
    /// prompts get the password and the others the user name.
    /// </summary>
    public bool AskUser { get; init; }

    /// <summary>With <see cref="AskUser"/>, how often each of these methods is tried, as OpenSSH's <c>NumberOfPasswordPrompts</c>.</summary>
    public int MaxPasswordAttempts { get; init; } = 3;

    /// <summary>
    /// Whether the server may send again as soon as data arrives. When off, only <see cref="ClientConnector.Consume"/>
    /// allows it: what is received stays bounded by what the application keeps up with.
    /// </summary>
    public bool AutoWindowAdjust { get; init; } = true;

    /// <summary>
    /// Starts a key exchange once this many payload bytes went either way since the last one (RFC 4253 section 9
    /// recommends about 1 GB); null leaves it to the server.
    /// </summary>
    public long? RekeyAfterBytes { get; init; } = 1L << 30;

    /// <summary>The most channels open at once; past it, those the server opens are refused.</summary>
    public int MaxChannels { get; init; } = 256;

    /// <summary>
    /// Host key rotation, OpenSSH's <c>UpdateHostKeys</c>: has the server prove the host keys it lists, and reports them
    /// with <see cref="ClientEvent.HostKeys"/> for the application to record.
    /// </summary>
    public bool UpdateHostKeys { get; init; }

    /// <summary>
    /// How long the server may be silent before the client asks for a sign of life; null for never. The connector has no
    /// clock: this is for the client that drives it.
    /// </summary>
    /// <remarks>Zero and <see cref="Timeout.InfiniteTimeSpan"/> also mean never.</remarks>
    public TimeSpan? KeepaliveInterval
    {
        get => _keepaliveInterval;
        init => _keepaliveInterval = value > TimeSpan.Zero ? value : null;
    }

    /// <summary>The unanswered requests after which the connection counts as lost.</summary>
    public uint KeepaliveCountMax { get; init; } = 3;
}

internal static class AuthMethodKindExtensions
{
    public static string GetName(this AuthMethodKind method) => method switch
    {
        AuthMethodKind.PublicKey => AuthMethod.PublicKeyName,
        AuthMethodKind.Password => AuthMethod.PasswordName,
        AuthMethodKind.KeyboardInteractive => AuthMethod.KeyboardInteractiveName,
        AuthMethodKind.GssapiWithMic => AuthMethod.GssapiWithMicName,
        _ => throw new ArgumentOutOfRangeException(nameof(method)),
    };
}
