using System.Text;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>A user name and what goes with it: a password, or a Kerberos principal. Printing it shows only the name.</summary>
public sealed record UserSecret(string UserName, string Value)
{
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("UserName = ").Append(UserName);
        return true;
    }
}

/// <summary>What a <see cref="ServerConnector"/> accepts.</summary>
/// <param name="HostKey">The host key; <see cref="ExtraHostKeys"/> are offered too. The caller disposes of them.</param>
public sealed record ServerConfig(UserKey HostKey)
{
    /// <summary>The software version of the identification line, <c>SSH-2.0-...</c>.</summary>
    public string SoftwareVersion { get; init; } = "ironssh_test_server";

    /// <summary>
    /// Proxy mode: logins, channels and requests become events for the application to answer, in place of the lists and
    /// behaviours below, which are then unused.
    /// </summary>
    public bool Delegate { get; init; }

    /// <summary>The algorithms offered, in order of preference; for host keys, those that ours sign with.</summary>
    public SshAlgorithms Algorithms { get; init; } = SshAlgorithms.Default;

    /// <summary>The host key algorithms to offer, among those that our keys sign with; null for all.</summary>
    public NameList? HostKeyAlgorithms { get; init; }

    /// <summary>The compression methods offered, in order of preference.</summary>
    public IReadOnlyList<Compression> Compression { get; init; } = CompressionExtensions.Default;

    /// <summary>
    /// More host keys, for the key exchanges that <see cref="HostKey"/> cannot sign, and for host key rotation.
    /// </summary>
    public IReadOnlyList<UserKey> ExtraHostKeys { get; init; } = [];

    /// <summary>
    /// The blobs of host certificates, sshd's <c>HostCertificate</c>, each for one of the host keys: offered ahead of the
    /// plain keys.
    /// </summary>
    public IReadOnlyList<byte[]> HostCertificates { get; init; } = [];

    /// <summary>Whether the host keys are listed to the client after the login, as OpenSSH does. Not in proxy mode.</summary>
    public bool AnnounceHostKeys { get; init; } = true;

    /// <summary>
    /// The login methods offered, in the order listed to the client. <c>gssapi-with-mic</c> also takes
    /// <see cref="AcceptGssapi"/>, and <c>keyboard-interactive</c> <see cref="KeyboardInteractive"/>. A request for another
    /// one is refused without reaching the credentials or the application.
    /// </summary>
    public IReadOnlyList<string> AuthMethods { get; init; } =
    [
        AuthMethod.GssapiWithMicName, AuthMethod.PublicKeyName, AuthMethod.PasswordName,
        AuthMethod.KeyboardInteractiveName,
    ];

    /// <summary>The accepted users and passwords.</summary>
    public IReadOnlyList<UserSecret> Passwords { get; init; } = [];

    /// <summary>
    /// The prompts of <c>keyboard-interactive</c>; none leaves the method out. Outside of proxy mode a login succeeds when
    /// the answer to a hidden prompt is the user's password.
    /// </summary>
    public IReadOnlyList<Prompt> KeyboardInteractive { get; init; } = [];

    /// <summary>The accepted users and their public key blobs.</summary>
    public IReadOnlyList<(string UserName, byte[] PublicKey)> AuthorizedKeys { get; init; } = [];

    /// <summary>
    /// The public key blobs of the authorities whose certificates log in as their principals, sshd's
    /// <c>TrustedUserCAKeys</c>. Those with critical options are refused, since this server honours none.
    /// The login may do no more than the certificate's extensions permit: terminals, and forwarding of ports and sockets, of the
    /// agent and of X11.
    /// </summary>
    public IReadOnlyList<byte[]> TrustedUserAuthorities { get; init; } = [];

    /// <summary>
    /// Whether to offer <c>gssapi-with-mic</c>, whose Kerberos context the application runs, in both modes, on
    /// <see cref="ServerEvent.GssapiStep"/> and <see cref="ServerEvent.GssapiMic"/>.
    /// </summary>
    public bool AcceptGssapi { get; init; }

    /// <summary>
    /// The users, and the Kerberos principals (<c>user@REALM</c>, in any case) that may log in as them. The realm is part of
    /// the comparison, since the KDC also gives tickets to the users of the realms it trusts: an entry without one matches
    /// nobody.
    /// </summary>
    public IReadOnlyList<UserSecret> KerberosPrincipals { get; init; } = [];

    /// <summary>
    /// The targets that <c>direct-tcpip</c> channels may name; the application connects on
    /// <see cref="ServerEvent.ChannelOpened"/>.
    /// </summary>
    public IReadOnlyList<(string Host, uint Port)> DirectTcpipTargets { get; init; } = [];

    /// <summary>The Unix sockets that <c>direct-streamlocal@openssh.com</c> channels may name.</summary>
    public IReadOnlyList<string> DirectStreamlocalTargets { get; init; } = [];

    /// <summary>
    /// Whether <c>tcpip-forward</c> is accepted. The application listens, and opens the channels with
    /// <see cref="ServerConnector.OpenForwarded"/>. Port 0 becomes a made-up one from 40000 up.
    /// </summary>
    public bool AllowTcpipForward { get; init; }

    /// <summary>Whether <c>streamlocal-forward@openssh.com</c> is accepted, for any socket.</summary>
    public bool AllowStreamlocalForward { get; init; }

    /// <summary>Whether sessions may ask for the client's agent, with <see cref="ServerConnector.OpenAgent"/>.</summary>
    public bool AllowAgentForwarding { get; init; }

    /// <summary>Whether sessions may ask for the client's display, with <see cref="ServerConnector.OpenX11"/>.</summary>
    public bool AllowX11Forwarding { get; init; }

    /// <summary>
    /// Whether the client may send again as soon as data arrives. When off, only <see cref="ServerConnector.Consume"/>
    /// allows it: a proxy does once it passed the data on.
    /// </summary>
    public bool AutoWindowAdjust { get; init; } = true;

    /// <summary>The most channels open at once, those awaiting an answer included.</summary>
    public int MaxChannels { get; init; } = 256;

    /// <summary>
    /// The failed logins that end the connection, OpenSSH's <c>MaxAuthTries</c>. A first <c>none</c>, which asks for the
    /// methods, does not count; a query for a refused key does. Whatever becomes of them, there are no more than 1024
    /// requests.
    /// </summary>
    public int MaxAuthTries { get; init; } = 6;

    /// <summary>
    /// Limits the connections that are not logged in yet, those of all the connectors with this configuration or a copy of it
    /// together: past it, a new connector fails. Give several configurations the same one to count them together.
    /// </summary>
    public LoginSlots LoginSlots { get; init; } = new();

    /// <summary>The most remote forwardings at once.</summary>
    public int MaxForwards { get; init; } = 64;

    /// <summary>
    /// Starts a key exchange, after the login, once this many payload bytes went either way since the last one; null leaves
    /// it to the client.
    /// </summary>
    public long? RekeyAfterBytes { get; init; } = 1L << 30;
}
