using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Proxy;

/// <summary>
/// What a client may do once it is logged in. Start from <see cref="AllowAll"/> and take away, or from <see cref="DenyAll"/> and
/// add, using <c>with</c>.
/// </summary>
/// <remarks>
/// Commands are compared as the client sends them, and the server gives them to the shell of the user: the pattern <c>ls *</c>
/// also lets <c>ls; rm -rf ~</c> through. Allow whole commands only, and for more, have the server force a command.
/// </remarks>
public sealed record ProxyPolicy
{
    /// <summary>Lets everything through.</summary>
    public static readonly ProxyPolicy AllowAll = new();

    /// <summary>Lets nothing through but what keeps a session going: the size of its window, signals and keepalives.</summary>
    public static readonly ProxyPolicy DenyAll = new()
    {
        Sessions = false,
        Shell = false,
        Terminal = false,
        Commands = Allow.Nothing,
        Subsystems = Allow.Nothing,
        Environment = Allow.Nothing,
        X11Forwarding = false,
        AgentForwarding = false,
        LocalForwarding = Allow.Nothing,
        RemoteForwarding = Allow.Nothing,
        SocketForwarding = Allow.Nothing,
        Other = false,
    };

    /// <summary>The channel requests that only steer what already runs.</summary>
    private static readonly string[] Steering =
        ["break", "keepalive@openssh.com", "eow@openssh.com"];

    /// <summary>The requests for the connection that do nothing to the server.</summary>
    private static readonly string[] Harmless = ["keepalive@openssh.com", "no-more-sessions@openssh.com"];

    private ProxyPolicy()
    {
    }

    /// <summary>Whether sessions open, which every shell, command and subsystem needs.</summary>
    public bool Sessions { get; init; } = true;

    public bool Shell { get; init; } = true;

    public bool Terminal { get; init; } = true;

    /// <summary>The commands, as a whole line. None with a line break goes through.</summary>
    public Allow Commands { get; init; } = Allow.All;

    /// <summary>The subsystems, such as <c>sftp</c>.</summary>
    public Allow Subsystems { get; init; } = Allow.All;

    /// <summary>The environment variables, by name.</summary>
    public Allow Environment { get; init; } = Allow.All;

    public bool X11Forwarding { get; init; } = true;

    public bool AgentForwarding { get; init; } = true;

    /// <summary>
    /// The destinations of the local forwardings, as <c>host:port</c>. It is the text of the client, which the server resolves:
    /// <c>10.0.0.*:*</c> also lets the name <c>10.0.0.example.com</c> through, wherever it leads. The
    /// last colon of a pattern is before the port, so IPv6 addresses need one too: <c>2001:db8::*:443</c>, or
    /// <c>[2001:db8::*]:443</c>.
    /// </summary>
    public Allow LocalForwarding { get; init; } = Allow.All;

    /// <summary>
    /// Where the server may listen for the remote forwardings, as <c>address:port</c>, with the port 0 for one of its choice.
    /// </summary>
    public Allow RemoteForwarding { get; init; } = Allow.All;

    /// <summary>The sockets of the server that may be forwarded, either way, by path.</summary>
    public Allow SocketForwarding { get; init; } = Allow.All;

    /// <summary>Whether what no other property names goes through, such as the extensions of vendors.</summary>
    public bool Other { get; init; } = true;

    /// <summary>What goes through on the channels of SFTP: everything by default, as <see cref="Subsystems"/> comes first.</summary>
    public SftpPolicy Sftp { get; init; } = new();

    /// <summary>Whether a channel, of either side, goes through.</summary>
    public bool Allows(ChannelType type) => type switch
    {
        ChannelType.Session => Sessions,
        ChannelType.X11 => X11Forwarding,
        ChannelType.DirectTcpip t => LocalForwarding.AllowsAddress(t.Host, t.Port),
        ChannelType.ForwardedTcpip => RemoteForwarding.AllowsAny,
        ChannelType.DirectStreamlocal t => SocketForwarding.AllowsSocket(t.SocketPath),
        ChannelType.ForwardedStreamlocal => SocketForwarding.AllowsAny,
        { Name: ClientConnector.AgentChannel } => AgentForwarding,
        _ => Other,
    };

    /// <summary>Whether a request of the client on a channel goes through.</summary>
    public bool Allows(ChannelRequestKind request) => request switch
    {
        ChannelRequestKind.Pty => Terminal,
        ChannelRequestKind.X11 => X11Forwarding,
        ChannelRequestKind.Env r => Environment.Allows(r.Variable),
        ChannelRequestKind.Shell => Shell,
        // A pattern for one line says nothing about the next ones.
        ChannelRequestKind.Exec r =>
            Commands.AllowsAll || (r.Command.AsSpan().IndexOfAny('\n', '\r', '\0') < 0 && Commands.Allows(r.Command)),
        ChannelRequestKind.Subsystem r => Subsystems.Allows(r.SubsystemId),
        { Name: ChannelRequestKind.AuthAgentName } => AgentForwarding,
        ChannelRequestKind.Other => Other || Steering.Contains(request.Name),
        ChannelRequestKind.WindowChange or ChannelRequestKind.XonXoff or ChannelRequestKind.Signal
            or ChannelRequestKind.ExitStatus or ChannelRequestKind.ExitSignal => true,
        _ => Other,
    };

    /// <summary>Whether a request of the client for the connection goes through.</summary>
    public bool Allows(GlobalRequestKind request) => request switch
    {
        GlobalRequestKind.TcpipForward r => RemoteForwarding.AllowsAddress(r.Address, r.Port),
        GlobalRequestKind.StreamlocalForward r => SocketForwarding.AllowsSocket(r.SocketPath),
        GlobalRequestKind.CancelTcpipForward or GlobalRequestKind.CancelStreamlocalForward => true,
        _ => Other || Harmless.Contains(request.Name),
    };
}
