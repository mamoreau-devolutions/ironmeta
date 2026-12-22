using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>The request of <see cref="GlobalRequest"/> and its fields (RFC 4254 sections 4 and 7).</summary>
public abstract record GlobalRequestKind
{
    public const string TcpipForwardName = "tcpip-forward";
    public const string CancelTcpipForwardName = "cancel-tcpip-forward";
    public const string StreamlocalForwardName = "streamlocal-forward@openssh.com";
    public const string CancelStreamlocalForwardName = "cancel-streamlocal-forward@openssh.com";

    private GlobalRequestKind()
    {
    }

    public abstract string Name { get; }

    /// <summary>
    /// Whether this is a request of a known type whose fields did not decode. It must be refused, and never passed on: a
    /// check on the known types would not see it.
    /// </summary>
    public bool IsMalformed => this is Other other && !TryDecodeKnown(other.Name, other.Data, out _);

    /// <summary><c>tcpip-forward</c>: asks the server to listen (remote port forwarding).</summary>
    /// <param name="Address">The address to bind.</param>
    /// <param name="Port">The port; 0 lets the server choose, and tell in <see cref="RequestSuccess"/>.</param>
    public sealed record TcpipForward(string Address, uint Port) : GlobalRequestKind
    {
        public override string Name => TcpipForwardName;
    }

    /// <summary><c>cancel-tcpip-forward</c>.</summary>
    public sealed record CancelTcpipForward(string Address, uint Port) : GlobalRequestKind
    {
        public override string Name => CancelTcpipForwardName;
    }

    /// <summary><c>streamlocal-forward@openssh.com</c>: asks the server to listen on a Unix socket.</summary>
    public sealed record StreamlocalForward(string SocketPath) : GlobalRequestKind
    {
        public override string Name => StreamlocalForwardName;
    }

    /// <summary><c>cancel-streamlocal-forward@openssh.com</c>.</summary>
    public sealed record CancelStreamlocalForward(string SocketPath) : GlobalRequestKind
    {
        public override string Name => CancelStreamlocalForwardName;
    }

    /// <summary>Any other request, such as <c>keepalive@openssh.com</c>, undecoded.</summary>
    public sealed record Other(string OtherName, byte[] Data) : GlobalRequestKind
    {
        public override string Name => OtherName;
    }

    internal static GlobalRequestKind Decode(string name, ReadOnlySpan<byte> data) =>
        TryDecodeKnown(name, data, out var known) && known is not null ? known : new Other(name, data.ToArray());

    /// <summary>False when the type is known but its fields do not decode; null when the type is unknown.</summary>
    private static bool TryDecodeKnown(string name, ReadOnlySpan<byte> data, out GlobalRequestKind? kind)
    {
        kind = null;
        try
        {
            var reader = new WireReader(data);
            switch (name)
            {
                case TcpipForwardName:
                    kind = new TcpipForward(reader.ReadSshString(), reader.ReadUInt32BigEndian());
                    break;
                case CancelTcpipForwardName:
                    kind = new CancelTcpipForward(reader.ReadSshString(), reader.ReadUInt32BigEndian());
                    break;
                case StreamlocalForwardName:
                    kind = new StreamlocalForward(reader.ReadSshString());
                    break;
                case CancelStreamlocalForwardName:
                    kind = new CancelStreamlocalForward(reader.ReadSshString());
                    break;
                default:
                    return true;
            }

            reader.EnsureEnd();
            return true;
        }
        catch (WireFormatException)
        {
            kind = null;
            return false;
        }
    }

    internal void WriteFields(WireWriter writer)
    {
        switch (this)
        {
            case TcpipForward forward:
                writer.WriteSshString(forward.Address);
                writer.WriteUInt32BigEndian(forward.Port);
                break;
            case CancelTcpipForward cancel:
                writer.WriteSshString(cancel.Address);
                writer.WriteUInt32BigEndian(cancel.Port);
                break;
            case StreamlocalForward forward:
                writer.WriteSshString(forward.SocketPath);
                break;
            case CancelStreamlocalForward cancel:
                writer.WriteSshString(cancel.SocketPath);
                break;
            case Other other:
                writer.WriteBytes(other.Data);
                break;
        }
    }
}

/// <summary>
/// <c>SSH_MSG_GLOBAL_REQUEST</c>. A known request whose fields do not decode (such as a socket path that is not UTF-8) is
/// <see cref="GlobalRequestKind.IsMalformed"/>: it is refused, without ending the connection.
/// </summary>
public sealed record GlobalRequest(bool WantReply, GlobalRequestKind Request) : Message
{
    public override byte Number => MessageNumber.GlobalRequest;

    internal static GlobalRequest Read(ref WireReader reader)
    {
        var name = reader.ReadSshString();
        var wantReply = reader.ReadSshBoolean();
        return new GlobalRequest(wantReply, GlobalRequestKind.Decode(name, reader.ReadToEnd()));
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Request.Name);
        writer.WriteSshBoolean(WantReply);
        Request.WriteFields(writer);
    }
}

/// <summary><c>SSH_MSG_REQUEST_SUCCESS</c>, with data that depends on the request.</summary>
public sealed record RequestSuccess(byte[] Data) : Message
{
    public override byte Number => MessageNumber.RequestSuccess;

    /// <summary>The reply to a <c>tcpip-forward</c> request for port 0.</summary>
    public static RequestSuccess WithBoundPort(uint port)
    {
        var data = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(data, port);
        return new RequestSuccess(data);
    }

    /// <summary>Reads the port of the reply to a <c>tcpip-forward</c> request for port 0.</summary>
    public uint ReadBoundPort() => new WireReader(Data).ReadUInt32BigEndian();

    internal static RequestSuccess Read(ref WireReader reader) => new(reader.ReadToEnd().ToArray());

    private protected override void WriteFields(WireWriter writer) => writer.WriteBytes(Data);
}

/// <summary><c>SSH_MSG_REQUEST_FAILURE</c>.</summary>
public sealed record RequestFailure : Message
{
    public override byte Number => MessageNumber.RequestFailure;
}
