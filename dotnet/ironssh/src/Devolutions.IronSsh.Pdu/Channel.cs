using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>The type of <see cref="ChannelOpen"/> and its fields (RFC 4254 sections 5 to 7).</summary>
public abstract record ChannelType
{
    public const string SessionName = "session";
    public const string X11Name = "x11";
    public const string ForwardedTcpipName = "forwarded-tcpip";
    public const string DirectTcpipName = "direct-tcpip";
    public const string DirectStreamlocalName = "direct-streamlocal@openssh.com";
    public const string ForwardedStreamlocalName = "forwarded-streamlocal@openssh.com";

    private ChannelType()
    {
    }

    public abstract string Name { get; }

    /// <summary>
    /// Whether this is a known type whose fields did not decode. It must be refused, and never passed on: a check on the
    /// known types would not see it.
    /// </summary>
    public bool IsMalformed => this is Other other && !TryDecodeKnown(other.Name, other.Data, out _);

    /// <summary><c>session</c>: a shell, a command or a subsystem.</summary>
    public sealed record Session : ChannelType
    {
        public override string Name => SessionName;
    }

    /// <summary><c>x11</c>: an X11 connection the server forwards.</summary>
    public sealed record X11(string OriginatorAddress, uint OriginatorPort) : ChannelType
    {
        public override string Name => X11Name;
    }

    /// <summary><c>forwarded-tcpip</c>: a connection to a port forwarded with <c>tcpip-forward</c>.</summary>
    public sealed record ForwardedTcpip(
        string ConnectedAddress,
        uint ConnectedPort,
        string OriginatorAddress,
        uint OriginatorPort) : ChannelType
    {
        public override string Name => ForwardedTcpipName;
    }

    /// <summary><c>direct-tcpip</c>: a connection the server makes for the client (local forwarding).</summary>
    public sealed record DirectTcpip(string Host, uint Port, string OriginatorAddress, uint OriginatorPort) : ChannelType
    {
        public override string Name => DirectTcpipName;
    }

    /// <summary><c>direct-streamlocal@openssh.com</c>: a connection the server makes to one of its Unix sockets.</summary>
    public sealed record DirectStreamlocal(string SocketPath) : ChannelType
    {
        public override string Name => DirectStreamlocalName;
    }

    /// <summary><c>forwarded-streamlocal@openssh.com</c>: a connection to a forwarded Unix socket.</summary>
    public sealed record ForwardedStreamlocal(string SocketPath) : ChannelType
    {
        public override string Name => ForwardedStreamlocalName;
    }

    /// <summary>Any other type, such as <c>auth-agent@openssh.com</c>, with its fields undecoded.</summary>
    public sealed record Other(string OtherName, byte[] Data) : ChannelType
    {
        public override string Name => OtherName;
    }

    internal static ChannelType Decode(string name, ReadOnlySpan<byte> data) =>
        TryDecodeKnown(name, data, out var known) && known is not null ? known : new Other(name, data.ToArray());

    /// <summary>False when the type is known but its fields do not decode; null when the type is unknown.</summary>
    private static bool TryDecodeKnown(string name, ReadOnlySpan<byte> data, out ChannelType? type)
    {
        type = null;
        try
        {
            var reader = new WireReader(data);
            switch (name)
            {
                case SessionName:
                    type = new Session();
                    break;
                case X11Name:
                    type = new X11(reader.ReadSshString(), reader.ReadUInt32BigEndian());
                    break;
                case ForwardedTcpipName:
                    type = new ForwardedTcpip(
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian());
                    break;
                case DirectTcpipName:
                    type = new DirectTcpip(
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian(),
                        reader.ReadSshString(),
                        reader.ReadUInt32BigEndian());
                    break;
                case DirectStreamlocalName:
                    type = new DirectStreamlocal(reader.ReadSshString());

                    // The reserved fields are skipped, whatever they hold.
                    reader.ReadToEnd();
                    break;
                case ForwardedStreamlocalName:
                    type = new ForwardedStreamlocal(reader.ReadSshString());
                    reader.ReadToEnd();
                    break;
                default:
                    return true;
            }

            reader.EnsureEnd();
            return true;
        }
        catch (WireFormatException)
        {
            type = null;
            return false;
        }
    }

    internal void WriteFields(WireWriter writer)
    {
        switch (this)
        {
            case X11 x11:
                writer.WriteSshString(x11.OriginatorAddress);
                writer.WriteUInt32BigEndian(x11.OriginatorPort);
                break;
            case ForwardedTcpip forwarded:
                writer.WriteSshString(forwarded.ConnectedAddress);
                writer.WriteUInt32BigEndian(forwarded.ConnectedPort);
                writer.WriteSshString(forwarded.OriginatorAddress);
                writer.WriteUInt32BigEndian(forwarded.OriginatorPort);
                break;
            case DirectTcpip direct:
                writer.WriteSshString(direct.Host);
                writer.WriteUInt32BigEndian(direct.Port);
                writer.WriteSshString(direct.OriginatorAddress);
                writer.WriteUInt32BigEndian(direct.OriginatorPort);
                break;

            // The reserved fields: a string and a uint32 for direct, a string for forwarded.
            case DirectStreamlocal direct:
                writer.WriteSshString(direct.SocketPath);
                writer.WriteSshString(string.Empty);
                writer.WriteUInt32BigEndian(0);
                break;
            case ForwardedStreamlocal forwarded:
                writer.WriteSshString(forwarded.SocketPath);
                writer.WriteSshString(string.Empty);
                break;
            case Other other:
                writer.WriteBytes(other.Data);
                break;
        }
    }
}

/// <summary>
/// <c>SSH_MSG_CHANNEL_OPEN</c>. A known type whose fields do not decode is <see cref="ChannelType.IsMalformed"/>: it
/// concerns one channel, to refuse, not the connection.
/// </summary>
public sealed record ChannelOpen(
    ChannelType Type,
    uint SenderChannel,
    uint InitialWindowSize,
    uint MaximumPacketSize) : Message
{
    public override byte Number => MessageNumber.ChannelOpen;

    internal static ChannelOpen Read(ref WireReader reader)
    {
        var name = reader.ReadSshString();
        var sender = reader.ReadUInt32BigEndian();
        var window = reader.ReadUInt32BigEndian();
        var maximum = reader.ReadUInt32BigEndian();
        return new ChannelOpen(ChannelType.Decode(name, reader.ReadToEnd()), sender, window, maximum);
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshString(Type.Name);
        writer.WriteUInt32BigEndian(SenderChannel);
        writer.WriteUInt32BigEndian(InitialWindowSize);
        writer.WriteUInt32BigEndian(MaximumPacketSize);
        Type.WriteFields(writer);
    }
}

/// <summary><c>SSH_MSG_CHANNEL_OPEN_CONFIRMATION</c>.</summary>
/// <param name="RecipientChannel">The channel number of the side that opened it.</param>
/// <param name="SenderChannel">The channel number of the side that confirms.</param>
/// <param name="InitialWindowSize">The window granted.</param>
/// <param name="MaximumPacketSize">The largest data message accepted.</param>
/// <param name="Data">Data of the channel type, none for the standard ones.</param>
public sealed record ChannelOpenConfirmation(
    uint RecipientChannel,
    uint SenderChannel,
    uint InitialWindowSize,
    uint MaximumPacketSize,
    byte[] Data) : Message
{
    public override byte Number => MessageNumber.ChannelOpenConfirmation;

    internal static ChannelOpenConfirmation Read(ref WireReader reader) => new(
        reader.ReadUInt32BigEndian(),
        reader.ReadUInt32BigEndian(),
        reader.ReadUInt32BigEndian(),
        reader.ReadUInt32BigEndian(),
        reader.ReadToEnd().ToArray());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteUInt32BigEndian(SenderChannel);
        writer.WriteUInt32BigEndian(InitialWindowSize);
        writer.WriteUInt32BigEndian(MaximumPacketSize);
        writer.WriteBytes(Data);
    }
}

/// <summary>
/// Reason code of <see cref="ChannelOpenFailure"/> (RFC 4250 section 4.3). Other values may be received.
/// </summary>
public enum ChannelOpenFailureReason : uint
{
    None = 0,
    AdministrativelyProhibited = 1,
    ConnectFailed = 2,
    UnknownChannelType = 3,
    ResourceShortage = 4,
}

/// <summary><c>SSH_MSG_CHANNEL_OPEN_FAILURE</c>.</summary>
public sealed record ChannelOpenFailure(
    uint RecipientChannel,
    ChannelOpenFailureReason ReasonCode,
    string Description = "",
    string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.ChannelOpenFailure;

    internal static ChannelOpenFailure Read(ref WireReader reader) => new(
        reader.ReadUInt32BigEndian(),
        (ChannelOpenFailureReason)reader.ReadUInt32BigEndian(),
        reader.ReadSshText(),
        reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteUInt32BigEndian((uint)ReasonCode);
        writer.WriteSshString(Description);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_CHANNEL_WINDOW_ADJUST</c>.</summary>
public sealed record ChannelWindowAdjust(uint RecipientChannel, uint BytesToAdd) : Message
{
    public override byte Number => MessageNumber.ChannelWindowAdjust;

    internal static ChannelWindowAdjust Read(ref WireReader reader) =>
        new(reader.ReadUInt32BigEndian(), reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteUInt32BigEndian(BytesToAdd);
    }
}

/// <summary><c>SSH_MSG_CHANNEL_DATA</c>.</summary>
public sealed record ChannelData(uint RecipientChannel, ReadOnlyMemory<byte> Data) : Message
{
    public override byte Number => MessageNumber.ChannelData;

    internal static ChannelData Read(ref WireReader reader) =>
        new(reader.ReadUInt32BigEndian(), reader.ReadSshBytes().ToArray());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteSshBytes(Data.Span);
    }
}

/// <summary><c>SSH_MSG_CHANNEL_EXTENDED_DATA</c>, such as standard error.</summary>
public sealed record ChannelExtendedData(uint RecipientChannel, uint DataTypeCode, ReadOnlyMemory<byte> Data) : Message
{
    /// <summary>The <see cref="DataTypeCode"/> of standard error.</summary>
    public const uint Stderr = 1;

    public override byte Number => MessageNumber.ChannelExtendedData;

    internal static ChannelExtendedData Read(ref WireReader reader) =>
        new(reader.ReadUInt32BigEndian(), reader.ReadUInt32BigEndian(), reader.ReadSshBytes().ToArray());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian(RecipientChannel);
        writer.WriteUInt32BigEndian(DataTypeCode);
        writer.WriteSshBytes(Data.Span);
    }
}

/// <summary><c>SSH_MSG_CHANNEL_EOF</c>.</summary>
public sealed record ChannelEof(uint RecipientChannel) : Message
{
    public override byte Number => MessageNumber.ChannelEof;

    internal static ChannelEof Read(ref WireReader reader) => new(reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer) => writer.WriteUInt32BigEndian(RecipientChannel);
}

/// <summary><c>SSH_MSG_CHANNEL_CLOSE</c>.</summary>
public sealed record ChannelClose(uint RecipientChannel) : Message
{
    public override byte Number => MessageNumber.ChannelClose;

    internal static ChannelClose Read(ref WireReader reader) => new(reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer) => writer.WriteUInt32BigEndian(RecipientChannel);
}

/// <summary><c>SSH_MSG_CHANNEL_SUCCESS</c>, the reply to a <see cref="ChannelRequest"/> that wants one.</summary>
public sealed record ChannelSuccess(uint RecipientChannel) : Message
{
    public override byte Number => MessageNumber.ChannelSuccess;

    internal static ChannelSuccess Read(ref WireReader reader) => new(reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer) => writer.WriteUInt32BigEndian(RecipientChannel);
}

/// <summary><c>SSH_MSG_CHANNEL_FAILURE</c>.</summary>
public sealed record ChannelFailure(uint RecipientChannel) : Message
{
    public override byte Number => MessageNumber.ChannelFailure;

    internal static ChannelFailure Read(ref WireReader reader) => new(reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer) => writer.WriteUInt32BigEndian(RecipientChannel);
}
