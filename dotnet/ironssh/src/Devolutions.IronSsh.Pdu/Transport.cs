using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>Reason code of <see cref="Disconnect"/> (RFC 4250 section 4.2.2). Other values may be received.</summary>
public enum DisconnectReason : uint
{
    None = 0,
    HostNotAllowedToConnect = 1,
    ProtocolError = 2,
    KeyExchangeFailed = 3,
    Reserved = 4,
    MacError = 5,
    CompressionError = 6,
    ServiceNotAvailable = 7,
    ProtocolVersionNotSupported = 8,
    HostKeyNotVerifiable = 9,
    ConnectionLost = 10,
    ByApplication = 11,
    TooManyConnections = 12,
    AuthCancelledByUser = 13,
    NoMoreAuthMethodsAvailable = 14,
    IllegalUserName = 15,
}

/// <summary>The services a client asks for.</summary>
public static class ServiceName
{
    public const string Userauth = "ssh-userauth";
    public const string Connection = "ssh-connection";
}

/// <summary><c>SSH_MSG_DISCONNECT</c>: ends the connection.</summary>
public sealed record Disconnect(DisconnectReason ReasonCode, string Description = "", string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.Disconnect;

    internal static Disconnect Read(ref WireReader reader) =>
        new((DisconnectReason)reader.ReadUInt32BigEndian(), reader.ReadSshText(), reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian((uint)ReasonCode);
        writer.WriteSshString(Description);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_IGNORE</c>.</summary>
public sealed record Ignore(byte[] Data) : Message
{
    public override byte Number => MessageNumber.Ignore;

    internal static Ignore Read(ref WireReader reader) => new(reader.ReadSshBytes().ToArray());

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshBytes(Data);
}

/// <summary><c>SSH_MSG_UNIMPLEMENTED</c>: the answer to a message whose number is unknown.</summary>
/// <param name="SequenceNumber">The sequence number of the rejected packet.</param>
public sealed record Unimplemented(uint SequenceNumber) : Message
{
    public override byte Number => MessageNumber.Unimplemented;

    internal static Unimplemented Read(ref WireReader reader) => new(reader.ReadUInt32BigEndian());

    private protected override void WriteFields(WireWriter writer) => writer.WriteUInt32BigEndian(SequenceNumber);
}

/// <summary><c>SSH_MSG_DEBUG</c>.</summary>
public sealed record DebugMessage(bool AlwaysDisplay, string Text, string LanguageTag = "") : Message
{
    public override byte Number => MessageNumber.Debug;

    internal static DebugMessage Read(ref WireReader reader) =>
        new(reader.ReadSshBoolean(), reader.ReadSshText(), reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteSshBoolean(AlwaysDisplay);
        writer.WriteSshString(Text);
        writer.WriteSshString(LanguageTag);
    }
}

/// <summary><c>SSH_MSG_SERVICE_REQUEST</c>, after the key exchange (for <c>ssh-userauth</c>).</summary>
public sealed record ServiceRequest(string Name) : Message
{
    public override byte Number => MessageNumber.ServiceRequest;

    internal static ServiceRequest Read(ref WireReader reader) => new(reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Name);
}

/// <summary><c>SSH_MSG_SERVICE_ACCEPT</c>.</summary>
public sealed record ServiceAccept(string Name) : Message
{
    public override byte Number => MessageNumber.ServiceAccept;

    internal static ServiceAccept Read(ref WireReader reader) => new(reader.ReadSshString());

    private protected override void WriteFields(WireWriter writer) => writer.WriteSshString(Name);
}

/// <summary><c>SSH_MSG_NEWCOMPRESS</c> (RFC 8308 section 3.2).</summary>
public sealed record NewCompress : Message
{
    public override byte Number => MessageNumber.NewCompress;
}
