using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Pdu;

/// <summary>An SMB2 dialect revision. Values compare in the order of the versions.</summary>
public enum Dialect : ushort
{
    Smb202 = 0x0202,
    Smb21 = 0x0210,
    Smb30 = 0x0300,
    Smb302 = 0x0302,
    Smb311 = 0x0311,

    /// <summary><c>SMB 2.???</c>: answer to a multi-protocol SMB1 negotiate.</summary>
    Wildcard = 0x02FF,
}

public static class Dialects
{
    /// <summary>All dialects this library implements, oldest first.</summary>
    public static IReadOnlyList<Dialect> All { get; } =
        [Dialect.Smb202, Dialect.Smb21, Dialect.Smb30, Dialect.Smb302, Dialect.Smb311];

    /// <summary><see langword="true"/> for the SMB 3.x dialect family.</summary>
    public static bool IsSmb3(this Dialect dialect) => dialect >= Dialect.Smb30;

    /// <summary><see langword="true"/> when this dialect is one of <see cref="All"/>.</summary>
    public static bool IsKnown(this Dialect dialect) => All.Contains(dialect);

    /// <summary>The version, such as <c>3.1.1</c>; the value in hexadecimal for an unknown dialect.</summary>
    public static string Version(this Dialect dialect) => dialect switch
    {
        Dialect.Smb202 => "2.0.2",
        Dialect.Smb21 => "2.1",
        Dialect.Smb30 => "3.0",
        Dialect.Smb302 => "3.0.2",
        Dialect.Smb311 => "3.1.1",
        Dialect.Wildcard => "2.???",
        _ => $"0x{(ushort)dialect:X4}",
    };

    /// <summary>Parses a version such as <c>3.1.1</c>, <c>SMB 2.1</c> or <c>3.02</c>.</summary>
    public static bool TryParse(string? text, out Dialect dialect)
    {
        var version = text.AsSpan().Trim();
        while (!version.IsEmpty && (char.IsAsciiLetter(version[0]) || version[0] == ' '))
        {
            version = version[1..];
        }

        dialect = version switch
        {
            "2.0.2" or "2.02" or "2" => Dialect.Smb202,
            "2.1" or "2.10" => Dialect.Smb21,
            "3.0" or "3" => Dialect.Smb30,
            "3.0.2" or "3.02" => Dialect.Smb302,
            "3.1.1" or "3.11" => Dialect.Smb311,
            _ => default,
        };
        return dialect != default;
    }
}

/// <summary><c>SecurityMode</c> of NEGOTIATE and SESSION_SETUP.</summary>
[Flags]
public enum SecurityMode : ushort
{
    None = 0,
    SigningEnabled = 0x0001,
    SigningRequired = 0x0002,
}

/// <summary>Global capabilities ([MS-SMB2] 2.2.3).</summary>
[Flags]
public enum Capabilities : uint
{
    None = 0,
    Dfs = 0x0000_0001,
    Leasing = 0x0000_0002,
    LargeMtu = 0x0000_0004,
    MultiChannel = 0x0000_0008,
    PersistentHandles = 0x0000_0010,
    DirectoryLeasing = 0x0000_0020,
    Encryption = 0x0000_0040,
    Notifications = 0x0000_0080,
}

/// <summary>Preauthentication integrity hash algorithm.</summary>
public enum HashAlgorithmId : ushort
{
    Sha512 = 0x0001,
}

/// <summary>Encryption cipher ([MS-SMB2] 2.2.3.1.2).</summary>
public enum CipherId : ushort
{
    None = 0x0000,
    Aes128Ccm = 0x0001,
    Aes128Gcm = 0x0002,
    Aes256Ccm = 0x0003,
    Aes256Gcm = 0x0004,
}

/// <summary>Signing algorithm ([MS-SMB2] 2.2.3.1.7).</summary>
public enum SigningAlgorithmId : ushort
{
    HmacSha256 = 0x0000,
    AesCmac = 0x0001,
    AesGmac = 0x0002,
}

/// <summary>A negotiate context ([MS-SMB2] 2.2.3.1).</summary>
public abstract record NegotiateContext
{
    public abstract ushort ContextType { get; }

    internal abstract void EncodeData(WireWriter writer);

    /// <summary>Writes a list, which must start 8-byte aligned (relative to the header).</summary>
    internal static void EncodeList(IReadOnlyList<NegotiateContext> contexts, WireWriter writer)
    {
        for (var i = 0; i < contexts.Count; i++)
        {
            if (i > 0)
            {
                Body.Align(writer, 8);
            }

            writer.WriteUInt16LittleEndian(contexts[i].ContextType);
            var lengthAt = writer.Length;
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt32LittleEndian(0); // Reserved
            var start = writer.Length;
            contexts[i].EncodeData(writer);
            Body.PatchUInt16(writer, lengthAt, Body.UInt16(nameof(NegotiateContext), writer.Length - start));
        }
    }

    internal static NegotiateContext[] DecodeList(ReadOnlyMemory<byte> message, uint offset, ushort count)
    {
        // Each context takes 8 bytes at least: the count, from the peer, cannot reserve more than the message holds.
        var contexts = new List<NegotiateContext>(Math.Min(count, message.Length / 8));
        long position = offset;
        for (var i = 0; i < count; i++)
        {
            position = (position + 7) & ~7L;
            var header = Body.SliceAt(nameof(NegotiateContext), message, position, 8).Span;
            var type = BinaryPrimitives.ReadUInt16LittleEndian(header);
            var length = BinaryPrimitives.ReadUInt16LittleEndian(header[2..]);
            contexts.Add(DecodeData(type, Body.SliceAt(nameof(NegotiateContext), message, position + 8, length)));
            position += 8 + length;
        }

        return [.. contexts];
    }

    private static NegotiateContext DecodeData(ushort type, ReadOnlyMemory<byte> data)
    {
        var reader = new WireReader(data.Span);
        switch (type)
        {
            case PreauthIntegrityCapabilities.Type:
                {
                    var count = reader.ReadUInt16LittleEndian();
                    var saltLength = reader.ReadUInt16LittleEndian();
                    var algorithms = Array.ConvertAll(ReadIds(ref reader, count), id => (HashAlgorithmId)id);
                    return new PreauthIntegrityCapabilities
                    {
                        HashAlgorithms = algorithms,
                        Salt = reader.ReadBytes(saltLength).ToArray(),
                    };
                }

            case EncryptionCapabilities.Type:
                return new EncryptionCapabilities
                {
                    Ciphers = Array.ConvertAll(
                        ReadIds(ref reader, reader.ReadUInt16LittleEndian()), id => (CipherId)id),
                };
            case SigningCapabilities.Type:
                return new SigningCapabilities
                {
                    Algorithms = Array.ConvertAll(
                        ReadIds(ref reader, reader.ReadUInt16LittleEndian()), id => (SigningAlgorithmId)id),
                };
            case CompressionCapabilities.Type:
                return CompressionCapabilities.Decode(data.Span);
            case NetNameContext.Type:
                return new NetNameContext { Name = Utf16.GetString(data.Span) };
            default:
                return new OtherNegotiateContext(type, data);
        }
    }

    internal static ushort[] ReadIds(ref WireReader reader, ushort count)
    {
        var bytes = reader.ReadBytes(count * 2);
        var ids = new ushort[count];
        for (var i = 0; i < ids.Length; i++)
        {
            ids[i] = BinaryPrimitives.ReadUInt16LittleEndian(bytes[(i * 2)..]);
        }

        return ids;
    }
}

/// <summary><c>SMB2_PREAUTH_INTEGRITY_CAPABILITIES</c>.</summary>
public sealed record PreauthIntegrityCapabilities : NegotiateContext
{
    public const ushort Type = 0x0001;

    public override ushort ContextType => Type;

    public IReadOnlyList<HashAlgorithmId> HashAlgorithms { get; init; } = [HashAlgorithmId.Sha512];

    public ReadOnlyMemory<byte> Salt { get; init; }

    internal override void EncodeData(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(PreauthIntegrityCapabilities), HashAlgorithms.Count));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(PreauthIntegrityCapabilities), Salt.Length));
        foreach (var algorithm in HashAlgorithms)
        {
            writer.WriteUInt16LittleEndian((ushort)algorithm);
        }

        writer.WriteBytes(Salt.Span);
    }
}

/// <summary><c>SMB2_ENCRYPTION_CAPABILITIES</c>.</summary>
public sealed record EncryptionCapabilities : NegotiateContext
{
    public const ushort Type = 0x0002;

    public override ushort ContextType => Type;

    /// <summary>In order of preference.</summary>
    public IReadOnlyList<CipherId> Ciphers { get; init; } = [];

    internal override void EncodeData(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(EncryptionCapabilities), Ciphers.Count));
        foreach (var cipher in Ciphers)
        {
            writer.WriteUInt16LittleEndian((ushort)cipher);
        }
    }
}

/// <summary><c>SMB2_SIGNING_CAPABILITIES</c>.</summary>
public sealed record SigningCapabilities : NegotiateContext
{
    public const ushort Type = 0x0008;

    public override ushort ContextType => Type;

    /// <summary>In order of preference.</summary>
    public IReadOnlyList<SigningAlgorithmId> Algorithms { get; init; } = [];

    internal override void EncodeData(WireWriter writer)
    {
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(SigningCapabilities), Algorithms.Count));
        foreach (var algorithm in Algorithms)
        {
            writer.WriteUInt16LittleEndian((ushort)algorithm);
        }
    }
}

/// <summary>The server name the client connects to (<c>SMB2_NETNAME_NEGOTIATE_CONTEXT_ID</c>).</summary>
public sealed record NetNameContext : NegotiateContext
{
    public const ushort Type = 0x0005;

    public override ushort ContextType => Type;

    public string Name { get; init; } = "";

    internal override void EncodeData(WireWriter writer) => writer.WriteBytes(Utf16.GetBytes(Name));
}

/// <summary>A context kept as raw data (transport, RDMA...).</summary>
public sealed record OtherNegotiateContext : NegotiateContext
{
    public const ushort TransportCapabilitiesType = 0x0006;
    public const ushort RdmaTransformCapabilitiesType = 0x0007;

    /// <summary>
    /// <c>SMB2_ACCEPT_TRANSPORT_LEVEL_SECURITY</c>, in the flags of SMB2_TRANSPORT_CAPABILITIES ([MS-SMB2] 2.2.3.1.5).
    /// </summary>
    public const uint AcceptTransportLevelSecurity = 0x0000_0001;

    public OtherNegotiateContext(ushort contextType, ReadOnlyMemory<byte> data)
    {
        ContextType = contextType;
        Data = data;
    }

    public override ushort ContextType { get; }

    public ReadOnlyMemory<byte> Data { get; }

    /// <summary>SMB2_TRANSPORT_CAPABILITIES with these flags ([MS-SMB2] 2.2.3.1.5).</summary>
    public static OtherNegotiateContext TransportCapabilities(uint flags)
    {
        var data = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(data, flags);
        return new OtherNegotiateContext(TransportCapabilitiesType, data);
    }

    /// <summary>
    /// The flags of an SMB2_TRANSPORT_CAPABILITIES context; <see langword="false"/> when its data is too short.
    /// </summary>
    public bool TryGetTransportFlags(out uint flags) =>
        BinaryPrimitives.TryReadUInt32LittleEndian(Data.Span, out flags);

    internal override void EncodeData(WireWriter writer) => writer.WriteBytes(Data.Span);
}

/// <summary>SMB2 NEGOTIATE Request ([MS-SMB2] 2.2.3).</summary>
public sealed record NegotiateRequest : RequestBody
{
    public const ushort StructureSize = 36;

    public override Command Command => Command.Negotiate;

    public SecurityMode SecurityMode { get; init; }

    public Capabilities Capabilities { get; init; }

    public Guid ClientGuid { get; init; }

    public IReadOnlyList<Dialect> Dialects { get; init; } = [];

    /// <summary>Sent only when 3.1.1 is offered.</summary>
    public IReadOnlyList<NegotiateContext> Contexts { get; init; } = [];

    /// <summary>
    /// The SMB2 dialects that an SMB1 NEGOTIATE ([MS-CIFS] 2.2.4.52.1) offers, as Windows clients open their
    /// connections ([MS-SMB2] 3.3.5.3): <see cref="Dialect.Wildcard"/> for <c>SMB 2.???</c>,
    /// <see cref="Dialect.Smb202"/> for <c>SMB 2.002</c>. Null for any other SMB1 message, and when there is none of
    /// them.
    /// </summary>
    public static NegotiateRequest? FromSmb1(ReadOnlySpan<byte> frame)
    {
        const byte CommandNegotiate = 0x72;
        const int HeaderSize = 32;

        // No parameter words, then the byte count.
        if (!frame.StartsWith(Header.Smb1ProtocolId) || frame.Length < HeaderSize + 3 || frame[4] != CommandNegotiate
            || frame[HeaderSize] != 0)
        {
            return null;
        }

        var strings = frame[(HeaderSize + 3)..];
        var length = BinaryPrimitives.ReadUInt16LittleEndian(frame[(HeaderSize + 1)..]);
        if (length > strings.Length)
        {
            return null;
        }

        var dialects = new List<Dialect>();
        strings = strings[..length];
        while (!strings.IsEmpty)
        {
            var end = strings.IndexOf((byte)0);
            var text = end < 0 ? strings : strings[..end];
            if (text.SequenceEqual("\u0002SMB 2.???"u8))
            {
                dialects.Add(Dialect.Wildcard);
            }
            else if (text.SequenceEqual("\u0002SMB 2.002"u8))
            {
                dialects.Add(Dialect.Smb202);
            }

            strings = end < 0 ? default : strings[(end + 1)..];
        }

        return dialects.Count == 0 ? null : new NegotiateRequest { Dialects = dialects };
    }

    internal override void EncodeBody(WireWriter writer)
    {
        var withContexts = Dialects.Contains(Dialect.Smb311) && Contexts.Count > 0;
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(NegotiateRequest), Dialects.Count));
        writer.WriteUInt16LittleEndian((ushort)SecurityMode);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteGuid(ClientGuid);
        var contextOffsetAt = writer.Length;
        writer.WriteUInt32LittleEndian(0); // NegotiateContextOffset
        writer.WriteUInt16LittleEndian(
            withContexts ? Body.UInt16(nameof(NegotiateRequest), Contexts.Count) : (ushort)0);
        writer.WriteUInt16LittleEndian(0);
        foreach (var dialect in Dialects)
        {
            writer.WriteUInt16LittleEndian((ushort)dialect);
        }

        if (withContexts)
        {
            Body.Align(writer, 8);
            Body.PatchUInt32(writer, contextOffsetAt, (uint)writer.Length);
            NegotiateContext.EncodeList(Contexts, writer);
        }
    }

    internal static NegotiateRequest DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(NegotiateRequest), StructureSize);
        var dialectCount = reader.ReadUInt16LittleEndian();
        var mode = (SecurityMode)reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        var capabilities = (Capabilities)reader.ReadUInt32LittleEndian();
        var guid = reader.ReadGuid();
        var contextOffset = reader.ReadUInt32LittleEndian();
        var contextCount = reader.ReadUInt16LittleEndian();
        reader.Skip(2);
        var dialects = Array.ConvertAll(NegotiateContext.ReadIds(ref reader, dialectCount), id => (Dialect)id);
        return new NegotiateRequest
        {
            SecurityMode = mode,
            Capabilities = capabilities,
            ClientGuid = guid,
            Dialects = dialects,
            Contexts = dialects.Contains(Dialect.Smb311) && contextCount > 0
                ? NegotiateContext.DecodeList(message, contextOffset, contextCount)
                : [],
        };
    }
}

/// <summary>SMB2 NEGOTIATE Response ([MS-SMB2] 2.2.4).</summary>
public sealed record NegotiateResponse : ResponseBody
{
    public const ushort StructureSize = 65;

    public SecurityMode SecurityMode { get; init; }

    public Dialect Dialect { get; init; } = Dialect.Smb202;

    public Guid ServerGuid { get; init; }

    public Capabilities Capabilities { get; init; }

    public uint MaxTransactSize { get; init; }

    public uint MaxReadSize { get; init; }

    public uint MaxWriteSize { get; init; }

    public FileTime SystemTime { get; init; }

    public FileTime ServerStartTime { get; init; }

    /// <summary>GSS token (usually SPNEGO <c>NegTokenInit2</c>); may be empty.</summary>
    public ReadOnlyMemory<byte> SecurityBuffer { get; init; }

    /// <summary>Present for dialect 3.1.1.</summary>
    public IReadOnlyList<NegotiateContext> Contexts { get; init; } = [];

    internal override void EncodeBody(WireWriter writer)
    {
        var withContexts = Dialect == Dialect.Smb311 && Contexts.Count > 0;
        writer.WriteUInt16LittleEndian(StructureSize);
        writer.WriteUInt16LittleEndian((ushort)SecurityMode);
        writer.WriteUInt16LittleEndian((ushort)Dialect);
        writer.WriteUInt16LittleEndian(
            withContexts ? Body.UInt16(nameof(NegotiateResponse), Contexts.Count) : (ushort)0);
        writer.WriteGuid(ServerGuid);
        writer.WriteUInt32LittleEndian((uint)Capabilities);
        writer.WriteUInt32LittleEndian(MaxTransactSize);
        writer.WriteUInt32LittleEndian(MaxReadSize);
        writer.WriteUInt32LittleEndian(MaxWriteSize);
        writer.WriteUInt64LittleEndian(SystemTime.Value);
        writer.WriteUInt64LittleEndian(ServerStartTime.Value);
        writer.WriteUInt16LittleEndian(SecurityBuffer.IsEmpty ? (ushort)0 : (ushort)(writer.Length + 8));
        writer.WriteUInt16LittleEndian(Body.UInt16(nameof(NegotiateResponse), SecurityBuffer.Length));
        var contextOffsetAt = writer.Length;
        writer.WriteUInt32LittleEndian(0);
        Body.WriteVariable(writer, SecurityBuffer.Span);
        if (withContexts)
        {
            Body.Align(writer, 8);
            Body.PatchUInt32(writer, contextOffsetAt, (uint)writer.Length);
            NegotiateContext.EncodeList(Contexts, writer);
        }
    }

    internal static NegotiateResponse DecodeBody(ReadOnlyMemory<byte> message, ref WireReader reader)
    {
        Body.ReadStructureSize(ref reader, nameof(NegotiateResponse), StructureSize);
        var mode = (SecurityMode)reader.ReadUInt16LittleEndian();
        var dialect = (Dialect)reader.ReadUInt16LittleEndian();
        var contextCount = reader.ReadUInt16LittleEndian();
        var response = new NegotiateResponse
        {
            SecurityMode = mode,
            Dialect = dialect,
            ServerGuid = reader.ReadGuid(),
            Capabilities = (Capabilities)reader.ReadUInt32LittleEndian(),
            MaxTransactSize = reader.ReadUInt32LittleEndian(),
            MaxReadSize = reader.ReadUInt32LittleEndian(),
            MaxWriteSize = reader.ReadUInt32LittleEndian(),
            SystemTime = new FileTime(reader.ReadUInt64LittleEndian()),
            ServerStartTime = new FileTime(reader.ReadUInt64LittleEndian()),
        };
        var bufferOffset = reader.ReadUInt16LittleEndian();
        var bufferLength = reader.ReadUInt16LittleEndian();
        var contextOffset = reader.ReadUInt32LittleEndian();
        if (dialect == Dialect.Smb311 && contextCount == 0)
        {
            throw Body.Invalid(
                nameof(NegotiateResponse), "NegotiateContextCount", "SMB 3.1.1 response without negotiate contexts");
        }

        return response with
        {
            SecurityBuffer = Body.SliceAt(nameof(NegotiateResponse), message, bufferOffset, bufferLength),
            Contexts = dialect == Dialect.Smb311
                ? NegotiateContext.DecodeList(message, contextOffset, contextCount)
                : [],
        };
    }
}
