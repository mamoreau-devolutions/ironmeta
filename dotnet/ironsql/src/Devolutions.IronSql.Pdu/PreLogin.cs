using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The <c>B_FENCRYPTION</c> negotiation value.</summary>
public enum PreLoginEncryption : byte
{
    /// <summary>Available but off: only the login packet is encrypted.</summary>
    Off = 0,

    /// <summary>Available and on.</summary>
    On = 1,

    /// <summary>Not available.</summary>
    NotSupported = 2,

    /// <summary>Required.</summary>
    Required = 3,
}

/// <summary>A product version, as the <c>VERSION</c> option carries it.</summary>
public readonly record struct PreLoginVersion(byte Major, byte Minor, ushort Build, ushort SubBuild = 0)
{
    public override string ToString() => $"{Major}.{Minor}.{Build}.{SubBuild}";
}

/// <summary>Client trace identifiers (the <c>TRACEID</c> option).</summary>
public sealed record TraceId(Guid ConnectionId, Guid ActivityId, uint ActivitySequence);

/// <summary>PRELOGIN ([MS-TDS] 2.2.6.5), sent by the client and answered by the server in the same form.</summary>
public sealed class PreLogin
{
    private const string Name = "PRELOGIN";
    private const byte ClientCertFlag = 0x80;
    private const byte ReservedFlag = 0x20;

    private const byte OptionVersion = 0x00;
    private const byte OptionEncryption = 0x01;
    private const byte OptionInstance = 0x02;
    private const byte OptionThreadId = 0x03;
    private const byte OptionMars = 0x04;
    private const byte OptionTraceId = 0x05;
    private const byte OptionFedAuthRequired = 0x06;
    private const byte OptionNonce = 0x07;
    private const byte OptionTerminator = 0xFF;

    public PreLoginVersion Version { get; set; }

    public PreLoginEncryption Encryption { get; set; } = PreLoginEncryption.On;

    /// <summary>Whether <c>ENCRYPT_CLIENT_CERT</c> is set.</summary>
    public bool ClientCert { get; set; }

    /// <summary>The instance name (client), or whether it matches (server: 0 or 1).</summary>
    public byte[]? Instance { get; set; }

    public uint? ThreadId { get; set; }

    public bool Mars { get; set; }

    public TraceId? TraceId { get; set; }

    /// <summary><c>B_FEDAUTHREQUIRED</c>, when the option is present.</summary>
    public bool? FedAuthRequired { get; set; }

    /// <summary>32 bytes, when present.</summary>
    public byte[]? Nonce { get; set; }

    /// <summary>In a server's answer, whether it is not the instance asked for.</summary>
    public bool InstanceMismatch => Instance is [1, ..];

    public static PreLogin Decode(ReadOnlySpan<byte> message)
    {
        var preLogin = new PreLogin { Encryption = PreLoginEncryption.NotSupported };
        var hasVersion = false;
        var headers = new TdsReader(message);
        while (true)
        {
            var token = headers.ReadByte();
            if (token == OptionTerminator)
            {
                break;
            }

            int offset = headers.ReadUInt16BigEndian();
            int length = headers.ReadUInt16BigEndian();
            if (offset + length > message.Length)
            {
                throw new WireFormatException($"{Name}: option data out of bounds");
            }

            var data = message.Slice(offset, length);
            var reader = new TdsReader(data).Split(length);
            switch (token)
            {
                case OptionVersion:
                    hasVersion = true;
                    preLogin.Version = new PreLoginVersion(
                        reader.ReadByte(),
                        reader.ReadByte(),
                        reader.ReadUInt16BigEndian(),
                        reader.Remaining >= 2 ? reader.ReadUInt16() : (ushort)0);
                    break;
                case OptionEncryption:
                    var value = reader.ReadByte();
                    preLogin.Encryption = (PreLoginEncryption)(value & ~(ClientCertFlag | ReservedFlag));
                    if (!Enum.IsDefined(preLogin.Encryption))
                    {
                        throw new WireFormatException($"{Name}: unknown B_FENCRYPTION 0x{value:x}");
                    }

                    preLogin.ClientCert = (value & ClientCertFlag) != 0;
                    break;
                case OptionInstance:
                    preLogin.Instance = data.ToArray();
                    break;
                case OptionThreadId:
                    if (length >= 4)
                    {
                        preLogin.ThreadId = reader.ReadUInt32();
                    }

                    break;
                case OptionMars:
                    preLogin.Mars = data is [1, ..];
                    break;
                case OptionTraceId:
                    preLogin.TraceId = new TraceId(
                        new Guid(reader.ReadBytes(16)),
                        new Guid(reader.ReadBytes(16)),
                        reader.ReadUInt32());
                    break;
                case OptionFedAuthRequired:
                    preLogin.FedAuthRequired = data is [1, ..];
                    break;
                case OptionNonce:
                    preLogin.Nonce = reader.ReadBytes(32).ToArray();
                    break;
                default:
                    // Unknown options are skipped, for forward compatibility.
                    break;
            }
        }

        return hasVersion ? preLogin : throw new WireFormatException($"{Name}: no VERSION option");
    }

    public byte[] Encode()
    {
        var options = Options();

        // Each option header takes 5 bytes; the terminator takes 1.
        var offset = (options.Count * 5) + 1;
        var writer = new WireWriter();
        foreach (var (token, data) in options)
        {
            writer.WriteByte(token);
            writer.WriteUInt16BigEndian(TdsStrings.ToUInt16(offset, Name, "PL_OFFSET"));
            writer.WriteUInt16BigEndian(TdsStrings.ToUInt16(data.Length, Name, "PL_OPTION_LENGTH"));
            offset += data.Length;
        }

        writer.WriteByte(OptionTerminator);
        foreach (var (_, data) in options)
        {
            writer.WriteBytes(data);
        }

        return writer.ToArray();
    }

    private List<(byte Token, byte[] Data)> Options()
    {
        var version = new byte[6];
        version[0] = Version.Major;
        version[1] = Version.Minor;
        BinaryPrimitives.WriteUInt16BigEndian(version.AsSpan(2), Version.Build);
        BinaryPrimitives.WriteUInt16LittleEndian(version.AsSpan(4), Version.SubBuild);

        var options = new List<(byte, byte[])>(8)
        {
            (OptionVersion, version),
            (OptionEncryption, [(byte)((byte)Encryption | (ClientCert ? ClientCertFlag : 0))]),
        };

        if (Instance is { } instance)
        {
            options.Add((OptionInstance, instance is [.., 0] ? instance : [.. instance, 0]));
        }

        if (ThreadId is { } threadId)
        {
            var data = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(data, threadId);
            options.Add((OptionThreadId, data));
        }

        options.Add((OptionMars, [Mars ? (byte)1 : (byte)0]));

        if (TraceId is { } trace)
        {
            var data = new byte[36];
            trace.ConnectionId.TryWriteBytes(data);
            trace.ActivityId.TryWriteBytes(data.AsSpan(16));
            BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(32), trace.ActivitySequence);
            options.Add((OptionTraceId, data));
        }

        if (FedAuthRequired is { } required)
        {
            options.Add((OptionFedAuthRequired, [required ? (byte)1 : (byte)0]));
        }

        if (Nonce is { } nonce)
        {
            options.Add((OptionNonce, nonce));
        }

        return options;
    }
}
