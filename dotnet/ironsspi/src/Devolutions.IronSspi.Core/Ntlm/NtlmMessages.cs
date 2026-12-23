using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>What the three messages of NTLM (MS-NLMP 2.2.1) have in common.</summary>
internal static class NtlmMessage
{
    internal const uint Negotiate = 1;
    internal const uint Challenge = 2;
    internal const uint Authenticate = 3;

    internal const int ChallengeLength = 8;
    internal const int VersionLength = 8;

    /// <summary>The length, the allocated length and the offset of a part of the payload.</summary>
    internal const int FieldLength = 8;

    /// <summary>
    /// The version of Windows that the messages name, as sspi-rs does: 10.0, build 17763, revision 15 of NTLMSSP.
    /// </summary>
    internal static ReadOnlySpan<byte> DefaultVersion => [0x0A, 0x00, 0x63, 0x45, 0x00, 0x00, 0x00, 0x0F];

    private static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;

    /// <summary>The type of an NTLM message; 0 when it is not one.</summary>
    internal static uint TypeOf(ReadOnlySpan<byte> message) =>
        message.Length >= Signature.Length + sizeof(uint) && message.StartsWith(Signature)
            ? BinaryPrimitives.ReadUInt32LittleEndian(message[Signature.Length..])
            : 0;

    /// <summary>Reads the signature and the type.</summary>
    internal static WireReader ReadHeader(ReadOnlySpan<byte> message, uint type)
    {
        if (TypeOf(message) != type)
        {
            throw new WireFormatException("the NTLM message is not of the expected type");
        }

        var reader = new WireReader(message);
        reader.Skip(Signature.Length + sizeof(uint));
        return reader;
    }

    internal static WireWriter WriteHeader(uint type)
    {
        var writer = new WireWriter();
        writer.WriteBytes(Signature);
        writer.WriteUInt32LittleEndian(type);
        return writer;
    }

    /// <summary>Reads the place of a part of the payload, and returns that part.</summary>
    internal static ReadOnlyMemory<byte> ReadField(ref WireReader reader, ReadOnlyMemory<byte> message)
    {
        var length = reader.ReadUInt16LittleEndian();
        reader.Skip(sizeof(ushort));
        var offset = reader.ReadUInt32LittleEndian();
        if (length == 0)
        {
            return default;
        }

        if (offset > message.Length || length > message.Length - offset)
        {
            throw new WireFormatException("a field of the NTLM message lies outside of it");
        }

        return message.Slice((int)offset, length);
    }

    /// <summary>Writes the place of a part of the payload, and moves the offset past it.</summary>
    internal static void WriteField(WireWriter writer, ReadOnlySpan<byte> value, ref int offset)
    {
        // Our own names have a limit, so only a server's can be too long.
        if (value.Length > ushort.MaxValue)
        {
            throw new WireFormatException("a field of the NTLM message would be too long");
        }

        writer.WriteUInt16LittleEndian((ushort)value.Length);
        writer.WriteUInt16LittleEndian((ushort)value.Length);
        writer.WriteUInt32LittleEndian((uint)offset);
        offset += value.Length;
    }
}

/// <summary>The client's first message (MS-NLMP 2.2.1.1), without what a server ignores.</summary>
internal static class NegotiateMessage
{
    private const int PayloadOffset = 32 + NtlmMessage.VersionLength;

    /// <summary>Encodes the message.</summary>
    /// <param name="flags">The flags.</param>
    /// <param name="workstation">The name of the client's computer in its OEM character set.</param>
    internal static byte[] Encode(NtlmFlags flags, ReadOnlySpan<byte> workstation)
    {
        var writer = NtlmMessage.WriteHeader(NtlmMessage.Negotiate);
        writer.WriteUInt32LittleEndian((uint)flags);
        var offset = PayloadOffset;
        NtlmMessage.WriteField(writer, default, ref offset);
        NtlmMessage.WriteField(writer, workstation, ref offset);
        writer.WriteBytes(NtlmMessage.DefaultVersion);
        writer.WriteBytes(workstation);
        return writer.ToArray();
    }

    /// <summary>Reads the flags, all that a server uses.</summary>
    internal static NtlmFlags Decode(ReadOnlySpan<byte> message)
    {
        const NtlmFlags needed = NtlmFlags.RequestTarget | NtlmFlags.Ntlm | NtlmFlags.Unicode;
        var reader = NtlmMessage.ReadHeader(message, NtlmMessage.Negotiate);
        var flags = (NtlmFlags)reader.ReadUInt32LittleEndian();
        if ((flags & needed) != needed)
        {
            throw new WireFormatException("the client's NTLM NEGOTIATE message lacks a flag that is needed");
        }

        reader.Skip(2 * NtlmMessage.FieldLength);
        if (flags.HasFlag(NtlmFlags.Version))
        {
            reader.Skip(NtlmMessage.VersionLength);
        }

        return flags;
    }
}

/// <summary>The server's message (MS-NLMP 2.2.1.2).</summary>
internal sealed class ChallengeMessage
{
    private const int PayloadOffset = 48 + NtlmMessage.VersionLength;

    internal required NtlmFlags Flags { get; init; }

    internal required ReadOnlyMemory<byte> ServerChallenge { get; init; }

    internal required ReadOnlyMemory<byte> TargetInfo { get; init; }

    internal byte[] Encode()
    {
        var writer = NtlmMessage.WriteHeader(NtlmMessage.Challenge);
        var offset = PayloadOffset;
        NtlmMessage.WriteField(writer, default, ref offset);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteBytes(ServerChallenge.Span);
        writer.WriteZeros(8);
        NtlmMessage.WriteField(writer, TargetInfo.Span, ref offset);
        writer.WriteBytes(NtlmMessage.DefaultVersion);
        writer.WriteBytes(TargetInfo.Span);
        return writer.ToArray();
    }

    internal static ChallengeMessage Decode(ReadOnlyMemory<byte> message)
    {
        var reader = NtlmMessage.ReadHeader(message.Span, NtlmMessage.Challenge);
        _ = NtlmMessage.ReadField(ref reader, message);
        var flags = (NtlmFlags)reader.ReadUInt32LittleEndian();
        var position = reader.Position;
        reader.Skip(NtlmMessage.ChallengeLength);
        var challenge = message.Slice(position, NtlmMessage.ChallengeLength);
        reader.Skip(8);
        var targetInfo = NtlmMessage.ReadField(ref reader, message);
        if (flags.HasFlag(NtlmFlags.Version))
        {
            reader.Skip(NtlmMessage.VersionLength);
        }

        return new ChallengeMessage { Flags = flags, ServerChallenge = challenge, TargetInfo = targetInfo };
    }
}

/// <summary>The client's second message (MS-NLMP 2.2.1.3).</summary>
internal sealed class AuthenticateMessage
{
    internal const int MicLength = 16;

    private const int HeaderLength = 64;
    private const int PayloadOffset = HeaderLength + NtlmMessage.VersionLength + MicLength;

    internal required NtlmFlags Flags { get; init; }

    internal required string Domain { get; init; }

    internal required string User { get; init; }

    internal string Workstation { get; init; } = string.Empty;

    internal ReadOnlyMemory<byte> LmResponse { get; init; }

    internal required ReadOnlyMemory<byte> NtResponse { get; init; }

    /// <summary>The session key, encrypted; empty when the client did not choose one.</summary>
    internal ReadOnlyMemory<byte> EncryptedSessionKey { get; init; }

    /// <summary>
    /// Where the MIC is in this message, if it has one: <see cref="AvId.Flags"/> in the NT response tells.
    /// </summary>
    internal int MicOffset { get; init; } = HeaderLength + NtlmMessage.VersionLength;

    /// <summary>Encodes the message, with zeros as its MIC.</summary>
    internal byte[] Encode()
    {
        var domain = Utf16.GetBytes(Domain);
        var user = Utf16.GetBytes(User);
        var workstation = Utf16.GetBytes(Workstation);

        // The payload is in another order than the fields.
        var domainOffset = PayloadOffset;
        var userOffset = domainOffset + domain.Length;
        var workstationOffset = userOffset + user.Length;
        var lmOffset = workstationOffset + workstation.Length;
        var ntOffset = lmOffset + LmResponse.Length;
        var keyOffset = ntOffset + NtResponse.Length;

        var writer = NtlmMessage.WriteHeader(NtlmMessage.Authenticate);
        NtlmMessage.WriteField(writer, LmResponse.Span, ref lmOffset);
        NtlmMessage.WriteField(writer, NtResponse.Span, ref ntOffset);
        NtlmMessage.WriteField(writer, domain, ref domainOffset);
        NtlmMessage.WriteField(writer, user, ref userOffset);
        NtlmMessage.WriteField(writer, workstation, ref workstationOffset);
        NtlmMessage.WriteField(writer, EncryptedSessionKey.Span, ref keyOffset);
        writer.WriteUInt32LittleEndian((uint)Flags);
        writer.WriteBytes(NtlmMessage.DefaultVersion);
        writer.WriteZeros(MicLength);
        writer.WriteBytes(domain);
        writer.WriteBytes(user);
        writer.WriteBytes(workstation);
        writer.WriteBytes(LmResponse.Span);
        writer.WriteBytes(NtResponse.Span);
        writer.WriteBytes(EncryptedSessionKey.Span);
        return writer.ToArray();
    }

    internal static AuthenticateMessage Decode(ReadOnlyMemory<byte> message)
    {
        var reader = NtlmMessage.ReadHeader(message.Span, NtlmMessage.Authenticate);
        var lmResponse = NtlmMessage.ReadField(ref reader, message);
        var ntResponse = NtlmMessage.ReadField(ref reader, message);
        var domain = NtlmMessage.ReadField(ref reader, message);
        var user = NtlmMessage.ReadField(ref reader, message);

        // The workstation's name, which nothing uses or proves.
        reader.Skip(NtlmMessage.FieldLength);
        var key = NtlmMessage.ReadField(ref reader, message);
        var flags = (NtlmFlags)reader.ReadUInt32LittleEndian();
        if (!flags.HasFlag(NtlmFlags.Unicode))
        {
            throw new WireFormatException("the names of the NTLM AUTHENTICATE message are not in Unicode");
        }

        if (key.Length != (flags.HasFlag(NtlmFlags.KeyExchange) ? NtlmComputations.KeyLength : 0))
        {
            throw new WireFormatException("the session key of the NTLM AUTHENTICATE message does not have the expected size");
        }

        if (flags.HasFlag(NtlmFlags.Version))
        {
            reader.Skip(NtlmMessage.VersionLength);
        }

        return new AuthenticateMessage
        {
            Flags = flags,
            LmResponse = lmResponse,
            NtResponse = ntResponse,
            Domain = Utf16.GetString(domain.Span),
            User = Utf16.GetString(user.Span),
            EncryptedSessionKey = key,
            MicOffset = reader.Position,
        };
    }
}
