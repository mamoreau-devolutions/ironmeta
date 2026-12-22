using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronWmi.WinRm;

/// <summary>A message of CredSSP ([MS-CSSP] 2.2.1).</summary>
internal sealed record TsRequest
{
    /// <summary>The version of the protocol, of the client and of Windows since 2018.</summary>
    public const int CurrentVersion = 6;

    public int Version { get; init; } = CurrentVersion;

    /// <summary>The token of the authentication, without its framing.</summary>
    public byte[]? Token { get; init; }

    /// <summary>The encrypted <c>TSCredentials</c>.</summary>
    public byte[]? AuthInfo { get; init; }

    /// <summary>The encrypted proof that the sender knows the public key of the TLS session.</summary>
    public byte[]? PublicKeyProof { get; init; }

    /// <summary>The <c>NTSTATUS</c> of a server that refuses.</summary>
    public int ErrorCode { get; init; }

    /// <summary>What the client chose for the proofs.</summary>
    public byte[]? Nonce { get; init; }

    /// <summary>The <c>TSCredentials</c> of an account ([MS-CSSP] 2.2.1.2). The caller clears them.</summary>
    public static byte[] Credentials(NetworkCredential credential)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        byte[]? password = null;
        try
        {
            using (writer.PushSequence())
            {
                WriteField(writer, 0, credential.Domain);
                WriteField(writer, 1, credential.UserName);
                password = Encoding.Unicode.GetBytes(credential.Password);
                Write(writer, 2, password);
            }

            var account = writer.Encode();
            try
            {
                writer.Reset();
                using (writer.PushSequence())
                {
                    // 1 is a password.
                    Write(writer, 0, 1);
                    Write(writer, 1, account);
                }

                return writer.Encode();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(account);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);

            // Clears its buffer.
            writer.Reset();
        }

        static void WriteField(AsnWriter writer, int number, string text) =>
            Write(writer, number, Encoding.Unicode.GetBytes(text));
    }

    public byte[] Encode()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            Write(writer, 0, Version);
            if (Token is not null)
            {
                using (writer.PushSequence(Field(1)))
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    Write(writer, 0, Token);
                }
            }

            WriteOptional(writer, 2, AuthInfo);
            WriteOptional(writer, 3, PublicKeyProof);
            if (ErrorCode != 0)
            {
                Write(writer, 4, ErrorCode);
            }

            WriteOptional(writer, 5, Nonce);
        }

        return writer.Encode();
    }

    /// <summary>Reads a message.</summary>
    /// <exception cref="WinRmException">It is malformed.</exception>
    public static TsRequest Decode(ReadOnlyMemory<byte> message)
    {
        try
        {
            var outer = new AsnReader(message, AsnEncodingRules.BER);
            var fields = outer.ReadSequence();
            outer.ThrowIfNotEmpty();
            var version = fields.ReadSequence(Field(0));
            if (!version.TryReadInt32(out var number))
            {
                throw new AsnContentException();
            }

            var request = new TsRequest { Version = number };
            while (fields.HasData)
            {
                var tag = fields.PeekTag();
                if (tag.TagClass != TagClass.ContextSpecific)
                {
                    throw new AsnContentException();
                }

                var field = fields.ReadSequence(Field(tag.TagValue));
                switch (tag.TagValue)
                {
                    case 1:
                        // The list has one token.
                        request = request with { Token = field.ReadSequence().ReadSequence().ReadSequence(Field(0)).ReadOctetString() };
                        break;
                    case 2:
                        request = request with { AuthInfo = field.ReadOctetString() };
                        break;
                    case 3:
                        request = request with { PublicKeyProof = field.ReadOctetString() };
                        break;
                    case 4:
                        request = request with { ErrorCode = ReadStatus(field) };
                        break;
                    case 5:
                        request = request with { Nonce = field.ReadOctetString() };
                        break;
                    default:
                        // Of a later version.
                        break;
                }
            }

            return request;
        }
        catch (AsnContentException)
        {
            throw WinRmException.Protocol("malformed CredSSP message");
        }
    }

    /// <summary>The length of the message that starts here; null when more bytes are needed to tell.</summary>
    public static int? MessageLength(ReadOnlySpan<byte> start)
    {
        if (start.Length < 2)
        {
            return null;
        }

        var count = start[1] - 0x80;
        if (start[0] != 0x30 || count is 0 or > 3)
        {
            throw WinRmException.Protocol("malformed CredSSP message");
        }

        if (count < 0)
        {
            return 2 + start[1];
        }

        if (start.Length < 2 + count)
        {
            return null;
        }

        var length = 0;
        foreach (var octet in start.Slice(2, count))
        {
            length = (length << 8) | octet;
        }

        return 2 + count + length;
    }

    /// <summary>Some servers write an <c>NTSTATUS</c> as a negative number, others as a positive one.</summary>
    private static int ReadStatus(AsnReader field)
    {
        var status = field.ReadInteger();
        return status >= int.MinValue && status <= uint.MaxValue
            ? unchecked((int)(long)status)
            : throw new AsnContentException();
    }

    private static Asn1Tag Field(int number) => new(TagClass.ContextSpecific, number, isConstructed: true);

    private static void WriteOptional(AsnWriter writer, int number, byte[]? value)
    {
        if (value is not null)
        {
            Write(writer, number, value);
        }
    }

    private static void Write(AsnWriter writer, int number, ReadOnlySpan<byte> value)
    {
        using (writer.PushSequence(Field(number)))
        {
            writer.WriteOctetString(value);
        }
    }

    private static void Write(AsnWriter writer, int number, int value)
    {
        using (writer.PushSequence(Field(number)))
        {
            writer.WriteInteger(value);
        }
    }

    /// <summary>Nothing of the tokens.</summary>
    public override string ToString() => $"{nameof(TsRequest)} {{ {nameof(Version)} = {Version} }}";
}
