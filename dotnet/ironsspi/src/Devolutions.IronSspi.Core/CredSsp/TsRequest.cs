using System.Formats.Asn1;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>A message of CredSSP, in either direction (MS-CSSP 2.2.1).</summary>
internal sealed record TsRequest
{
    /// <summary>The version that this library has.</summary>
    internal const uint CurrentVersion = 6;

    internal const int NonceLength = 32;

    internal uint Version { get; init; } = CurrentVersion;

    /// <summary>The token of the authentication.</summary>
    internal byte[]? Token { get; init; }

    /// <summary>The encrypted <see cref="TsCredentials"/>.</summary>
    internal byte[]? AuthInfo { get; init; }

    /// <summary>The encrypted proof that the sender knows the public key of the TLS session.</summary>
    internal byte[]? PublicKeyProof { get; init; }

    /// <summary>The <c>NTSTATUS</c> of a server that refuses the client.</summary>
    internal uint? ErrorCode { get; init; }

    /// <summary>What the client chose for the proofs.</summary>
    internal byte[]? Nonce { get; init; }

    internal byte[] Encode() => KerberosAsn.Write(writer =>
    {
        writer.WriteInteger(0, Version);
        if (Token is not null)
        {
            // A list, which has one token.
            using (writer.PushSequence(KerberosAsn.Tag(1)))
            using (writer.PushSequence())
            using (writer.PushSequence())
            {
                writer.WriteOctets(0, Token);
            }
        }

        WriteOptional(writer, 2, AuthInfo);
        WriteOptional(writer, 3, PublicKeyProof);
        if (ErrorCode is { } code)
        {
            // As the signed number that an NTSTATUS is: Windows writes it so.
            writer.WriteInteger(4, unchecked((int)code));
        }

        WriteOptional(writer, 5, Nonce);
    });

    /// <exception cref="Devolutions.IronMeta.Security.SecurityContextException">The message is malformed.</exception>
    internal static TsRequest Decode(ReadOnlyMemory<byte> message)
    {
        try
        {
            var fields = KerberosAsn.ReadSequence(message);

            // A later version may have more fields after these.
            return new TsRequest
            {
                Version = fields.ReadUInt32(0),
                Token = ReadToken(fields),
                AuthInfo = fields.ReadOptionalOctets(2),
                PublicKeyProof = fields.ReadOptionalOctets(3),
                ErrorCode = fields.ReadOptionalUInt32(4),
                Nonce = fields.ReadOptionalOctets(5),
            };
        }
        catch (Exception e) when (e is AsnContentException or WireFormatException)
        {
            throw SspiError.InvalidToken("a CredSSP message is malformed", e);
        }
    }

    /// <summary>Nothing of the tokens.</summary>
    public override string ToString() => $"{nameof(TsRequest)} {{ {nameof(Version)} = {Version} }}";

    /// <summary>The first token of the list: nothing has more.</summary>
    private static byte[]? ReadToken(AsnReader fields) => fields.HasField(1)
        ? fields.EnterSequence(1).ReadSequence().ReadOctets(0)
        : null;

    private static void WriteOptional(AsnWriter writer, int tag, byte[]? value)
    {
        if (value is not null)
        {
            writer.WriteOctets(tag, value);
        }
    }
}
