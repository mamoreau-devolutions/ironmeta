using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>
/// The protection of the packets of an association, once authenticated (MS-RPCE 3.3.1.5.2.2): of the client's and, on the
/// other side, of the server's.
/// </summary>
public sealed class PacketProtection : IDisposable
{
    private readonly ISecurityContext _context;

    /// <param name="signHeader">
    /// Both sides support header signing: the signature covers the PDU header and the <c>sec_trailer</c>.
    /// </param>
    public PacketProtection(ISecurityContext context, AuthType authType, AuthLevel level, bool signHeader)
    {
        _context = context;
        AuthType = authType;
        Level = level;
        SignsHeader = signHeader;
        TokenSize = level switch
        {
            AuthLevel.PacketPrivacy => context.Sizes.SecurityTrailer,
            AuthLevel.PacketIntegrity => context.Sizes.MaxSignature,
            _ => 0,
        };
    }

    public AuthType AuthType { get; }

    public AuthLevel Level { get; }

    public bool SignsHeader { get; }

    /// <summary>Whether requests and responses are signed, at least.</summary>
    public bool ProtectsPackets => Level >= AuthLevel.PacketIntegrity;

    /// <summary>The size of the token of a protected PDU; 0 below packet integrity.</summary>
    public int TokenSize { get; }

    /// <summary>
    /// NTLM signs the header and the trailer whether or not header signing was negotiated, as Windows does, also when SPNEGO
    /// chose it; Kerberos only with it.
    /// </summary>
    private bool CoversHeader => SignsHeader || _context.PackageName == "NTLM";

    /// <summary>A verifier with an empty token of the right size, for <see cref="Protect"/> to fill in.</summary>
    public AuthVerifier CreateVerifier(byte padLength, uint contextId = 0) => new()
    {
        AuthType = AuthType,
        AuthLevel = Level,
        PadLength = padLength,
        ContextId = contextId,
        Token = new byte[TokenSize],
    };

    /// <summary>Signs, and encrypts under packet privacy, an encoded request, response or fault, in place.</summary>
    /// <param name="headerLength">The size of its header, up to the stub data.</param>
    public void Protect(Span<byte> pdu, int headerLength)
    {
        var trailer = TrailerOffset(pdu, headerLength);
        var end = trailer + PduHeader.SecTrailerSize;
        var token = Level == AuthLevel.PacketPrivacy
            ? CoversHeader
                ? _context.Seal(pdu[..headerLength], pdu[headerLength..trailer], pdu[trailer..end])
                : _context.Seal(default, pdu[headerLength..trailer], default)
            : _context.Sign(CoversHeader ? pdu[..end] : pdu[headerLength..trailer]);
        if (token.Length != pdu.Length - end)
        {
            // The length is in the header, which may be signed: it cannot change now.
            throw new InvalidOperationException(
                $"the {_context.PackageName} token has {token.Length} bytes instead of {pdu.Length - end}");
        }

        token.CopyTo(pdu[end..]);
    }

    /// <summary>Checks, and decrypts under packet privacy, a received request, response or fault, in place.</summary>
    public void Unprotect(Span<byte> pdu, int headerLength)
    {
        var trailer = TrailerOffset(pdu, headerLength);
        var end = trailer + PduHeader.SecTrailerSize;
        var token = pdu[end..];
        if (Level != AuthLevel.PacketPrivacy)
        {
            _context.VerifySignature(CoversHeader ? pdu[..end] : pdu[headerLength..trailer], token);
        }
        else if (CoversHeader)
        {
            _context.Unseal(pdu[..headerLength], pdu[headerLength..trailer], pdu[trailer..end], token);
        }
        else
        {
            _context.Unseal(default, pdu[headerLength..trailer], default, token);
        }
    }

    public void Dispose() => _context.Dispose();

    private static int TrailerOffset(ReadOnlySpan<byte> pdu, int headerLength)
    {
        if (pdu.Length < PduHeader.Size)
        {
            throw new WireFormatException("the RPC PDU is too short");
        }

        var authLength = BinaryPrimitives.ReadUInt16LittleEndian(pdu[PduHeader.AuthLengthOffset..]);
        return RpcPdu.SecTrailerOffset(pdu.Length, authLength) is { } offset && offset >= headerLength
            ? offset
            : throw new WireFormatException($"auth_length {authLength} does not fit the RPC PDU");
    }
}
