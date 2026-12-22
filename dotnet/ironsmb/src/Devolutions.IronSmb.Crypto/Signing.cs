using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Crypto;

/// <summary>A message signing algorithm.</summary>
public enum SigningAlgorithm
{
    /// <summary>SMB 2.0.2 and 2.1.</summary>
    HmacSha256,

    /// <summary>SMB 3.0, 3.0.2, and 3.1.1 by default.</summary>
    AesCmac,

    /// <summary>SMB 3.1.1 with the signing capabilities context.</summary>
    AesGmac,
}

public static class SigningAlgorithms
{
    /// <summary>
    /// The algorithm of a dialect, with the one negotiated through the 3.1.1 signing context if any.
    /// </summary>
    public static SigningAlgorithm ForDialect(Dialect dialect, SigningAlgorithmId? negotiated)
    {
        if (!dialect.IsSmb3())
        {
            return SigningAlgorithm.HmacSha256;
        }

        return dialect == Dialect.Smb311 && negotiated is { } id && FromId(id) is { } algorithm
            ? algorithm
            : SigningAlgorithm.AesCmac;
    }

    public static SigningAlgorithmId Id(this SigningAlgorithm algorithm) => algorithm switch
    {
        SigningAlgorithm.HmacSha256 => SigningAlgorithmId.HmacSha256,
        SigningAlgorithm.AesCmac => SigningAlgorithmId.AesCmac,
        SigningAlgorithm.AesGmac => SigningAlgorithmId.AesGmac,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    public static SigningAlgorithm? FromId(SigningAlgorithmId id) => id switch
    {
        SigningAlgorithmId.HmacSha256 => SigningAlgorithm.HmacSha256,
        SigningAlgorithmId.AesCmac => SigningAlgorithm.AesCmac,
        SigningAlgorithmId.AesGmac => SigningAlgorithm.AesGmac,
        _ => null,
    };
}

/// <summary>
/// A key and algorithm that sign and verify SMB2 messages ([MS-SMB2] 3.1.4.1, 3.1.5.1). Safe to use from several
/// threads.
/// </summary>
public sealed class Signer : IDisposable
{
    private const int KeySize = 16;
    private const int SignatureSize = 16;

    private readonly SecretKey _key;

    /// <summary>
    /// <paramref name="key"/> is the session key for HMAC-SHA256 (padded or truncated to 16 bytes) or the derived
    /// signing key.
    /// </summary>
    public Signer(SigningAlgorithm algorithm, ReadOnlySpan<byte> key)
    {
        Algorithm = algorithm;
        var bytes = new byte[KeySize];
        key[..Math.Min(key.Length, KeySize)].CopyTo(bytes);
        _key = new SecretKey(bytes);
    }

    public SigningAlgorithm Algorithm { get; }

    /// <summary>
    /// Computes the signature of <paramref name="message"/> (one message of a compound, padding included) and writes it
    /// to the header. The caller sets <see cref="HeaderFlags.Signed"/> beforehand.
    /// </summary>
    public void Sign(Span<byte> message)
    {
        if (message.Length < Header.Size)
        {
            throw new ArgumentException("shorter than an SMB2 header", nameof(message));
        }

        Span<byte> signature = stackalloc byte[SignatureSize];
        Compute(message, signature);
        signature.CopyTo(message[Header.SignatureOffset..]);
    }

    /// <summary>Checks the signature of <paramref name="message"/>.</summary>
    public bool Verify(ReadOnlySpan<byte> message)
    {
        if (message.Length < Header.Size)
        {
            return false;
        }

        Span<byte> signature = stackalloc byte[SignatureSize];
        Compute(message, signature);
        return CryptographicOperations.FixedTimeEquals(
            signature, message.Slice(Header.SignatureOffset, SignatureSize));
    }

    public void Dispose() => _key.Clear();

    public override string ToString() => $"Signer({Algorithm})";

    private void Compute(ReadOnlySpan<byte> message, Span<byte> signature)
    {
        // The signature is computed with a zeroed signature field.
        Span<byte> header = stackalloc byte[Header.Size];
        message[..Header.Size].CopyTo(header);
        header.Slice(Header.SignatureOffset, SignatureSize).Clear();
        var body = message[Header.Size..];
        switch (Algorithm)
        {
            case SigningAlgorithm.HmacSha256:
                Span<byte> hash = stackalloc byte[HMACSHA256.HashSizeInBytes];
                using (var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _key.Bytes))
                {
                    hmac.AppendData(header);
                    hmac.AppendData(body);
                    hmac.GetHashAndReset(hash);
                }

                hash[..SignatureSize].CopyTo(signature);
                break;
            case SigningAlgorithm.AesCmac:
                AesCmac.Compute(_key.Bytes, header, body, signature);
                break;
            default:
                Gmac(header, body, signature);
                break;
        }

        _key.ThrowIfCleared(this);
    }

    private void Gmac(ReadOnlySpan<byte> header, ReadOnlySpan<byte> body, Span<byte> signature)
    {
        var flags = (HeaderFlags)BinaryPrimitives.ReadUInt32LittleEndian(header[Header.FlagsOffset..]);
        var command = (Command)BinaryPrimitives.ReadUInt16LittleEndian(header[Header.CommandOffset..]);
        var role = ((flags & HeaderFlags.ServerToRedir) != 0 ? 1u : 0) | (command == Command.Cancel ? 2u : 0);
        Span<byte> nonce = stackalloc byte[12];
        header.Slice(Header.MessageIdOffset, 8).CopyTo(nonce);
        BinaryPrimitives.WriteUInt32LittleEndian(nonce[8..], role);

        // GMAC is GCM over additional data only, which .NET takes in one piece.
        var length = header.Length + body.Length;
        var data = ArrayPool<byte>.Shared.Rent(length);
        try
        {
            header.CopyTo(data);
            body.CopyTo(data.AsSpan(header.Length));
            using var aes = new AesGcm(_key.Bytes, SignatureSize);
            aes.Encrypt(nonce, [], [], signature, data.AsSpan(0, length));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(data);
        }
    }
}
