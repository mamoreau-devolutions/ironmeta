using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// Message protection (RFC 4121 4.2), in the layout that Windows gives to SSPI (MS-KILE 3.4.5.4.1): the encrypted
/// message is rotated so that everything but the data comes first, and the data keeps its place.
/// </summary>
internal sealed class KerberosProtection : IDisposable
{
    internal const int HeaderLength = 16;

    /// <summary>The bytes that the DCE style adds to the data before its encryption, the size of a block.</summary>
    internal const int DceExtraCount = 16;

    private const ushort SignatureToken = 0x0404;
    private const ushort WrapToken = 0x0504;

    private const byte SentByAcceptor = 1;
    private const byte Sealed = 2;
    private const byte AcceptorSubkey = 4;

    private const int ExtraCountOffset = 4;
    private const int RotationOffset = 6;
    private const int SequenceOffset = 8;

    private readonly KerberosKey _key;
    private readonly bool _isClient;
    private readonly byte _flags;
    private readonly int _extraCount;
    private ulong _sending;
    private ulong _receiving;

    /// <param name="key">Of both directions, to be disposed with this.</param>
    /// <param name="hasAcceptorSubkey">Whether the key is one that the server chose.</param>
    /// <param name="sending">The number of the first message to send, which the peer was told.</param>
    /// <param name="receiving">The number of the first message to receive.</param>
    internal KerberosProtection(
        KerberosKey key, bool isClient, bool hasAcceptorSubkey, uint sending, uint receiving, bool isDceStyle)
    {
        _key = key;
        _isClient = isClient;
        _flags = (byte)((isClient ? 0 : SentByAcceptor) | (hasAcceptorSubkey ? AcceptorSubkey : 0));
        _sending = sending;
        _receiving = receiving;
        _extraCount = isDceStyle ? DceExtraCount : 0;
    }

    internal SecuritySizes Sizes => new(
        HeaderLength + _key.Type.MacLength, HeaderLength + _key.Overhead + _extraCount + HeaderLength, 0);

    internal byte[] GetSessionKey() => _key.Value.ToArray();

    /// <summary>Encrypts the data in place, and returns the token for it.</summary>
    internal byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix)
    {
        const int start = EncryptionType.BlockLength;
        Span<byte> header = stackalloc byte[HeaderLength];
        WriteHeader(header, WrapToken, Sealed, _extraCount, _sending++);

        // The random block, the data, the extra bytes, the header as it is here, and the MAC.
        var message = new byte[checked(_key.Overhead + data.Length + _extraCount + HeaderLength)];
        try
        {
            data.CopyTo(message.AsSpan(start));
            header.CopyTo(message.AsSpan(start + data.Length + _extraCount));
            _key.Encrypt(_isClient ? KeyUsage.InitiatorSeal : KeyUsage.AcceptorSeal, message, prefix, data.Length, suffix);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(message);
            throw;
        }

        // Those who undo the rotation add the extra count to the one in the header, which is wrong, but what Windows
        // does.
        BinaryPrimitives.WriteUInt16BigEndian(header[RotationOffset..], (ushort)(HeaderLength + _key.Type.MacLength));
        message.AsSpan(start, data.Length).CopyTo(data);
        return [.. header, .. message.AsSpan(start + data.Length), .. message.AsSpan(0, start)];
    }

    /// <summary>
    /// Decrypts the data in place, and checks the token. The data is not to be used when that fails.
    /// </summary>
    internal void Unseal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token)
    {
        if (token.Length < HeaderLength)
        {
            throw SspiError.MessageAltered("the token of a message is too short");
        }

        byte[] body = [.. token[HeaderLength..], .. data];
        try
        {
            var clear = Decrypt(prefix, body, suffix, token[..HeaderLength]);
            if (clear.Length != data.Length)
            {
                throw SspiError.MessageAltered("a message does not have the expected length");
            }

            clear.CopyTo(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    internal byte[] Sign(ReadOnlySpan<byte> data)
    {
        Span<byte> header = stackalloc byte[HeaderLength];
        WriteHeader(header, SignatureToken, 0, 0xFFFF, _sending++);
        header[RotationOffset..SequenceOffset].Fill(0xFF);
        return [.. header, .. _key.ComputeChecksum(_isClient ? KeyUsage.InitiatorSign : KeyUsage.AcceptorSign, data, header)];
    }

    internal void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        CheckSignature(data, token);
        CheckSequence(token);
    }

    /// <summary>
    /// Checks the peer's signature of SPNEGO's list of mechanisms. Windows gives it the number 0, and none of its
    /// messages; others count it.
    /// </summary>
    internal void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature)
    {
        CheckSignature(list, signature);
        if (ReadSequence(signature) == _receiving)
        {
            _receiving++;
        }
    }

    internal byte[] Wrap(ReadOnlySpan<byte> data)
    {
        var encrypted = data.ToArray();
        return [.. Seal(default, encrypted, default), .. encrypted];
    }

    internal byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted)
    {
        if (token.Length < HeaderLength)
        {
            throw SspiError.MessageAltered("a message is too short");
        }

        var header = token[..HeaderLength];
        var body = token[HeaderLength..].ToArray();
        encrypted = (header[2] & Sealed) != 0;
        if (!encrypted)
        {
            return UnwrapSigned(header, body);
        }

        try
        {
            return Decrypt(default, body, default, header).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }
    }

    public void Dispose() => _key.Dispose();

    /// <summary>The data of an encrypted message, which is decrypted in place.</summary>
    private Span<byte> Decrypt(ReadOnlySpan<byte> prefix, Span<byte> body, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> header)
    {
        CheckHeader(header, WrapToken, Sealed);
        var extraCount = BinaryPrimitives.ReadUInt16BigEndian(header[ExtraCountOffset..]);
        var rotation = BinaryPrimitives.ReadUInt16BigEndian(header[RotationOffset..]);
        var length = body.Length - _key.Overhead - HeaderLength - extraCount;
        if (length < 0)
        {
            throw SspiError.MessageAltered("an encrypted message is too short");
        }

        RotateLeft(body, rotation + extraCount);
        var usage = _isClient ? KeyUsage.AcceptorSeal : KeyUsage.InitiatorSeal;
        var clear = _key.Decrypt(usage, body, prefix, length, suffix);

        // The header in the message is the only proof for the one outside, but for the rotation, which is 0 there.
        Span<byte> expected = stackalloc byte[HeaderLength];
        header.CopyTo(expected);
        expected[RotationOffset..SequenceOffset].Clear();
        if (!CryptographicOperations.FixedTimeEquals(expected, clear[^HeaderLength..]))
        {
            throw SspiError.MessageAltered("the token of a message was altered");
        }

        CheckSequence(header);
        return clear[..length];
    }

    /// <summary>A message that is only signed: the data, then its checksum (RFC 4121 4.2.4).</summary>
    private byte[] UnwrapSigned(ReadOnlySpan<byte> header, byte[] body)
    {
        CheckHeader(header, WrapToken, 0);
        var checksumLength = BinaryPrimitives.ReadUInt16BigEndian(header[ExtraCountOffset..]);
        if (checksumLength != _key.Type.MacLength || body.Length < checksumLength)
        {
            throw SspiError.MessageAltered("the checksum of a message does not have the expected length");
        }

        RotateLeft(body, BinaryPrimitives.ReadUInt16BigEndian(header[RotationOffset..]));
        Span<byte> signed = stackalloc byte[HeaderLength];
        header.CopyTo(signed);
        signed[ExtraCountOffset..SequenceOffset].Clear();
        var data = body.AsSpan(..^checksumLength);
        var usage = _isClient ? KeyUsage.AcceptorSeal : KeyUsage.InitiatorSeal;
        if (!_key.VerifyChecksum(usage, body.AsSpan(data.Length), data, signed))
        {
            throw SspiError.MessageAltered("a message was altered");
        }

        CheckSequence(header);
        return data.ToArray();
    }

    private void CheckSignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token)
    {
        if (token.Length != HeaderLength + _key.Type.MacLength)
        {
            throw SspiError.MessageAltered("the signature of a message does not have the expected length");
        }

        var header = token[..HeaderLength];
        CheckHeader(header, SignatureToken, 0);
        if (header[ExtraCountOffset..SequenceOffset].ContainsAnyExcept((byte)0xFF)
            || !_key.VerifyChecksum(
                _isClient ? KeyUsage.AcceptorSign : KeyUsage.InitiatorSign, token[HeaderLength..], data, header))
        {
            throw SspiError.MessageAltered("a message or its signature was altered");
        }
    }

    private void WriteHeader(Span<byte> header, ushort type, byte flags, int extraCount, ulong sequence)
    {
        header.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(header, type);
        header[2] = (byte)(_flags | flags);
        header[3] = 0xFF;
        BinaryPrimitives.WriteUInt16BigEndian(header[ExtraCountOffset..], (ushort)extraCount);
        BinaryPrimitives.WriteUInt64BigEndian(header[SequenceOffset..], sequence);
    }

    /// <summary>Checks the type of the token, and that it comes from the other side and has the same key.</summary>
    private void CheckHeader(ReadOnlySpan<byte> header, ushort type, byte flags)
    {
        if (BinaryPrimitives.ReadUInt16BigEndian(header) != type
            || header[2] != ((_flags ^ SentByAcceptor) | flags)
            || header[3] != 0xFF)
        {
            throw SspiError.MessageAltered("the token of a message is not of the expected type");
        }
    }

    private void CheckSequence(ReadOnlySpan<byte> header)
    {
        if (ReadSequence(header) != _receiving)
        {
            throw SspiError.MessageAltered("a message was replayed, or is out of order");
        }

        _receiving++;
    }

    private static ulong ReadSequence(ReadOnlySpan<byte> header) =>
        BinaryPrimitives.ReadUInt64BigEndian(header[SequenceOffset..]);

    private static void RotateLeft(Span<byte> data, int count)
    {
        if (data.IsEmpty || (count %= data.Length) == 0)
        {
            return;
        }

        byte[] start = [.. data[..count]];
        data[count..].CopyTo(data);
        start.CopyTo(data[^count..]);
    }
}
