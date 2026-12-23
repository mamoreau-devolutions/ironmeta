using System.Buffers.Binary;
using System.Security.Cryptography;
using Devolutions.IronSspi.Crypto;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>
/// Message protection with extended session security (MS-NLMP 3.4), the only kind that NTLMv2 has. Each direction has
/// its keys, one RC4 stream and its sequence numbers.
/// </summary>
internal sealed class NtlmProtection : IDisposable
{
    internal const int SignatureLength = 16;

    private const int ChecksumOffset = 4;
    private const int ChecksumLength = 8;
    private const int SequenceOffset = ChecksumOffset + ChecksumLength;
    private const int DigestLength = 16;

    private readonly byte[] _sessionKey;
    private readonly Direction _sending;
    private readonly Direction _receiving;

    internal NtlmProtection(ReadOnlySpan<byte> sessionKey, NtlmFlags flags, bool isClient)
    {
        _sessionKey = sessionKey.ToArray();
        var encryptsChecksum = flags.HasFlag(NtlmFlags.KeyExchange);
        var client = new Direction(
            DeriveKey(sessionKey, "session key to client-to-server signing key magic constant\0"u8),
            DeriveKey(sessionKey, "session key to client-to-server sealing key magic constant\0"u8),
            encryptsChecksum);
        var server = new Direction(
            DeriveKey(sessionKey, "session key to server-to-client signing key magic constant\0"u8),
            DeriveKey(sessionKey, "session key to server-to-client sealing key magic constant\0"u8),
            encryptsChecksum);
        (_sending, _receiving) = isClient ? (client, server) : (server, client);
    }

    internal byte[] GetSessionKey() => [.. _sessionKey];

    /// <summary>Encrypts the data in place, and signs what it was, between what is only signed.</summary>
    internal byte[] Seal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix)
    {
        Span<byte> digest = stackalloc byte[DigestLength];
        var sequence = _sending.TakeSequence();
        _sending.ComputeDigest(sequence, prefix, data, suffix, digest);
        _sending.Cipher.Process(data);
        return _sending.MakeSignature(sequence, digest);
    }

    /// <summary>
    /// Decrypts the data in place, and checks the signature. The data is not to be used when that fails.
    /// </summary>
    internal void Unseal(ReadOnlySpan<byte> prefix, Span<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token)
    {
        var sequence = CheckSequence(token);
        _receiving.Cipher.Process(data);
        CheckSignature(sequence, prefix, data, suffix, token);
    }

    internal byte[] Sign(ReadOnlySpan<byte> data) => Seal(data, default, default);

    internal void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
        CheckSignature(CheckSequence(token), data, default, default, token);

    /// <summary>
    /// Signs SPNEGO's list of mechanisms. That takes a sequence number, but the RC4 stream starts over after it
    /// (MS-SPNG 3.3.5.1).
    /// </summary>
    internal byte[] SignMechanismList(ReadOnlySpan<byte> list)
    {
        var stream = _sending.Cipher.Clone();
        try
        {
            return Sign(list);
        }
        finally
        {
            _sending.Restore(stream);
        }
    }

    internal void VerifyMechanismList(ReadOnlySpan<byte> list, ReadOnlySpan<byte> signature)
    {
        var stream = _receiving.Cipher.Clone();
        try
        {
            VerifySignature(list, signature);
        }
        finally
        {
            _receiving.Restore(stream);
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_sessionKey);
        _sending.Dispose();
        _receiving.Dispose();
    }

    private static byte[] DeriveKey(ReadOnlySpan<byte> sessionKey, ReadOnlySpan<byte> purpose)
    {
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        md5.AppendData(sessionKey);
        md5.AppendData(purpose);
        return md5.GetHashAndReset();
    }

    /// <summary>Refuses a message that was replayed, dropped or moved.</summary>
    private uint CheckSequence(ReadOnlySpan<byte> token)
    {
        if (token.Length != SignatureLength)
        {
            throw SspiError.MessageAltered("the message's signature does not have the expected length");
        }

        var sequence = _receiving.TakeSequence();
        return BinaryPrimitives.ReadUInt32LittleEndian(token[SequenceOffset..]) == sequence
            ? sequence
            : throw SspiError.MessageAltered("the peer's message was altered or is out of order");
    }

    private void CheckSignature(
        uint sequence, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> data, ReadOnlySpan<byte> suffix, ReadOnlySpan<byte> token)
    {
        Span<byte> digest = stackalloc byte[DigestLength];
        _receiving.ComputeDigest(sequence, prefix, data, suffix, digest);
        if (!CryptographicOperations.FixedTimeEquals(token, _receiving.MakeSignature(sequence, digest)))
        {
            throw SspiError.MessageAltered("the peer's message was altered or is out of order");
        }
    }

    /// <summary>What protects the messages that go one way.</summary>
    internal sealed class Direction : IDisposable
    {
        private readonly IncrementalHash _hmac;
        private readonly bool _encryptsChecksum;
        private uint _sequence;

        internal Direction(byte[] signingKey, byte[] sealingKey, bool encryptsChecksum)
        {
            _hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, signingKey);
            Cipher = new Rc4(sealingKey);
            _encryptsChecksum = encryptsChecksum;
            CryptographicOperations.ZeroMemory(signingKey);
            CryptographicOperations.ZeroMemory(sealingKey);
        }

        internal Rc4 Cipher { get; private set; }

        internal uint TakeSequence() => unchecked(_sequence++);

        internal void ComputeDigest(
            uint sequence, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> data, ReadOnlySpan<byte> suffix, Span<byte> digest)
        {
            Span<byte> number = stackalloc byte[sizeof(uint)];
            BinaryPrimitives.WriteUInt32LittleEndian(number, sequence);
            _hmac.AppendData(number);
            _hmac.AppendData(prefix);
            _hmac.AppendData(data);
            _hmac.AppendData(suffix);
            _hmac.GetHashAndReset(digest);
        }

        /// <summary>The <c>NTLMSSP_MESSAGE_SIGNATURE</c> (MS-NLMP 2.2.2.9.2) for a digest.</summary>
        internal byte[] MakeSignature(uint sequence, ReadOnlySpan<byte> digest)
        {
            var signature = new byte[SignatureLength];
            signature[0] = 1;
            var checksum = signature.AsSpan(ChecksumOffset, ChecksumLength);
            digest[..ChecksumLength].CopyTo(checksum);
            if (_encryptsChecksum)
            {
                Cipher.Process(checksum);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(signature.AsSpan(SequenceOffset), sequence);
            return signature;
        }

        /// <summary>Goes back to an earlier place in the RC4 stream.</summary>
        internal void Restore(Rc4 stream)
        {
            Cipher.Dispose();
            Cipher = stream;
        }

        public void Dispose()
        {
            _hmac.Dispose();
            Cipher.Dispose();
        }
    }
}
