using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// Netlogon as the security provider of a connection (MS-NRPC 3.3), only with packet privacy, AES and HMAC-SHA256. The calls
/// of the connection must run one at a time: each side has one sequence number, for what it sends and what it receives, so
/// that they only agree when requests and responses alternate.
/// </summary>
internal sealed class NetlogonSecurityContext : ISecurityContext
{
    public const int TokenSize = 56;

    private const uint NetBiosDomain = 0x01;
    private const uint NetBiosComputer = 0x02;
    private const uint DnsDomain = 0x04;
    private const uint DnsHost = 0x08;
    private const uint Utf8Computer = 0x10;

    /// <summary>HMAC-SHA256, AES-128, the padding, and no flags.</summary>
    private static readonly byte[] Algorithms = [0x13, 0, 0x1A, 0, 0xFF, 0xFF, 0, 0];

    /// <summary>The answer of the server.</summary>
    private static readonly byte[] Answer = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    private readonly bool _isClient;
    private readonly Func<string, byte[]?>? _findKey;
    private readonly byte[]? _message;
    private byte[]? _key;
    private byte[] _sealingKey = [];
    private ulong _next;

    /// <summary>The side that opens the connection. The context wipes its copy of the key.</summary>
    /// <param name="message">What <see cref="NegotiateMessage"/> returned.</param>
    public NetlogonSecurityContext(byte[] sessionKey, byte[] message)
    {
        _isClient = true;
        _message = message;
        Use(sessionKey);
    }

    /// <summary>The other side.</summary>
    /// <param name="findKey">The session key of a computer, by its name in capitals; null when it has none.</param>
    public NetlogonSecurityContext(Func<string, byte[]?> findKey) => _findKey = findKey;

    public bool IsComplete { get; private set; }

    public string PackageName => "Netlogon";

    /// <summary>For the other side, the computer, in capitals.</summary>
    public string? ClientName { get; private set; }

    public bool? IsChannelBound => null;

    public SecuritySizes Sizes => new(TokenSize, TokenSize, 1);

    /// <summary>The first token of the client (3.3.4.1.1).</summary>
    public static byte[] NegotiateMessage(string domain, string? dnsDomain, string computer)
    {
        if (!IsName(domain) || !IsName(computer))
        {
            throw new ArgumentException("the name of the domain or of the computer is not a NetBIOS name");
        }

        var flags = NetBiosDomain | NetBiosComputer | Utf8Computer | (dnsDomain is null ? 0 : DnsDomain);
        List<byte> token = [0, 0, 0, 0, .. BitConverter.GetBytes(flags)];
        token.AddRange([.. Encoding.ASCII.GetBytes(domain), 0, .. Encoding.ASCII.GetBytes(computer), 0]);
        foreach (var name in dnsDomain is null ? [computer] : new[] { dnsDomain, computer })
        {
            foreach (var label in name.Split('.'))
            {
                var bytes = Encoding.UTF8.GetBytes(label);
                if (bytes.Length is 0 or > 63)
                {
                    throw new ArgumentException("the name of the domain is not a DNS name", nameof(dnsDomain));
                }

                token.AddRange([(byte)bytes.Length, .. bytes]);
            }

            token.Add(0);
        }

        return [.. token];

        static bool IsName(string name) => name.Length is >= 1 and <= 15 && name.All(c => c is > ' ' and < '\x7F');
    }

    /// <summary>
    /// The computer that a first token names, in capitals. Null for a token that must be refused (3.3.4.1.2).
    /// </summary>
    public static string? ReadNegotiateMessage(ReadOnlySpan<byte> token)
    {
        if (token.Length < 8 || token[..4].ContainsAnyExcept((byte)0))
        {
            return null;
        }

        var flags = BinaryPrimitives.ReadUInt32LittleEndian(token[4..]);
        if ((flags & (NetBiosDomain | DnsDomain)) == 0)
        {
            return null;
        }

        var names = token[8..];
        string? computer = null;
        foreach (var flag in (ReadOnlySpan<uint>)[NetBiosDomain, NetBiosComputer, DnsDomain, DnsHost, Utf8Computer])
        {
            if ((flags & flag) == 0)
            {
                continue;
            }

            var end = names.IndexOf((byte)0);
            if (end < 0)
            {
                return null;
            }

            if (flag == NetBiosComputer)
            {
                computer = Encoding.UTF8.GetString(names[..end]);
            }
            else if (flag == Utf8Computer && end > 0)
            {
                // One label.
                computer ??= Encoding.UTF8.GetString(names[1..end]);
            }

            names = names[(end + 1)..];
        }

        return string.IsNullOrEmpty(computer) ? null : computer.ToUpperInvariant();
    }

    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default)
    {
        if (_isClient)
        {
            if (token.IsEmpty)
            {
                return ValueTask.FromResult(new SecurityStep(_message, false));
            }

            // The answer proves nothing: the first message shows that the server has the key.
            IsComplete = token.Length >= Answer.Length && token.Span.StartsWith(Answer.AsSpan(0, 4))
                ? true
                : throw Failure("not the answer of Netlogon");
            return ValueTask.FromResult(new SecurityStep(default, true));
        }

        var computer = ReadNegotiateMessage(token.Span) ?? throw Failure("not a Netlogon token");
        Use(_findKey!(computer) ?? throw Failure("no session key was negotiated"));
        ClientName = computer;
        IsComplete = true;
        return ValueTask.FromResult(new SecurityStep(Answer, true));
    }

    public byte[] GetSessionKey() => [.. Key];

    public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
        Seal(signedPrefix, data, signedSuffix, RandomNumberGenerator.GetBytes(8));

    internal byte[] Seal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, byte[] confounder)
    {
        var token = new byte[TokenSize];
        Algorithms.CopyTo(token, 0);
        var checksum = Checksum(confounder, signedPrefix, data, signedSuffix);
        var sequence = Sequence(checked(_next++), _isClient);
        checksum.CopyTo(token, 16);
        sequence.CopyTo(token, 8);
        NetlogonCryptography.Encrypt(Key, [.. checksum, .. checksum], token.AsSpan(8, 8));
        confounder.CopyTo(token, 24);
        var sealedConfounder = token.AsSpan(24, 8);
        NetlogonCryptography.Encrypt(_sealingKey, [.. sequence, .. sequence], sealedConfounder);

        // The data goes on from the confounder: the last 16 bytes of the vector and of it.
        NetlogonCryptography.Encrypt(_sealingKey, [.. sequence, .. sealedConfounder], data);
        return token;
    }

    public void Unseal(
        ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix, ReadOnlySpan<byte> token)
    {
        // The flags are not looked at, and are part of the checksum as zeros.
        if (token.Length < 32 || !token[..6].SequenceEqual(Algorithms.AsSpan(0, 6)))
        {
            throw Failure("another algorithm than HMAC-SHA256 and AES");
        }

        var checksum = token[16..24];
        var received = token[8..16].ToArray();
        NetlogonCryptography.Decrypt(Key, [.. checksum, .. checksum], received);
        var sequence = Sequence(_next, !_isClient);
        if (!CryptographicOperations.FixedTimeEquals(received, sequence))
        {
            throw Altered("a message out of sequence");
        }

        checked
        {
            _next++;
        }

        var sealedConfounder = token[24..32];
        var confounder = sealedConfounder.ToArray();
        NetlogonCryptography.Decrypt(_sealingKey, [.. sequence, .. sequence], confounder);
        NetlogonCryptography.Decrypt(_sealingKey, [.. sequence, .. sealedConfounder], data);
        if (!CryptographicOperations.FixedTimeEquals(
            Checksum(confounder, signedPrefix, data, signedSuffix), checksum))
        {
            throw Altered("a message with another checksum");
        }
    }

    public byte[] Sign(ReadOnlySpan<byte> data) => throw NoIntegrityOnly();

    public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) => throw NoIntegrityOnly();

    public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

    public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_key);
        CryptographicOperations.ZeroMemory(_sealingKey);
        _key = null;
    }

    private byte[] Key => _key ?? throw new InvalidOperationException("the Netlogon context has no key");

    private static SecurityContextException Failure(string message) => new(SecurityError.InvalidToken, message);

    private static SecurityContextException Altered(string message) => new(SecurityError.MessageAltered, message);

    private static SecurityContextException NoIntegrityOnly() => Failure("Netlogon without packet privacy");

    private void Use(byte[] sessionKey)
    {
        _key = [.. sessionKey];
        _sealingKey = [.. sessionKey.Select(b => (byte)(b ^ 0xF0))];
    }

    /// <summary>Both halves in big-endian order, the low one first, and who sent it.</summary>
    private static byte[] Sequence(ulong number, bool isFromClient)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, BitOperations.RotateLeft(number, 32));
        if (isFromClient)
        {
            bytes[4] |= 0x80;
        }

        return bytes;
    }

    private byte[] Checksum(
        byte[] confounder, ReadOnlySpan<byte> prefix, ReadOnlySpan<byte> data, ReadOnlySpan<byte> suffix)
    {
        using var hash = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, Key);
        hash.AppendData(Algorithms);
        hash.AppendData(confounder);
        hash.AppendData(prefix);
        hash.AppendData(data);
        hash.AppendData(suffix);
        return hash.GetHashAndReset()[..8];
    }
}
