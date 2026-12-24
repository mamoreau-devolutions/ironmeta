using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronSspi.CredSsp;
using Devolutions.IronSspi.Kerberos.Pkinit;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>
/// The server side of TLS 1.2 (RFC 5246, RFC 5289) or 1.3 (RFC 8446) that does what no <c>SslStream</c> would: it signs
/// with a key that need not be that of its certificate, and sends its records when it is told to.
/// </summary>
/// <param name="stream">To a client that has the curve P-256 and AES-128 in GCM.</param>
/// <param name="certificates">That of the server first, then whatever is to come along.</param>
/// <param name="key">What it signs the handshake with: RSA, or ECDSA on P-256.</param>
internal sealed class ScriptedTlsServer(Stream stream, byte[][] certificates, AsymmetricAlgorithm key, bool isTls13)
    : IDisposable
{
    private const byte ChangeCipherSpec = 20;
    private const byte Alert = 21;
    private const byte Handshake = 22;
    private const byte ApplicationData = 23;

    private const byte ClientHello = 1;
    private const byte ServerHello = 2;
    private const byte NewSessionTicket = 4;
    private const byte Finished = 20;

    private const int MaxRecord = 16384;
    private const ushort P256 = 23;

    private static readonly byte[] s_none = new byte[SHA256.HashSizeInBytes];

    private readonly ECDiffieHellman _ephemeral = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    private readonly List<byte> _transcript = [];
    private byte[] _pending = [];
    private RecordCipher? _reader;
    private RecordCipher? _writer;

    /// <summary>The types of the messages of the client's handshake.</summary>
    internal List<byte> Received { get; } = [];

    public void Dispose()
    {
        _ephemeral.Dispose();
        _reader?.Dispose();
        _writer?.Dispose();
    }

    /// <exception cref="IOException">The client gave up, with an alert or without.</exception>
    internal async Task AuthenticateAsync()
    {
        var hello = Hello.Parse(await ReadHandshakeAsync(ClientHello));
        await (isTls13 ? AuthenticateWithTls13Async(hello) : AuthenticateWithTls12Async(hello));
    }

    internal async Task WriteAsync(ReadOnlyMemory<byte> data)
    {
        foreach (var part in data.ToArray().Chunk(MaxRecord))
        {
            await WriteRecordAsync(ApplicationData, part);
        }
    }

    internal async Task<byte[]> ReadAsync()
    {
        var (type, content) = await ReadRecordAsync();
        return type == ApplicationData ? content : throw new IOException($"the client sent a record of the type {type}");
    }

    /// <summary>A ticket for the next session, in a record of its own (RFC 8446 4.6.1).</summary>
    internal Task WriteTicketAsync() => WriteRecordAsync(
        Handshake,
        Message(
            NewSessionTicket,
            [0, 0, 0x1C, 0x20, .. RandomNumberGenerator.GetBytes(4), 1, 7, .. Prefix(RandomNumberGenerator.GetBytes(64)), 0, 0]));

    /// <summary>The end of what the server sends (<c>close_notify</c>).</summary>
    internal Task CloseAsync() => WriteRecordAsync(Alert, [1, 0]);

    /// <summary>Runs the server of CredSSP, which has the public key of the certificate.</summary>
    /// <param name="before">What to do before each message.</param>
    internal async Task ServeAsync(CredSspServer server, Func<Task>? before = null)
    {
        while (true)
        {
            // The client has each message in a record.
            var step = await server.StepAsync(await ReadAsync());
            if (step.IsComplete)
            {
                return;
            }

            if (before is not null)
            {
                await before();
            }

            await WriteAsync(step.Token);
        }
    }

    private async Task AuthenticateWithTls13Async(Hello hello)
    {
        const byte encryptedExtensions = 8;
        const byte certificate = 11;
        const byte certificateVerify = 15;
        byte[] version = [0, 43, 0, 2, 3, 4];
        if (hello.Share is null)
        {
            // The client starts with another curve: it is asked for this one (RFC 8446 4.1.4).
            var first = SHA256.HashData(_transcript.ToArray());
            _transcript.Clear();
            _transcript.AddRange([254, 0, 0, (byte)first.Length, .. first]);
            await WriteHandshakeAsync(Message(ServerHello, CreateHello(
                hello, SHA256.HashData("HelloRetryRequest"u8), 0x1301, [.. version, 0, 51, 0, 2, 0, (byte)P256])));
            hello = Hello.Parse(await ReadHandshakeAsync(ClientHello));
        }

        var secret = PkinitExchange.Agree(_ephemeral, hello.Share ?? throw new IOException("the client has no such key"));
        byte[] share = [0, (byte)P256, .. Prefix(Point())];
        await WriteHandshakeAsync(Message(ServerHello, CreateHello(
            hello, RandomNumberGenerator.GetBytes(32), 0x1301, [.. version, 0, 51, .. Prefix(share)])));

        var early = HKDF.Extract(HashAlgorithmName.SHA256, s_none, s_none);
        var handshake = HKDF.Extract(HashAlgorithmName.SHA256, secret, Expand(early, "derived", SHA256.HashData([])));
        var client = Derive(handshake, "c hs traffic");
        var server = Derive(handshake, "s hs traffic");
        SetKeys(client, server);

        await WriteHandshakeAsync(Message(encryptedExtensions, [0, 0]));
        var list = certificates.SelectMany(static one => (byte[])[.. Prefix(one, 3), 0, 0]).ToArray();
        await WriteHandshakeAsync(Message(certificate, [0, .. Prefix(list, 3)]));
        byte[] signed =
        [
            .. Enumerable.Repeat((byte)' ', 64),
            .. "TLS 1.3, server CertificateVerify\0"u8,
            .. SHA256.HashData(_transcript.ToArray()),
        ];
        await WriteHandshakeAsync(Message(certificateVerify, Sign(signed, RSASignaturePadding.Pss)));
        await WriteHandshakeAsync(Message(
            Finished, HMACSHA256.HashData(Expand(server, "finished", []), SHA256.HashData(_transcript.ToArray()))));

        var master = HKDF.Extract(HashAlgorithmName.SHA256, s_none, Expand(handshake, "derived", SHA256.HashData([])));
        var (nextClient, nextServer) = (Derive(master, "c ap traffic"), Derive(master, "s ap traffic"));
        var expected = HMACSHA256.HashData(Expand(client, "finished", []), SHA256.HashData(_transcript.ToArray()));
        Check(await ReadHandshakeAsync(Finished), expected);
        SetKeys(nextClient, nextServer);

        byte[] Derive(byte[] from, string label) => Expand(from, label, SHA256.HashData(_transcript.ToArray()));

        void SetKeys(byte[] read, byte[] write)
        {
            _reader?.Dispose();
            _writer?.Dispose();
            _reader = new RecordCipher(Expand(read, "key", [], 16), Expand(read, "iv", [], 12));
            _writer = new RecordCipher(Expand(write, "key", [], 16), Expand(write, "iv", [], 12));
        }
    }

    private async Task AuthenticateWithTls12Async(Hello hello)
    {
        const byte certificate = 11;
        const byte serverKeyExchange = 12;
        const byte serverHelloDone = 14;
        const byte clientKeyExchange = 16;
        var random = RandomNumberGenerator.GetBytes(32);

        // With the extension that tells of a safe renegotiation (RFC 5746), which clients want.
        await WriteHandshakeAsync(Message(ServerHello, CreateHello(
            hello, random, key is RSA ? (ushort)0xC02F : (ushort)0xC02B, [0xFF, 1, 0, 1, 0])));
        var list = certificates.SelectMany(static one => Prefix(one, 3)).ToArray();
        await WriteHandshakeAsync(Message(certificate, Prefix(list, 3)));
        byte[] parameters = [3, 0, (byte)P256, .. Prefix(Point(), 1)];
        await WriteHandshakeAsync(Message(
            serverKeyExchange,
            [.. parameters, .. Sign([.. hello.Random, .. random, .. parameters], RSASignaturePadding.Pkcs1)]));
        await WriteHandshakeAsync(Message(serverHelloDone, []));

        var exchange = await ReadHandshakeAsync(clientKeyExchange);
        var master = Expand12(PkinitExchange.Agree(_ephemeral, exchange[5..]), "master secret", [.. hello.Random, .. random], 48);
        var keys = Expand12(master, "key expansion", [.. random, .. hello.Random], 40);
        var expected = Expand12(master, "client finished", SHA256.HashData(_transcript.ToArray()), 12);
        if (await ReadRecordAsync() is not (ChangeCipherSpec, _))
        {
            throw new IOException("the client does not start to encrypt");
        }

        _reader = new RecordCipher(keys[..16], keys[32..36]);
        Check(await ReadHandshakeAsync(Finished), expected);
        await WriteRecordAsync(ChangeCipherSpec, [1]);
        _writer = new RecordCipher(keys[16..32], keys[36..40]);
        await WriteHandshakeAsync(Message(
            Finished, Expand12(master, "server finished", SHA256.HashData(_transcript.ToArray()), 12)));
    }

    private static void Check(byte[] finished, byte[] expected)
    {
        if (!finished.AsSpan(4).SequenceEqual(expected))
        {
            throw new IOException("the client has seen another handshake");
        }
    }

    private static byte[] CreateHello(Hello hello, byte[] random, ushort cipher, byte[] extensions) =>
        [3, 3, .. random, .. Prefix(hello.Session, 1), (byte)(cipher >> 8), (byte)cipher, 0, .. Prefix(extensions)];

    private static byte[] Message(byte type, byte[] body) => [type, .. Prefix(body, 3)];

    /// <summary>The bytes with their length in front, in so many bytes.</summary>
    private static byte[] Prefix(byte[] data, int size = 2)
    {
        var length = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(length, data.Length);
        return [.. length[^size..], .. data];
    }

    private byte[] Point()
    {
        var point = _ephemeral.ExportParameters(includePrivateParameters: false).Q;
        return [4, .. point.X!, .. point.Y!];
    }

    private byte[] Sign(byte[] data, RSASignaturePadding padding)
    {
        var (algorithm, signature) = key is RSA rsa
            ? (padding == RSASignaturePadding.Pss ? 0x0804 : 0x0401, rsa.SignData(data, HashAlgorithmName.SHA256, padding))
            : (0x0403, ((ECDsa)key).SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        return [(byte)(algorithm >> 8), (byte)algorithm, .. Prefix(signature)];
    }

    /// <summary><c>HKDF-Expand-Label</c> (RFC 8446 7.1).</summary>
    private static byte[] Expand(byte[] secret, string label, byte[] context, int length = 32) => HKDF.Expand(
        HashAlgorithmName.SHA256,
        secret,
        length,
        [0, (byte)length, .. Prefix(Encoding.ASCII.GetBytes("tls13 " + label), 1), .. Prefix(context, 1)]);

    /// <summary>The <c>PRF</c> of TLS 1.2 (RFC 5246 5).</summary>
    private static byte[] Expand12(byte[] secret, string label, byte[] seed, int length)
    {
        seed = [.. Encoding.ASCII.GetBytes(label), .. seed];
        var output = new List<byte>();
        for (var next = seed; output.Count < length;)
        {
            next = HMACSHA256.HashData(secret, next);
            output.AddRange(HMACSHA256.HashData(secret, (byte[])[.. next, .. seed]));
        }

        return [.. output.Take(length)];
    }

    private async Task WriteHandshakeAsync(byte[] message)
    {
        _transcript.AddRange(message);
        foreach (var part in message.Chunk(MaxRecord))
        {
            await WriteRecordAsync(Handshake, part);
        }
    }

    /// <summary>The whole message, which may come in several records.</summary>
    private async Task<byte[]> ReadHandshakeAsync(byte expected)
    {
        int length;
        while (_pending.Length < 4 || _pending.Length < (length = 4 + (BinaryPrimitives.ReadInt32BigEndian(_pending) & 0xFFFFFF)))
        {
            var (type, content) = await ReadRecordAsync();
            _pending = type == Handshake
                ? [.. _pending, .. content]
                : throw new IOException($"the client sent a record of the type {type} in its handshake");
        }

        var message = _pending[..length];
        _pending = _pending[length..];
        Received.Add(message[0]);
        _transcript.AddRange(message);
        return message[0] == expected
            ? message
            : throw new IOException($"the client sent a message of the type {message[0]} in its handshake");
    }

    private async Task WriteRecordAsync(byte type, byte[] content)
    {
        if (_writer is not null)
        {
            content = isTls13 ? _writer.Seal13(type, content) : _writer.Seal12(type, content);
            type = isTls13 ? ApplicationData : type;
        }

        await stream.WriteAsync((byte[])[type, 3, 3, .. Prefix(content)]);
    }

    private async Task<(byte Type, byte[] Content)> ReadRecordAsync()
    {
        while (true)
        {
            var header = new byte[5];
            await stream.ReadExactlyAsync(header);
            var content = new byte[BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3))];
            await stream.ReadExactlyAsync(content);
            var type = header[0];
            if (isTls13 && type == ChangeCipherSpec)
            {
                // It has no meaning there (RFC 8446 5).
                continue;
            }

            if (_reader is not null && !(isTls13 && type == Alert))
            {
                (type, content) = isTls13 ? _reader.Open13(content) : (type, _reader.Open12(type, content));
            }

            return type != Alert
                ? (type, content)
                : throw new IOException($"the client sent the alert {string.Join(' ', content)}");
        }
    }

    private sealed record Hello(byte[] Random, byte[] Session, byte[]? Share)
    {
        internal static Hello Parse(byte[] message)
        {
            var rest = message.AsSpan(4 + 2);
            var random = rest[..32].ToArray();
            rest = rest[32..];
            var session = Take(ref rest, 1).ToArray();
            _ = Take(ref rest, 2);
            _ = Take(ref rest, 1);
            var extensions = Take(ref rest, 2);
            byte[]? share = null;
            while (!extensions.IsEmpty)
            {
                var type = BinaryPrimitives.ReadUInt16BigEndian(extensions);
                extensions = extensions[2..];
                var extension = Take(ref extensions, 2);
                if (type != 51)
                {
                    continue;
                }

                for (var shares = Take(ref extension, 2); !shares.IsEmpty;)
                {
                    var group = BinaryPrimitives.ReadUInt16BigEndian(shares);
                    shares = shares[2..];
                    var point = Take(ref shares, 2);
                    share = group == P256 ? point.ToArray() : share;
                }
            }

            return new Hello(random, session, share);
        }

        private static Span<byte> Take(ref Span<byte> rest, int size)
        {
            var length = 0;
            foreach (var next in rest[..size])
            {
                length = (length << 8) | next;
            }

            var taken = rest.Slice(size, length);
            rest = rest[(size + length)..];
            return taken;
        }
    }

    /// <summary>AES-GCM in one direction, as either version has it.</summary>
    private sealed class RecordCipher(byte[] key, byte[] iv) : IDisposable
    {
        private const int TagSize = 16;

        private readonly AesGcm _aes = new(key, TagSize);
        private long _number;

        public void Dispose() => _aes.Dispose();

        internal byte[] Seal13(byte type, byte[] content)
        {
            content = [.. content, type];
            var data = new byte[content.Length + TagSize];
            _aes.Encrypt(Nonce13(), content, data.AsSpan(0, content.Length), data.AsSpan(content.Length), Header13(data.Length));
            return data;
        }

        internal (byte Type, byte[] Content) Open13(byte[] data)
        {
            var content = new byte[data.Length - TagSize];
            _aes.Decrypt(Nonce13(), data.AsSpan(0, content.Length), data.AsSpan(content.Length), content, Header13(data.Length));
            var end = content.AsSpan().LastIndexOfAnyExcept((byte)0);
            return (content[end], content[..end]);
        }

        internal byte[] Seal12(byte type, byte[] content)
        {
            var number = NextNumber();
            var data = new byte[content.Length + TagSize];
            _aes.Encrypt(
                [.. iv, .. number],
                content,
                data.AsSpan(0, content.Length),
                data.AsSpan(content.Length),
                [.. number, type, 3, 3, .. Length(content.Length)]);
            return [.. number, .. data];
        }

        internal byte[] Open12(byte type, byte[] data)
        {
            const int numberSize = 8;
            var content = new byte[data.Length - numberSize - TagSize];
            _aes.Decrypt(
                [.. iv, .. data[..numberSize]],
                data.AsSpan(numberSize, content.Length),
                data.AsSpan(numberSize + content.Length),
                content,
                [.. NextNumber(), type, 3, 3, .. Length(content.Length)]);
            return content;
        }

        private static byte[] Header13(int length) => [ApplicationData, 3, 3, .. Length(length)];

        private static byte[] Length(int length) => [(byte)(length >> 8), (byte)length];

        private byte[] NextNumber()
        {
            var number = new byte[8];
            BinaryPrimitives.WriteInt64BigEndian(number, _number++);
            return number;
        }

        private byte[] Nonce13()
        {
            var nonce = iv.ToArray();
            var number = NextNumber();
            for (var i = 0; i < number.Length; i++)
            {
                nonce[^(number.Length - i)] ^= number[i];
            }

            return nonce;
        }
    }
}
