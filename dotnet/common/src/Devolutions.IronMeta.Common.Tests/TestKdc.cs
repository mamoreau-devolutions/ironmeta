using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// Just enough of a KDC (RFC 4120) on this machine, for one account and one service, with their passwords. It checks what the
/// password protects, and nothing else.
/// </summary>
/// <remarks>
/// The tests of other projects also compile this file, with those of <c>Devolutions.IronMeta.Security</c> that it needs.
/// </remarks>
internal sealed partial class TestKdc : IAsyncDisposable
{
    internal const string Realm = "EXAMPLE.COM";

    private const int PreauthenticationRequired = 25;
    private const int PreauthenticationFailed = 24;
    private const int UnknownService = 7;

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly byte[] _ticketGrantingKey = RandomNumberGenerator.GetBytes(32);
    private readonly byte[] _sessionKey = RandomNumberGenerator.GetBytes(32);
    private readonly Task _serving;
    private readonly CancellationTokenSource _stopping = new();

    internal TestKdc()
    {
        _listener.Start();

        // A failure closes the connection of the client, and DisposeAsync reports it.
        _serving = ServeAsync().ContinueWith(
            serving =>
            {
                _listener.Stop();
                return serving;
            },
            TaskScheduler.Default).Unwrap();
    }

    internal static NetworkCredential Client => new("alice", "Correct horse 9 battery é", Realm);

    internal Uri Url => new($"tcp://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}");

    /// <summary>The service's name, and the account whose password the tickets are encrypted for.</summary>
    internal KerberosServiceKey Service { get; init; } = new()
    {
        ServicePrincipalName = "host/server.example.com",
        Realm = Realm,
        Account = new NetworkCredential("svc-server", "Another 7 staple ü"),
    };

    /// <summary>The length of the service's key: 32 for AES-256, 16 for AES-128.</summary>
    internal int ServiceKeyLength { get; init; } = 32;

    /// <summary>Added to the start and the end of the service's tickets.</summary>
    internal TimeSpan TicketShift { get; init; }

    /// <summary>
    /// Makes the authorization data of the service's tickets, from the key of the service and the time of the logon. See
    /// <c>TestPac</c>.
    /// </summary>
    internal Func<byte[], DateTimeOffset, byte[]>? AuthorizationData { get; init; }

    /// <summary>For the other part of this class, in tests that have it.</summary>
    partial void Forget();

    public async ValueTask DisposeAsync()
    {
        Forget();
        await _stopping.CancelAsync();
        _listener.Stop();
        await _serving.WaitAsync(TimeSpan.FromSeconds(60));
        _stopping.Dispose();
    }

    private async Task ServeAsync()
    {
        while (true)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync();
            }
            catch (Exception) when (_stopping.IsCancellationRequested)
            {
                return;
            }

            using var connection = client;
            try
            {
                var stream = client.GetStream();
                var length = new byte[4];
                await stream.ReadExactlyAsync(length, _stopping.Token);
                var request = new byte[BinaryPrimitives.ReadInt32BigEndian(length)];
                await stream.ReadExactlyAsync(request, _stopping.Token);
                var reply = Answer(request);
                await stream.WriteAsync(Frame(reply), _stopping.Token);
            }
            catch (Exception exception) when (exception is IOException or OperationCanceledException)
            {
                // The client left, or the test did while a client was connected.
            }
        }
    }

    private static byte[] Frame(byte[] message)
    {
        var framed = new byte[4 + message.Length];
        BinaryPrimitives.WriteInt32BigEndian(framed, message.Length);
        message.CopyTo(framed, 4);
        return framed;
    }

    private byte[] Answer(byte[] request)
    {
        var outer = new AsnReader(request, AsnEncodingRules.DER);
        var isTicketGranting = outer.PeekTag().TagValue == 12;
        var fields = outer.ReadSequence(outer.PeekTag()).ReadSequence();
        _ = fields.ReadEncodedValue();
        _ = fields.ReadEncodedValue();
        var data = new Dictionary<int, byte[]>();
        if (fields.PeekTag().TagValue == 3)
        {
            var list = Enter(fields).ReadSequence();
            while (list.HasData)
            {
                var item = list.ReadSequence();
                data[ReadInteger(item)] = Enter(item).ReadOctetString();
            }
        }

        var body = Enter(fields).ReadSequence();
        _ = body.ReadEncodedValue();
        if (body.PeekTag().TagValue == 1)
        {
            _ = body.ReadEncodedValue();
        }

        _ = body.ReadEncodedValue();
        var name = ReadName(body);
        while (body.PeekTag().TagValue != 7)
        {
            _ = body.ReadEncodedValue();
        }

        var nonce = Enter(body).ReadInteger();
        return isTicketGranting ? GrantService(data, name, nonce) : GrantTicketGranting(data, name, nonce);
    }

    private byte[] GrantTicketGranting(Dictionary<int, byte[]> data, string[] name, BigInteger nonce)
    {
        var key = KerberosServiceKeys.Derive(Client.Password, Encoding.UTF8.GetBytes(Realm + Client.UserName), 32);
        if (!data.TryGetValue(2, out var timestamp))
        {
            return Error(PreauthenticationRequired, name);
        }

        if (Decrypt(key, 1, ReadEncrypted(new AsnReader(timestamp, AsnEncodingRules.DER))) is null)
        {
            return Error(PreauthenticationFailed, name);
        }

        var ticket = Ticket(name, _ticketGrantingKey, _sessionKey, TimeSpan.Zero, null);
        return Reply(11, 25, name, nonce, ticket, _sessionKey, key, 3, TimeSpan.Zero);
    }

    private byte[] GrantService(Dictionary<int, byte[]> data, string[] name, BigInteger nonce)
    {
        var request = new AsnReader(data[1], AsnEncodingRules.DER);
        var fields = request.ReadSequence(request.PeekTag()).ReadSequence();
        for (var i = 0; i < 4; i++)
        {
            _ = fields.ReadEncodedValue();
        }

        var clear = Decrypt(_sessionKey, 7, ReadEncrypted(Enter(fields)))
            ?? throw new InvalidDataException("the authenticator is not right");
        if (!string.Equals(string.Join('/', name), Service.ServicePrincipalName, StringComparison.OrdinalIgnoreCase))
        {
            return Error(UnknownService, name);
        }

        var outer = new AsnReader(clear, AsnEncodingRules.DER);
        var authenticator = outer.ReadSequence(outer.PeekTag()).ReadSequence();
        byte[]? subkey = null;
        while (authenticator.HasData)
        {
            if (authenticator.PeekTag().TagValue == 6)
            {
                var value = Enter(authenticator).ReadSequence();
                _ = value.ReadEncodedValue();
                subkey = Enter(value).ReadOctetString();
            }
            else
            {
                _ = authenticator.ReadEncodedValue();
            }
        }

        var keys = KerberosServiceKeys.Of(Service);
        var session = RandomNumberGenerator.GetBytes(32);
        var ticket = Ticket(name, ServiceKeyLength == 32 ? keys.Aes256 : keys.Aes128, session, TicketShift, AuthorizationData);
        return Reply(13, 26, name, nonce, ticket, session, subkey ?? _sessionKey, subkey is null ? 8 : 9, TicketShift);
    }

    private static byte[] Ticket(
        string[] service,
        byte[] key,
        byte[] sessionKey,
        TimeSpan shift,
        Func<byte[], DateTimeOffset, byte[]>? authorizationData)
    {
        var start = DateTimeOffset.UtcNow + shift;
        var clear = Write(Application(3), writer =>
        {
            Field(writer, 0, () => WriteFlags(writer));
            Field(writer, 1, () => WriteKey(writer, sessionKey));
            Field(writer, 2, () => WriteString(writer, Realm));
            Field(writer, 3, () => WriteName(writer, 1, [Client.UserName]));
            Field(writer, 4, () =>
            {
                using (writer.PushSequence())
                {
                    Field(writer, 0, () => writer.WriteInteger(1));
                    Field(writer, 1, () => writer.WriteOctetString([]));
                }
            });
            WriteTimes(writer, 5, start);
            if (authorizationData is not null)
            {
                Field(writer, 10, () => writer.WriteEncodedValue(authorizationData(key, start)));
            }
        });
        return Write(Application(1), writer =>
        {
            Field(writer, 0, () => writer.WriteInteger(5));
            Field(writer, 1, () => WriteString(writer, Realm));
            Field(writer, 2, () => WriteName(writer, 2, service));
            Field(writer, 3, () => WriteEncrypted(writer, key, 2, clear, 1));
        });
    }

    private static byte[] Reply(
        int type, int partType, string[] service, BigInteger nonce, byte[] ticket, byte[] sessionKey, byte[] key, int usage,
        TimeSpan shift)
    {
        var part = Write(Application(partType), writer =>
        {
            Field(writer, 0, () => WriteKey(writer, sessionKey));
            Field(writer, 1, () =>
            {
                using (writer.PushSequence())
                using (writer.PushSequence())
                {
                    Field(writer, 0, () => writer.WriteInteger(0));
                    Field(writer, 1, () => WriteTime(writer, DateTimeOffset.UtcNow));
                }
            });
            Field(writer, 2, () => writer.WriteInteger(nonce));
            Field(writer, 4, () => WriteFlags(writer));
            WriteTimes(writer, 5, DateTimeOffset.UtcNow + shift);
            Field(writer, 9, () => WriteString(writer, Realm));
            Field(writer, 10, () => WriteName(writer, 2, service));
        });
        return Write(Application(type), writer =>
        {
            Field(writer, 0, () => writer.WriteInteger(5));
            Field(writer, 1, () => writer.WriteInteger(type));
            Field(writer, 3, () => WriteString(writer, Realm));
            Field(writer, 4, () => WriteName(writer, 1, [Client.UserName]));
            Field(writer, 5, () => writer.WriteEncodedValue(ticket));
            Field(writer, 6, () => WriteEncrypted(writer, key, usage, part, null));
        });
    }

    private static byte[] Error(int code, string[] service) => Write(Application(30), writer =>
    {
        Field(writer, 0, () => writer.WriteInteger(5));
        Field(writer, 1, () => writer.WriteInteger(30));
        Field(writer, 4, () => WriteTime(writer, DateTimeOffset.UtcNow));
        Field(writer, 5, () => writer.WriteInteger(0));
        Field(writer, 6, () => writer.WriteInteger(code));
        Field(writer, 9, () => WriteString(writer, Realm));
        Field(writer, 10, () => WriteName(writer, 2, service));
        if (code == PreauthenticationRequired)
        {
            Field(writer, 12, () => writer.WriteOctetString(PreauthenticationMethods()));
        }
    });

    /// <summary>An encrypted timestamp, with the salt of the account's key.</summary>
    private static byte[] PreauthenticationMethods()
    {
        var types = new AsnWriter(AsnEncodingRules.DER);
        using (types.PushSequence())
        using (types.PushSequence())
        {
            Field(types, 0, () => types.WriteInteger(18));
            Field(types, 1, () => WriteString(types, Realm + Client.UserName));
        }

        var methods = new AsnWriter(AsnEncodingRules.DER);
        using (methods.PushSequence())
        {
            foreach (var (type, value) in new[] { (19, types.Encode()), (2, []) })
            {
                using (methods.PushSequence())
                {
                    Field(methods, 1, () => methods.WriteInteger(type));
                    Field(methods, 2, () => methods.WriteOctetString(value));
                }
            }
        }

        return methods.Encode();
    }

    private static Asn1Tag Application(int value) => new(TagClass.Application, value, isConstructed: true);

    private static byte[] Write(Asn1Tag tag, Action<AsnWriter> write)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(tag))
        using (writer.PushSequence())
        {
            write(writer);
        }

        return writer.Encode();
    }

    private static void Field(AsnWriter writer, int tag, Action write)
    {
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, tag, isConstructed: true)))
        {
            write();
        }
    }

    /// <summary>A short GeneralString, which <see cref="AsnWriter"/> does not write.</summary>
    private static void WriteString(AsnWriter writer, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        writer.WriteEncodedValue((byte[])[(byte)UniversalTagNumber.GeneralString, checked((byte)bytes.Length), .. bytes]);
    }

    private static void WriteName(AsnWriter writer, int type, string[] components)
    {
        using (writer.PushSequence())
        {
            Field(writer, 0, () => writer.WriteInteger(type));
            Field(writer, 1, () =>
            {
                using (writer.PushSequence())
                {
                    foreach (var component in components)
                    {
                        WriteString(writer, component);
                    }
                }
            });
        }
    }

    private static void WriteKey(AsnWriter writer, byte[] key)
    {
        using (writer.PushSequence())
        {
            Field(writer, 0, () => writer.WriteInteger(EncryptionType(key)));
            Field(writer, 1, () => writer.WriteOctetString(key));
        }
    }

    /// <summary>A pre-authenticated ticket.</summary>
    private static void WriteFlags(AsnWriter writer) => writer.WriteBitString([0, 0x20, 0, 0]);

    private static void WriteTimes(AsnWriter writer, int firstTag, DateTimeOffset now)
    {
        Field(writer, firstTag, () => WriteTime(writer, now));
        Field(writer, firstTag + 1, () => WriteTime(writer, now));
        Field(writer, firstTag + 2, () => WriteTime(writer, now.AddHours(1)));
    }

    private static void WriteTime(AsnWriter writer, DateTimeOffset time) =>
        writer.WriteGeneralizedTime(time, omitFractionalSeconds: true);

    private static void WriteEncrypted(AsnWriter writer, byte[] key, int usage, byte[] clear, int? version)
    {
        using (writer.PushSequence())
        {
            Field(writer, 0, () => writer.WriteInteger(EncryptionType(key)));
            if (version is { } number)
            {
                Field(writer, 1, () => writer.WriteInteger(number));
            }

            Field(writer, 2, () => writer.WriteOctetString(Encrypt(key, usage, clear)));
        }
    }

    private static AsnReader Enter(AsnReader fields) => fields.ReadSequence(fields.PeekTag());

    private static int ReadInteger(AsnReader fields) => (int)Enter(fields).ReadInteger();

    private static string[] ReadName(AsnReader fields)
    {
        var name = Enter(fields).ReadSequence();
        _ = name.ReadEncodedValue();
        var components = Enter(name).ReadSequence();
        var read = new List<string>();
        while (components.HasData)
        {
            read.Add(Encoding.UTF8.GetString(
                components.TryReadPrimitiveCharacterStringBytes(components.PeekTag(), out var value) ? value.Span : default));
        }

        return [.. read];
    }

    private static byte[] ReadEncrypted(AsnReader field)
    {
        var data = field.ReadSequence();
        while (data.PeekTag().TagValue != 2)
        {
            _ = data.ReadEncodedValue();
        }

        return Enter(data).ReadOctetString();
    }

    private static int EncryptionType(byte[] key) => key.Length == 32 ? 18 : 17;

    /// <summary>RFC 3962: AES in CBC mode with ciphertext stealing over a random block and the data, then a HMAC.</summary>
    private static byte[] Encrypt(byte[] key, int usage, byte[] clear)
    {
        byte[] data = [.. RandomNumberGenerator.GetBytes(16), .. clear];
        var padded = new byte[(data.Length + 15) / 16 * 16];
        data.CopyTo(padded, 0);
        using var aes = Aes.Create();
        aes.Key = Derive(key, usage, 0xAA);
        var cipher = aes.EncryptCbc(padded, new byte[16], PaddingMode.None);

        // The last two blocks change places, and what the padding added is cut.
        byte[] stolen = [.. cipher[..^32], .. cipher[^16..], .. cipher[^32..^16]];
        return [.. stolen[..data.Length], .. Checksum(key, usage, data)];
    }

    private static byte[]? Decrypt(byte[] key, int usage, byte[] message)
    {
        var cipher = message[..^12];
        var last = cipher.Length % 16 == 0 ? 16 : cipher.Length % 16;
        var before = cipher.Length - last - 16;
        using var aes = Aes.Create();
        aes.Key = Derive(key, usage, 0xAA);
        var tail = aes.DecryptEcb(cipher.AsSpan(before, 16), PaddingMode.None);
        byte[] ordered =
        [
            .. cipher[..before], .. cipher[(before + 16)..], .. tail[last..], .. cipher[before..(before + 16)],
        ];
        var clear = aes.DecryptCbc(ordered, new byte[16], PaddingMode.None)[..cipher.Length];
        return Checksum(key, usage, clear).AsSpan().SequenceEqual(message.AsSpan(cipher.Length)) ? clear[16..] : null;
    }

    private static byte[] Checksum(byte[] key, int usage, byte[] data) =>
        HMACSHA1.HashData(Derive(key, usage, 0x55), data)[..12];

    private static byte[] Derive(byte[] key, int usage, byte purpose) =>
        KerberosSignature.DeriveKey(key, [0, 0, 0, (byte)usage, purpose]);
}
