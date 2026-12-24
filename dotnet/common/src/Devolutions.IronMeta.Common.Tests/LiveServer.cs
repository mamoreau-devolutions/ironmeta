using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>The domain controller of the live tests, from the environment.</summary>
/// <param name="Host">Its full name (<c>IRONMETA_TEST_SERVER</c>), which Kerberos needs.</param>
/// <param name="Credential">
/// A domain account: <c>IRONMETA_TEST_USER</c> (<c>DOMAIN\user</c>) and <c>IRONMETA_TEST_PASSWORD</c>.
/// </param>
internal sealed record LiveServer(string Host, NetworkCredential Credential)
{
    internal Uri KdcUrl => new($"tcp://{Host}:88");

    /// <summary>
    /// The service of our own servers: <c>IRONMETA_TEST_SERVICE</c> is its principal name, and
    /// <c>IRONMETA_TEST_SERVICE_USER</c> (<c>user@realm</c>, as in the directory) and <c>IRONMETA_TEST_SERVICE_PASSWORD</c>
    /// its account, which must allow AES.
    /// </summary>
    internal static KerberosServiceKey GetService()
    {
        var user = Variable("IRONMETA_TEST_SERVICE_USER").Split('@');
        return new KerberosServiceKey
        {
            ServicePrincipalName = Variable("IRONMETA_TEST_SERVICE"),
            Realm = user[1],
            Account = new NetworkCredential(user[0], Variable("IRONMETA_TEST_SERVICE_PASSWORD")),
        };
    }

    /// <summary>Skips the test when there is no server.</summary>
    internal static LiveServer Get()
    {
        var user = Variable("IRONMETA_TEST_USER").Split('\\');
        return new LiveServer(
            Variable("IRONMETA_TEST_SERVER"),
            new NetworkCredential(user[^1], Variable("IRONMETA_TEST_PASSWORD"), user.Length > 1 ? user[0] : ""));
    }

    /// <summary>
    /// The certificate in the file <c>IRONMETA_TEST_KDC_PROXY_CA</c>, for a KDC proxy that the machine does not trust; null
    /// when it does.
    /// </summary>
    internal static X509Certificate2Collection? KdcProxyAuthorities()
    {
        if (Environment.GetEnvironmentVariable("IRONMETA_TEST_KDC_PROXY_CA") is not { Length: > 0 } path)
        {
            return null;
        }

        var authorities = new X509Certificate2Collection();
        authorities.ImportFromPemFile(path);
        return authorities;
    }

    internal static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }
}

/// <summary>Just enough LDAP (RFC 4511) for a SASL bind and a "Who am I?" (RFC 4532).</summary>
internal sealed class LiveLdap(Stream stream) : IDisposable
{
    private int _messageId;

    /// <summary>The last protected message of the server.</summary>
    internal byte[] LastReply { get; private set; } = [];

    internal static async Task<LiveLdap> ConnectAsync(string host)
    {
        var client = new TcpClient();
        await client.ConnectAsync(host, 389);
        return new LiveLdap(client.GetStream());
    }

    /// <summary>LDAPS, with the <c>tls-server-end-point</c> binding of whatever certificate the server has.</summary>
    internal static async Task<(LiveLdap Ldap, byte[] Binding)> ConnectTlsAsync(string host)
    {
        var client = new TcpClient();
        await client.ConnectAsync(host, 636);
        var tls = new SslStream(client.GetStream());
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = host,
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        });
        return (new LiveLdap(tls), ChannelBindings.TlsServerEndPoint(tls.RemoteCertificate!.GetRawCertData()));
    }

    /// <summary>Authenticates in SPNEGO, then every message is a SASL buffer that the context protects.</summary>
    internal async Task<int> BindAsync(ISecurityContext context)
    {
        byte[] token = [];
        while (true)
        {
            var step = await context.StepAsync(token);
            if (step.IsComplete && step.Token.IsEmpty)
            {
                return 0;
            }

            var (code, reply) = await BindStepAsync("GSS-SPNEGO", step.Token);
            if (code is not (0 or 14) || context.IsComplete)
            {
                return code;
            }

            token = reply;
        }
    }

    /// <summary>The Kerberos mechanism of RFC 4752, with encryption of what follows.</summary>
    internal async Task BindGssApiAsync(ISecurityContext context)
    {
        var step = await context.StepAsync(default);
        var (code, reply) = await BindStepAsync("GSSAPI", step.Token);
        Assert.Equal(14, code);
        step = await context.StepAsync(reply);
        Assert.True(step.IsComplete);

        // The server offers its security layers in a token that it only signs.
        (code, reply) = await BindStepAsync("GSSAPI", step.Token);
        Assert.Equal(14, code);
        var layers = context.Unwrap(reply, out var encrypted);
        Assert.False(encrypted);
        Assert.Equal(4, layers.Length);
        Assert.NotEqual(0, layers[0] & 4);

        (code, _) = await BindStepAsync("GSSAPI", context.Wrap([4, 0, 0xFF, 0xFF]));
        Assert.Equal(0, code);
    }

    /// <summary>The authenticated identity, in a protected exchange.</summary>
    internal async Task<string> WhoAmIAsync(ISecurityContext context)
    {
        var token = context.Wrap(Message(writer =>
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.Application, 23, true)))
            {
                writer.WriteOctetString("1.3.6.1.4.1.4203.1.11.3"u8, new Asn1Tag(TagClass.ContextSpecific, 0));
            }
        }));
        var frame = new byte[4 + token.Length];
        BinaryPrimitives.WriteInt32BigEndian(frame, token.Length);
        token.CopyTo(frame, 4);
        await stream.WriteAsync(frame);

        var header = new byte[4];
        await stream.ReadExactlyAsync(header);
        var reply = new byte[BinaryPrimitives.ReadInt32BigEndian(header)];
        await stream.ReadExactlyAsync(reply);
        LastReply = reply;
        var clear = context.Unwrap(reply, out var encrypted);
        Assert.True(encrypted);

        var (code, fields) = ReadResult(clear, 24);
        Assert.Equal(0, code);
        while (fields.HasData)
        {
            var tag = fields.PeekTag();
            if (tag.TagValue == 11)
            {
                return Encoding.UTF8.GetString(fields.ReadOctetString(tag));
            }

            _ = fields.ReadEncodedValue();
        }

        return "";
    }

    public void Dispose() => stream.Dispose();

    private async Task<(int Code, byte[] Token)> BindStepAsync(string mechanism, ReadOnlyMemory<byte> token)
    {
        await stream.WriteAsync(Message(writer =>
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.Application, 0, true)))
            {
                writer.WriteInteger(3);
                writer.WriteOctetString([]);
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true)))
                {
                    writer.WriteOctetString(Encoding.ASCII.GetBytes(mechanism));
                    writer.WriteOctetString(token.Span);
                }
            }
        }));

        var header = new byte[2];
        await stream.ReadExactlyAsync(header);
        var lengthBytes = new byte[header[1] > 0x80 ? header[1] - 0x80 : 0];
        await stream.ReadExactlyAsync(lengthBytes);
        var length = lengthBytes.Length == 0 ? header[1] : lengthBytes.Aggregate(0, (sum, value) => (sum << 8) | value);
        var body = new byte[length];
        await stream.ReadExactlyAsync(body);

        var (code, fields) = ReadResult([.. header, .. lengthBytes, .. body], 1);
        var credentials = new Asn1Tag(TagClass.ContextSpecific, 7);
        return (code, fields.HasData ? fields.ReadOctetString(credentials) : []);
    }

    private byte[] Message(Action<AsnWriter> writeOperation)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(++_messageId);
            writeOperation(writer);
        }

        return writer.Encode();
    }

    private static (int Code, AsnReader Fields) ReadResult(byte[] message, int operation)
    {
        var fields = new AsnReader(message, AsnEncodingRules.BER).ReadSequence();
        _ = fields.ReadInteger();
        var result = fields.ReadSequence(new Asn1Tag(TagClass.Application, operation, true));
        var code = (int)new System.Numerics.BigInteger(result.ReadEnumeratedBytes().Span, isBigEndian: true);
        _ = result.ReadOctetString();
        _ = result.ReadOctetString();
        return (code, result);
    }
}

/// <summary>Just enough DCE RPC (MS-RPCE) to call the endpoint mapper with signed or encrypted PDUs.</summary>
internal sealed class LiveRpc(Stream stream, ISecurityContext context, byte authType, bool encrypt) : IDisposable
{
    internal const byte Negotiate = 9;
    internal const byte Ntlm = 10;
    internal const byte Kerberos = 16;

    private const int HeaderLength = 16;
    private const int TrailerLength = 8;

    private const byte RequestType = 0;
    private const byte ResponseType = 2;
    private const byte BindType = 11;
    private const byte BindAckType = 12;
    private const byte AlterContextType = 14;
    private const byte AlterContextResponseType = 15;
    private const byte Auth3Type = 16;

    private int _callId;

    internal static async Task<LiveRpc> ConnectAsync(string host, ISecurityContext context, byte authType, bool encrypt)
    {
        var client = new TcpClient();
        await client.ConnectAsync(host, 135);
        return new LiveRpc(client.GetStream(), context, authType, encrypt);
    }

    internal async Task BindAsync()
    {
        var type = BindType;
        byte[] token = [];
        while (!context.IsComplete)
        {
            var step = await context.StepAsync(token);
            if (step.Token.IsEmpty)
            {
                Assert.True(step.IsComplete);
                return;
            }

            if (step.IsComplete)
            {
                type = Auth3Type;
            }

            await WriteAsync(type, type == Auth3Type ? new byte[4] : PresentationContext(), step.Token);
            if (type == Auth3Type)
            {
                return;
            }

            var (replyType, body, authLength) = await ReadAsync();
            Assert.Equal(type == BindType ? BindAckType : AlterContextResponseType, replyType);
            token = body[^authLength..];
            type = AlterContextType;
        }
    }

    /// <summary>Calls <c>ept_lookup</c> for one entry, and returns the call's status.</summary>
    internal async Task<uint> LookupAsync(Action<byte[]>? alterReply = null)
    {
        var stub = new WireWriter();
        stub.WriteUInt32LittleEndian(0);
        stub.WriteUInt32LittleEndian(0);
        stub.WriteUInt32LittleEndian(0);
        stub.WriteUInt32LittleEndian(1);
        stub.WriteZeros(20);
        stub.WriteUInt32LittleEndian(1);
        var padding = (16 - (stub.Length % 16)) % 16;
        stub.WriteZeros(padding);

        // The header, then the allocation hint, the context and the operation (2), all covered by the signature.
        const int prefixLength = HeaderLength + 8;
        var tokenLength = encrypt ? context.Sizes.SecurityTrailer : context.Sizes.MaxSignature;
        var pdu = new WireWriter();
        WriteHeader(pdu, RequestType, prefixLength + stub.Length + TrailerLength + tokenLength, tokenLength);
        pdu.WriteInt32LittleEndian(stub.Length - padding);
        pdu.WriteUInt16LittleEndian(0);
        pdu.WriteUInt16LittleEndian(2);
        pdu.WriteBytes(stub.WrittenSpan);
        WriteTrailer(pdu, padding);
        var request = pdu.ToArray();
        var token = encrypt
            ? context.Seal(
                request.AsSpan(0, prefixLength),
                request.AsSpan(prefixLength, stub.Length),
                request.AsSpan(prefixLength + stub.Length))
            : context.Sign(request);
        Assert.Equal(tokenLength, token.Length);
        await stream.WriteAsync((byte[])[.. request, .. token]);

        var (type, reply, authLength) = await ReadAsync();
        Assert.Equal(ResponseType, type);
        alterReply?.Invoke(reply);
        var trailer = reply.Length - authLength - TrailerLength;
        if (encrypt)
        {
            context.Unseal(
                reply.AsSpan(0, prefixLength),
                reply.AsSpan(prefixLength, trailer - prefixLength),
                reply.AsSpan(trailer, TrailerLength),
                reply.AsSpan(reply.Length - authLength));
        }
        else
        {
            context.VerifySignature(reply.AsSpan(0, reply.Length - authLength), reply.AsSpan(reply.Length - authLength));
        }

        return BinaryPrimitives.ReadUInt32LittleEndian(reply.AsSpan(trailer - reply[trailer + 2] - 4));
    }

    public void Dispose() => stream.Dispose();

    private async Task WriteAsync(byte type, byte[] body, ReadOnlyMemory<byte> token)
    {
        var pdu = new WireWriter();
        WriteHeader(pdu, type, HeaderLength + body.Length + TrailerLength + token.Length, token.Length);
        pdu.WriteBytes(body);
        WriteTrailer(pdu, 0);
        pdu.WriteBytes(token.Span);
        await stream.WriteAsync(pdu.WrittenMemory);
    }

    private void WriteHeader(WireWriter pdu, byte type, int length, int authLength)
    {
        // Version 5.0, first and last fragment, with header signing (which bind negotiates), little endian.
        pdu.WriteBytes([5, 0, type, (byte)(type is BindType or AlterContextType ? 7 : 3), 0x10, 0, 0, 0]);
        pdu.WriteUInt16LittleEndian((ushort)length);
        pdu.WriteUInt16LittleEndian((ushort)authLength);
        pdu.WriteInt32LittleEndian(type == Auth3Type ? _callId : ++_callId);
    }

    private void WriteTrailer(WireWriter pdu, int padding)
    {
        pdu.WriteBytes([authType, (byte)(encrypt ? 6 : 5), (byte)padding, 0]);
        pdu.WriteUInt32LittleEndian(0);
    }

    private static byte[] PresentationContext()
    {
        var body = new WireWriter();
        body.WriteUInt16LittleEndian(5840);
        body.WriteUInt16LittleEndian(5840);
        body.WriteUInt32LittleEndian(0);
        body.WriteUInt32LittleEndian(1);
        body.WriteUInt16LittleEndian(0);
        body.WriteUInt16LittleEndian(1);
        body.WriteGuid(new Guid("e1af8308-5d1f-11c9-91a4-08002b14a0fa"));
        body.WriteUInt32LittleEndian(3);
        body.WriteGuid(new Guid("8a885d04-1ceb-11c9-9fe8-08002b104860"));
        body.WriteUInt32LittleEndian(2);
        return body.ToArray();
    }

    private async Task<(byte Type, byte[] Pdu, int AuthLength)> ReadAsync()
    {
        var header = new byte[HeaderLength];
        await stream.ReadExactlyAsync(header);
        var body = new byte[BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(8)) - HeaderLength];
        await stream.ReadExactlyAsync(body);
        return (header[2], [.. header, .. body], BinaryPrimitives.ReadUInt16LittleEndian(header.AsSpan(10)));
    }
}
