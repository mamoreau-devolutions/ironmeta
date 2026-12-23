using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Xunit;
using ServerPreLoginStream = Devolutions.IronSql.Server.PreLoginStream;

namespace Devolutions.IronSql.Tests.Server;

/// <summary>The least of a client: a <see cref="ClientConnector"/> and the messages the tests hand it.</summary>
internal sealed class TestTdsClient : IDisposable
{
    /// <summary>How long any one step may take: a connection that is lost fails its test, and not the whole run.</summary>
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private readonly ServerPreLoginStream _raw;
    private readonly Stream _stream;
    private SslStream? _tls;
    private byte _packetId = 1;

    internal TestTdsClient(Stream stream)
    {
        _stream = stream;
        _raw = new ServerPreLoginStream(stream);
    }

    public static X509Certificate2 Certificate { get; } = CreateCertificate();

    public ConnectionResult Result { get; private set; } = null!;

    /// <summary>The stream requests go to.</summary>
    public Stream Current => _tls is null ? _raw : _tls;

    public int PacketSize { get; set; } = Packet.DefaultSize;

    public static X509Certificate2 CreateCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    public static SqlConfig Config(EncryptionMode encryption = EncryptionMode.NotSupported) => new()
    {
        Encryption = encryption,
        TrustServerCertificate = true,
        Credentials = new SqlCredentials.Login("sa", "secret"),
    };

    public static Task<TestTdsClient> ConnectAsync(
        TestServer server,
        SqlConfig? config = null,
        ISecurityContext? security = null,
        SessionRecovery? recovery = null) =>
        ConnectAsync(server.Connect(), config, security, recovery);

    public static async Task<TestTdsClient> ConnectAsync(
        Stream stream,
        SqlConfig? config = null,
        ISecurityContext? security = null,
        SessionRecovery? recovery = null)
    {
        var client = new TestTdsClient(stream);
        try
        {
            var connector = new ClientConnector(config ?? Config(), "localhost", 1433)
            {
                Recovery = recovery?.FeatureData(),
            };
            await client.LogInAsync(connector, security);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    public async Task StartTlsAsync(bool inPreLogin)
    {
        _raw.StartTls(inPreLogin);
        _tls = new SslStream(_raw, leaveInnerStreamOpen: true);
        var options = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
            EnabledSslProtocols = inPreLogin ? SslProtocols.Tls12 : SslProtocols.Tls13,
        };
        if (!inPreLogin)
        {
            options.ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")];
        }

        await _tls.AuthenticateAsClientAsync(options).WaitAsync(Limit);
        await _raw.EndHandshakeAsync(default).AsTask().WaitAsync(Limit);
        if (!inPreLogin)
        {
            Assert.Equal("tds/8.0", _tls.NegotiatedApplicationProtocol.ToString());
        }
    }

    public static TestTdsClient Open(TestServer server) => new(server.Connect());

    public async Task SendAsync(
        PacketType type,
        byte[] payload,
        PacketStatus firstStatus = PacketStatus.None,
        bool thenDisableTls = false)
    {
        var writer = new WireWriter();
        Packet.WriteMessage(writer, type, payload, PacketSize, firstStatus, ref _packetId);
        for (var packets = writer.WrittenMemory; !packets.IsEmpty;)
        {
            var length = PacketHeader.Decode(packets.Span).Length;
            await Current.WriteAsync(packets[..length]).AsTask().WaitAsync(Limit);
            await Current.FlushAsync().WaitAsync(Limit);
            packets = packets[length..];
            if (thenDisableTls)
            {
                DisableTls();
            }
        }
    }

    public Task SendBatchAsync(string sql, PacketStatus status = PacketStatus.None, ulong transaction = 0) =>
        SendAsync(PacketType.SqlBatch, new SqlBatch(new AllHeaders(transaction), sql).Encode(), status);

    public Task SendCallAsync(params RpcCall[] calls) =>
        SendAsync(PacketType.Rpc, new RpcRequest(new AllHeaders(), calls).Encode());

    public async Task<List<Token>> BatchAsync(
        string sql,
        PacketStatus status = PacketStatus.None,
        ulong transaction = 0)
    {
        await SendBatchAsync(sql, status, transaction);
        return await ReadTokensAsync();
    }

    public async Task<List<Token>> CallAsync(params RpcCall[] calls)
    {
        await SendCallAsync(calls);
        return await ReadTokensAsync();
    }

    public async Task<List<Token>> ReadTokensAsync() => Decode(await ReadMessageAsync(), ColumnEncryption);

    public bool ColumnEncryption => Result?.Feature(FeatureId.ColumnEncryption) is not null;

    public static List<Token> Decode(byte[] message, bool columnEncryption = false)
    {
        var decoder = new TokenDecoder(TdsVersion.V7_4) { ColumnEncryption = columnEncryption };
        var tokens = new List<Token>();
        var reader = new TdsReader(message);
        while (!reader.IsEmpty)
        {
            tokens.Add(decoder.Decode(ref reader));
        }

        return tokens;
    }

    /// <summary>Reads a message; throws <see cref="EndOfStreamException"/> when the server left.</summary>
    public async Task<byte[]> ReadMessageAsync()
    {
        var message = new WireWriter();
        while (true)
        {
            var packet = await ReadPacketAsync();
            message.WriteBytes(packet.Payload);
            if (packet.Header.IsEndOfMessage)
            {
                return message.ToArray();
            }
        }
    }

    public async Task<(PacketHeader Header, byte[] Payload)> ReadPacketAsync()
    {
        var header = new byte[PacketHeader.Size];
        await Current.ReadExactlyAsync(header).AsTask().WaitAsync(Limit);
        var decoded = PacketHeader.Decode(header);
        var payload = new byte[decoded.PayloadLength];
        await Current.ReadExactlyAsync(payload).AsTask().WaitAsync(Limit);
        return (decoded, payload);
    }

    public async Task SendSmpAsync(SmpHeader header, byte[]? packet = null)
    {
        var writer = new WireWriter();
        if (packet is null)
        {
            header.Encode(writer);
        }
        else
        {
            header.Encode(writer, packet);
        }

        await Current.WriteAsync(writer.WrittenMemory).AsTask().WaitAsync(Limit);
        await Current.FlushAsync().WaitAsync(Limit);
    }

    public async Task<(SmpHeader Header, byte[] Data)> ReadSmpAsync()
    {
        var header = new byte[SmpHeader.Size];
        await Current.ReadExactlyAsync(header).AsTask().WaitAsync(Limit);
        var decoded = SmpHeader.Decode(header);
        var data = new byte[decoded.DataLength];
        await Current.ReadExactlyAsync(data).AsTask().WaitAsync(Limit);
        return (decoded, data);
    }

    public void Dispose()
    {
        _tls?.Dispose();
        _stream.Dispose();
    }

    private void DisableTls()
    {
        _tls?.Dispose();
        _tls = null;
        _raw.EndTls();
    }

    private async Task LogInAsync(ClientConnector connector, ISecurityContext? security)
    {
        var step = connector.Step();
        while (true)
        {
            switch (step)
            {
                case ConnectorStep.Send send:
                    await SendAsync(send.Type, send.Payload, thenDisableTls: send.ThenDisableTls);
                    step = connector.Step();
                    break;
                case ConnectorStep.Receive:
                    step = connector.Step(await ReadMessageAsync());
                    break;
                case ConnectorStep.TlsHandshake handshake:
                    await StartTlsAsync(handshake.InPreLogin);
                    connector.TlsEstablished();
                    step = connector.Step();
                    break;
                case ConnectorStep.Authenticate authenticate:
                    var next = await security!.StepAsync(authenticate.ServerToken);
                    step = connector.ProvideSecurityToken(next.Token.Span);
                    break;
                case ConnectorStep.AcquireToken acquire:
                    step = connector.ProvideFedAuthToken($"token for {acquire.Info.Spn}");
                    break;
                case ConnectorStep.Connected connected:
                    Result = connected.Result;
                    PacketSize = connected.Result.PacketSize;
                    return;
            }
        }
    }
}
