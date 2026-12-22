using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>The server end of an in-memory connection, driven by a test.</summary>
internal sealed class ScriptedServer(Stream stream)
{
    public static readonly TimeSpan Patience = TimeSpan.FromSeconds(20);

    private readonly ReceiveBuffer _received = new();

    public Stream Stream { get; private set; } = stream;

    public SaslLayer? Layer { get; set; }

    /// <summary>A client over an in-memory connection, with its server.</summary>
    public static async Task<(LdapClient Client, ScriptedServer Server)> ConnectAsync(LdapClientOptions? options = null)
    {
        var (client, serverEnd) = Duplex.Create();
        options ??= new LdapClientOptions { ServerName = "dc.example.com" };
        return (await LdapClient.ConnectAsync(new ConnectedStream(client), options), new ScriptedServer(serverEnd));
    }

    public async Task<LdapMessage> ReceiveAsync()
    {
        using var timeout = new CancellationTokenSource(Patience);
        while (true)
        {
            if (Layer is null)
            {
                if (LdapMessage.TryGetLength(_received.Span, out var length) && _received.Count >= length)
                {
                    var message = LdapMessage.Decode(_received.Span[..(int)length]);
                    _received.Consume((int)length);
                    return message;
                }
            }
            else if (Layer.TryGetLength(_received.Span, out var wrapped) && _received.Count >= wrapped)
            {
                var message = LdapMessage.Decode(Layer.Unwrap(_received.Span[..wrapped]));
                _received.Consume(wrapped);
                return message;
            }

            var count = await Stream.ReadAsync(_received.GetMemory(4096), timeout.Token);
            Assert.True(count > 0, "the client closed the connection");
            _received.Advance(count);
        }
    }

    public async Task<int> ReceiveAsync<T>()
        where T : ProtocolOp
    {
        var message = await ReceiveAsync();
        Assert.IsType<T>(message.ProtocolOp);
        return message.MessageId;
    }

    public byte[] Encode(int id, ProtocolOp operation, params Control[] controls)
    {
        var bytes = new LdapMessage(id, operation, controls).Encode();
        return Layer?.Wrap(bytes) ?? bytes;
    }

    public ValueTask SendAsync(int id, ProtocolOp operation, params Control[] controls) =>
        Stream.WriteAsync(Encode(id, operation, controls));

    /// <summary>
    /// Answers the binds of a client with a SASL or Sicily authentication; returns the final response.
    /// </summary>
    public async Task<byte[]> AcceptAsync(Acceptor acceptor)
    {
        while (true)
        {
            var message = await ReceiveAsync();
            var bind = Assert.IsType<BindRequest>(message.ProtocolOp);
            var credentials = Assert.IsType<BindAuthentication.Sasl>(bind.Authentication).Credentials;
            var step = await acceptor.StepAsync(credentials ?? []);
            var code = step.Client is null ? ResultCode.SaslBindInProgress : ResultCode.Success;
            var response = new BindResponse(new LdapResult(code), step.Token);
            if (step.Client is not null)
            {
                return Encode(message.MessageId, response);
            }

            await SendAsync(message.MessageId, response);
        }
    }

    public async Task StartTlsAsync(X509Certificate2 certificate, bool answer = false)
    {
        if (answer)
        {
            await SendAsync(
                await ReceiveAsync<ExtendedRequest>(),
                new ExtendedResponse(LdapResult.Success, ExtendedOids.StartTls));
        }

        var tls = new SslStream(Stream);
        await tls.AuthenticateAsServerAsync(certificate);
        Stream = tls;
    }
}
