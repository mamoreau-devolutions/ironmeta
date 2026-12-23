using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Tests;

/// <summary>TLS for <c>proxy.example.com</c>, and connections over real sockets.</summary>
internal static class TestTls
{
    public static X509Certificate2 Certificate { get; } = CreateCertificate();

    /// <summary>TLS of the server, over the connection of a client.</summary>
    public static async Task<TlsStream> AcceptAsync(Stream stream)
    {
        var tls = new TlsStream(stream);
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            // Offline: it would look for the issuer on the network.
            ServerCertificateContext = SslStreamCertificateContext.Create(Certificate, null, offline: true),
        });
        return tls;
    }

    /// <summary>TLS of the client, which trusts the certificate above and no other.</summary>
    public static async Task<TlsStream> ConnectAsync(Stream stream)
    {
        var tls = new TlsStream(stream);
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "proxy.example.com",
            RemoteCertificateValidationCallback = IsTrusted,
        });
        return tls;
    }

    public static bool IsTrusted(object sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors) =>
        certificate!.GetRawCertData().AsSpan().SequenceEqual(Certificate.RawData);

    /// <summary>The two ends of a connection over loopback, with TLS or without.</summary>
    public static async Task<(Stream Client, Stream Server)> ConnectSocketsAsync(bool isTls)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(listener.LocalEndpoint);
        var client = new NetworkStream(socket, ownsSocket: true);
        var server = new NetworkStream(await listener.AcceptSocketAsync(), ownsSocket: true);
        if (!isTls)
        {
            return (client, server);
        }

        var accepting = AcceptAsync(server);
        return (await ConnectAsync(client), await accepting);
    }

    private static X509Certificate2 CreateCertificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=proxy.example.com", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("proxy.example.com");
        request.CertificateExtensions.Add(names.Build());
        using var made = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

        // Schannel takes no ephemeral key.
        return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);
    }
}
