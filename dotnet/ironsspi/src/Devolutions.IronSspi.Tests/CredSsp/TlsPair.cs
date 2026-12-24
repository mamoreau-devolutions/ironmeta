using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Channels;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>
/// A stream in memory whose reads and writes have the pieces of the other side: for TLS, its flights.
/// </summary>
internal sealed class MemoryLink : Stream
{
    private readonly ChannelReader<byte[]> _reader;
    private readonly ChannelWriter<byte[]> _writer;
    private ReadOnlyMemory<byte> _rest;

    private MemoryLink(Channel<byte[]> input, Channel<byte[]> output) => (_reader, _writer) = (input.Reader, output.Writer);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    internal static (MemoryLink First, MemoryLink Second) Create()
    {
        var (one, other) = (Channel.CreateUnbounded<byte[]>(), Channel.CreateUnbounded<byte[]>());
        return (new MemoryLink(one, other), new MemoryLink(other, one));
    }

    /// <summary>What the other side wrote at once; null when it is gone.</summary>
    internal async Task<byte[]?> ReadPieceAsync(CancellationToken cancellationToken = default) =>
        await _reader.WaitToReadAsync(cancellationToken) && _reader.TryRead(out var piece) ? piece : null;

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        if (_rest.IsEmpty)
        {
            _rest = await ReadPieceAsync(cancellationToken);
        }

        var length = Math.Min(buffer.Length, _rest.Length);
        _rest[..length].CopyTo(buffer);
        _rest = _rest[length..];
        return length;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (!buffer.IsEmpty)
        {
            _ = _writer.TryWrite(buffer.ToArray());
        }

        return default;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        _ = _writer.TryComplete();
        base.Dispose(disposing);
    }
}

/// <summary>
/// Both sides of a TLS session, after its handshake, and the certificates of the servers in the tests.
/// </summary>
internal sealed class TlsPair : IDisposable
{
    private readonly X509Certificate2 _certificate;

    private TlsPair(X509Certificate2 certificate, SslStream client, SslStream server) =>
        (_certificate, Client, Server) = (certificate, client, server);

    internal SslStream Client { get; }

    internal SslStream Server { get; }

    internal static async Task<TlsPair> CreateAsync(bool isRsa = true)
    {
        var certificate = CreateCertificate(isRsa);
        var (one, other) = MemoryLink.Create();
        var (client, server) = (new SslStream(one), new SslStream(other));
        await Task.WhenAll(AuthenticateAsServerAsync(server, certificate), AuthenticateAsClientAsync(client));
        return new TlsPair(certificate, client, server);
    }

    internal static Task AuthenticateAsClientAsync(SslStream stream, string name = "server.example.com") =>
        stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = name,
            RemoteCertificateValidationCallback = static (_, _, _, _) => true,
            AllowTlsResume = false,
        });

    internal static Task AuthenticateAsServerAsync(
        SslStream stream, X509Certificate2 certificate, SslProtocols protocols = SslProtocols.None) =>
        stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = certificate,
            EnabledSslProtocols = protocols,
            AllowTlsResume = false,
        });

    internal static X509Certificate2 CreateCertificate(bool isRsa)
    {
        using var key = CreateKey(isRsa);
        using var certificate = CreateCertificate(key);

        // The TLS of Windows does not take a key that is in memory only.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }

    internal static AsymmetricAlgorithm CreateKey(bool isRsa) =>
        isRsa ? RSA.Create(2048) : ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>The certificate of a key that stays in memory.</summary>
    internal static X509Certificate2 CreateCertificate(AsymmetricAlgorithm key)
    {
        const string name = "CN=server.example.com";
        var request = key is RSA rsa
            ? new CertificateRequest(name, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest(name, (ECDsa)key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("server.example.com");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    }

    public void Dispose()
    {
        Client.Dispose();
        Server.Dispose();
        _certificate.Dispose();
    }
}
