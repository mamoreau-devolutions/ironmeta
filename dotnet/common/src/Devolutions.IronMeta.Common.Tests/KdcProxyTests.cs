using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>A KDC proxy (MS-KKDCP) on this machine, with a certificate of an authority that only the options know.</summary>
[Collection(NativeHttpTests.Name)]
public sealed class KdcProxyTests
{
    private const string Token = "token-that-must-not-show";
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(60);

    [Fact]
    public async Task TrustsTheAuthoritiesOfTheOptions()
    {
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost"));
        var error = await FailAsync(proxy, authority.Certificates);

        await AssertReachedAsync(proxy, error);
        Assert.Equal(1, proxy.Requests);
    }

    [Fact]
    public async Task RefusesOtherCertificates()
    {
        using var authority = new Authority();
        using var other = new Authority();
        await using (var proxy = new Proxy(other.Issue("localhost")))
        {
            Assert.IsType<AuthenticationException>(
                (await FailAsync(proxy, authority.Certificates)).GetBaseException());
            _ = await FailAsync(proxy, null);
            _ = await FailAsync(proxy, []);
            Assert.Equal(0, proxy.Requests);
        }

        await using (var proxy = new Proxy(authority.Issue("elsewhere.example.com")))
        {
            Assert.IsType<AuthenticationException>(
                (await FailAsync(proxy, authority.Certificates)).GetBaseException());
            Assert.Equal(0, proxy.Requests);
        }

        await using (var proxy = new Proxy(authority.Issue("localhost", serverAuthentication: false)))
        {
            _ = await FailAsync(proxy, authority.Certificates);
            Assert.Equal(0, proxy.Requests);
        }
    }

    /// <summary>The proxy is reached as the process: Windows may refuse the TLS to the user of the caller.</summary>
    [SkippableTheory]
    [MemberData(nameof(ImpersonationTests.Users), MemberType = typeof(ImpersonationTests))]
    public async Task ReachesTheProxyWhileTheCallerImpersonates(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost"));
        await AssertReachedAsync(proxy, await FailAsync(proxy, authority.Certificates));
        var error = await WindowsUser.RunAsync(kind, flows, () => FailAsync(proxy, authority.Certificates));
        await AssertReachedAsync(proxy, error);
        Assert.Equal(2, proxy.Requests);
    }

    /// <summary>While one context uses its authorities, another without them does not get them.</summary>
    [Fact]
    public async Task KeepsContextsApart()
    {
        var answer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Answering = answer.Task };
        var trusting = FailAsync(proxy, authority.Certificates);
        await ReachAsync(proxy, trusting);
        _ = await FailAsync(proxy, null);
        Assert.False(trusting.IsCompleted);
        answer.SetResult();
        _ = await trusting;
        Assert.Equal(1, proxy.Requests);
    }

    /// <summary>
    /// The authorities of the options are enough: the system does not look for the issuer on the network first, which can take
    /// longer than the step may where that network is closed.
    /// </summary>
    [Fact]
    public async Task LooksForNoIssuerThatItHas()
    {
        using var issuer = new TcpListener(IPAddress.Loopback, 0);
        issuer.Start();
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue(
            "localhost", issuer: $"http://127.0.0.1:{((IPEndPoint)issuer.LocalEndpoint).Port}/authority.cer"));
        var failing = FailAsync(proxy, authority.Certificates);

        // Nobody answers there: the exchange would wait for it.
        var asked = issuer.AcceptTcpClientAsync();
        Assert.Same(proxy.Requested, await Task.WhenAny(proxy.Requested, asked).WaitAsync(s_patience));
        _ = await failing;
        Assert.False(asked.IsCompleted);
        issuer.Stop();
        _ = await Record.ExceptionAsync(() => asked);
    }

    /// <summary>
    /// While one context uses its authorities, those without any share a client, but not the cookies of a proxy: they may be of
    /// different users.
    /// </summary>
    [Fact]
    public async Task KeepsNoCookies()
    {
        var answer = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var authority = new Authority();
        await using var busy = new Proxy(authority.Issue("localhost")) { Answering = answer.Task };
        await using var proxy = new Proxy(null);
        var trusting = FailAsync(busy, authority.Certificates);
        await ReachAsync(busy, trusting);
        _ = await FailAsync(proxy, null);
        _ = await FailAsync(proxy, null);
        answer.SetResult();
        _ = await trusting;
        Assert.Equal(2, proxy.Requests);
        Assert.False(proxy.HasReceivedACookie);
    }

    /// <summary>Such as the page of a portal, with a status of success.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("<html>Please sign in.</html>")]
    [InlineData("0\0")]
    [InlineData("0\u0008\u00a0\u0006\u0004\u0004\0\0\0\0")]
    public async Task TellsWhatIsNotAKdc(string page)
    {
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Page = Encoding.Latin1.GetBytes(page) };
        Assert.IsType<InvalidDataException>((await FailAsync(proxy, authority.Certificates)).InnerException);
    }

    /// <summary>A redirection would give the request, and the token of the URL, to someone else.</summary>
    [Fact]
    public async Task DoesNotFollowARedirection()
    {
        using var authority = new Authority();
        await using var elsewhere = new Proxy(authority.Issue("localhost"));
        await using var proxy = new Proxy(authority.Issue("localhost")) { Location = elsewhere.Url };
        Assert.Contains(
            "307", (await FailAsync(proxy, authority.Certificates)).InnerException!.Message, StringComparison.Ordinal);
        Assert.Equal(0, elsewhere.Requests);
    }

    /// <summary>Disposing ends the exchange, and the step says why.</summary>
    [Fact]
    public async Task DisposingEndsAStep()
    {
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Answering = new TaskCompletionSource().Task };
        var context = SecurityContext.CreateClient(Options(proxy, authority.Certificates));
        var step = context.StepAsync(default).AsTask();
        await ReachAsync(proxy, step);
        context.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => step.WaitAsync(s_patience));
    }

    [Fact]
    public async Task CancelsAndCopiesTheOptions()
    {
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Answering = new TaskCompletionSource().Task };
        var options = Options(proxy, authority.Certificates).For(new ConnectedStream(Stream.Null));
        Assert.Same(authority.Certificates, options.KdcCertificateAuthorities);
        using var source = new CancellationTokenSource();
        var context = SecurityContext.CreateClient(options);
        var step = context.StepAsync(default, source.Token).AsTask();
        await ReachAsync(proxy, step);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => step.WaitAsync(s_patience));
        context.Dispose();
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ReachesTheKdc(SecurityPackage package)
    {
        var server = LiveServer.Get();
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Kdc = server.Host };
        using var context = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = server.Credential,
            TargetName = $"ldap/{server.Host}",
            KdcUrl = proxy.Url,
            KdcCertificateAuthorities = authority.Certificates,
        });
        using var ldap = await LiveLdap.ConnectAsync(server.Host);
        if (package == SecurityPackage.Kerberos)
        {
            await ldap.BindGssApiAsync(context);
        }
        else
        {
            Assert.Equal(0, await ldap.BindAsync(context));
        }

        Assert.Equal("Kerberos", context.PackageName);
        Assert.True(proxy.Requests >= 2);
        Assert.EndsWith(
            $@"\{server.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
    }

    [SkippableFact]
    public async Task ReachesTheKdcForDpapiNg()
    {
        var server = LiveServer.Get();
        var sid = LiveServer.Variable("IRONMETA_TEST_SID");
        using var authority = new Authority();
        await using var proxy = new Proxy(authority.Issue("localhost")) { Kdc = server.Host };
        var blob = await DpapiNg.ProtectAsync("a secret"u8.ToArray(), sid, Options(authority.Certificates));
        Assert.Equal("a secret"u8.ToArray(), await DpapiNg.UnprotectAsync(blob, Options(authority.Certificates)));
        var requests = proxy.Requests;
        Assert.True(requests >= 4);

        // Without trust, nothing is sent to the proxy. Whether NTLM then does instead is up to the domain controller.
        using var other = new Authority();
        foreach (var authorities in new[] { other.Certificates, null })
        {
            try
            {
                _ = await DpapiNg.UnprotectAsync(blob, Options(authorities));
            }
            catch (DpapiNgException)
            {
            }
        }

        Assert.Equal(requests, proxy.Requests);

        DpapiNgOptions Options(X509Certificate2Collection? authorities) => new()
        {
            Server = server.Host,
            Credential = server.Credential,
            KdcUrl = proxy.Url,
            KdcCertificateAuthorities = authorities,
        };
    }

    private static ClientSecurityOptions Options(Proxy proxy, X509Certificate2Collection? authorities) => new()
    {
        Package = SecurityPackage.Kerberos,
        Credential = new NetworkCredential("alice", "a password", "EXAMPLE.COM"),
        TargetName = "ldap/dc.example.com",
        KdcUrl = proxy.Url,
        KdcCertificateAuthorities = authorities,
    };

    /// <summary>Waits until the step has asked the proxy, or tells why it did not.</summary>
    private static async Task ReachAsync(Proxy proxy, Task step)
    {
        if (await Task.WhenAny(proxy.Requested, step).WaitAsync(s_patience) == step)
        {
            await step;
            var error = step is Task<SecurityContextException> failed ? await failed : null;

            await FailWithBothSidesAsync(proxy, error);
        }
    }

    /// <summary>The step got as far as the proxy, which has no KDC behind it.</summary>
    private static async Task AssertReachedAsync(Proxy proxy, SecurityContextException error)
    {
        if (error.InnerException?.Message.Contains("503", StringComparison.Ordinal) != true)
        {
            await FailWithBothSidesAsync(proxy, error);
        }
    }

    private static async Task FailWithBothSidesAsync(Proxy proxy, Exception? error)
    {
        // Then its side of the connections is complete.
        await proxy.StopAsync();
        Assert.Fail(
            $"the step ended without a request to the proxy: {error?.ToString() ?? "it succeeded"}{Environment.NewLine}"
            + $"The proxy had {proxy.Connections} connections, of which these failed: "
            + string.Join(Environment.NewLine, proxy.Failures));
    }

    private static async Task<SecurityContextException> FailAsync(Proxy proxy, X509Certificate2Collection? authorities)
    {
        using var context = SecurityContext.CreateClient(Options(proxy, authorities));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => context.StepAsync(default).AsTask().WaitAsync(s_patience));
        Assert.Equal(SecurityError.NoAuthority, error.Error);
        Assert.DoesNotContain(Token, error.ToString(), StringComparison.Ordinal);
        return error;
    }

    private sealed class Authority : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly X509Certificate2 _certificate;

        internal Authority()
        {
            var request = new CertificateRequest("CN=Test authority", _key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            _certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
            Certificates = [X509CertificateLoader.LoadCertificate(_certificate.RawData)];
        }

        internal X509Certificate2Collection Certificates { get; }

        /// <param name="name">The host.</param>
        /// <param name="serverAuthentication">Whether it is for a server.</param>
        /// <param name="issuer">Where the certificate says that the one of the authority is.</param>
        internal X509Certificate2 Issue(string name, bool serverAuthentication = true, string? issuer = null)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(name);
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                [new Oid(serverAuthentication ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2")], false));
            if (issuer is not null)
            {
                request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [issuer]));
            }

            using var certificate = request.Create(
                _certificate, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [1, 2, 3]);
            using var withKey = certificate.CopyWithPrivateKey(key);

            // Windows only serves TLS with a key from a file.
            return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        }

        public void Dispose()
        {
            _certificate.Dispose();
            Certificates[0].Dispose();
            _key.Dispose();
        }
    }

    /// <summary>One request per connection, over TLS.</summary>
    private sealed class Proxy : IAsyncDisposable
    {
        private readonly X509Certificate2? _certificate;
        private readonly SslStreamCertificateContext? _context;
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stopping = new();
        private readonly TaskCompletionSource _requested = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Task _running;
        private int _requests;

        /// <param name="certificate">Null for no TLS.</param>
        internal Proxy(X509Certificate2? certificate)
        {
            _certificate = certificate;

            // Offline: it would look for the issuer on the network too.
            _context = certificate is null ? null : SslStreamCertificateContext.Create(certificate, null, offline: true);
            _listener.Start();
            _running = RunAsync();
        }

        /// <summary>The KDC behind it; none answers with an error.</summary>
        internal string? Kdc { get; init; }

        /// <summary>What an answer waits for.</summary>
        internal Task Answering { get; init; } = Task.CompletedTask;

        /// <summary>What it answers instead of a KDC's reply, with a status of success.</summary>
        internal byte[]? Page { get; init; }

        /// <summary>Where it redirects.</summary>
        internal Uri? Location { get; init; }

        internal bool HasReceivedACookie { get; private set; }

        internal int Connections { get; private set; }

        /// <summary>How its connections ended, but for those that got an answer.</summary>
        internal ConcurrentQueue<Exception> Failures { get; } = new();

        internal int Requests => _requests;

        internal Task Requested => _requested.Task;

        internal Uri Url => new($"{(_certificate is null ? "http" : "https")}://localhost:{((IPEndPoint)_listener.LocalEndpoint).Port}/KdcProxy/{Token}");

        internal async Task StopAsync()
        {
            await _stopping.CancelAsync();
            _listener.Stop();
            await _running.WaitAsync(s_patience);
        }

        public async ValueTask DisposeAsync()
        {
            await StopAsync();
            _stopping.Dispose();
            _certificate?.Dispose();
        }

        private async Task RunAsync()
        {
            var serving = new List<Task>();
            try
            {
                while (true)
                {
                    var connection = await _listener.AcceptTcpClientAsync(_stopping.Token);
                    Connections++;
                    serving.Add(ServeAsync(connection));
                }
            }
            catch (Exception) when (_stopping.IsCancellationRequested)
            {
                // Cancelled, or stopped between two connections.
                await Task.WhenAll(serving);
            }
            finally
            {
                // Whoever comes after a failure is refused, instead of waiting for nobody.
                _listener.Stop();
            }
        }

        private async Task ServeAsync(TcpClient connection)
        {
            using (connection)
            {
                try
                {
                    await using var tls = _certificate is null ? null : new SslStream(connection.GetStream());
                    if (tls is not null)
                    {
                        await tls.AuthenticateAsServerAsync(
                            new SslServerAuthenticationOptions { ServerCertificateContext = _context }, _stopping.Token);
                    }

                    Stream stream = tls is null ? connection.GetStream() : tls;
                    var header = new StringBuilder();
                    var one = new byte[1];
                    while (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                    {
                        await stream.ReadExactlyAsync(one, _stopping.Token);
                        header.Append((char)one[0]);
                    }

                    const string name = "Content-Length: ";
                    var length = header.ToString().Split("\r\n").Single(
                        line => line.StartsWith(name, StringComparison.OrdinalIgnoreCase))[name.Length..];
                    HasReceivedACookie |= header.ToString().Contains("\nCookie:", StringComparison.OrdinalIgnoreCase);
                    var body = new byte[int.Parse(length, null)];
                    await stream.ReadExactlyAsync(body, _stopping.Token);
                    Interlocked.Increment(ref _requests);
                    _requested.TrySetResult();
                    await Answering.WaitAsync(_stopping.Token);

                    var reply = Page ?? (Kdc is null ? [] : await ForwardAsync(body));
                    var status = Location is not null ? $"307 Temporary Redirect\r\nLocation: {Location}"
                        : Page is null && Kdc is null ? "503 Service Unavailable" : "200 OK";
                    await stream.WriteAsync(
                        Encoding.ASCII.GetBytes(
                            $"HTTP/1.1 {status}\r\nConnection: close\r\nSet-Cookie: user=alice\r\n"
                            + $"Content-Length: {reply.Length}\r\n\r\n"),
                        _stopping.Token);
                    await stream.WriteAsync(reply, _stopping.Token);
                    if (tls is not null)
                    {
                        await tls.ShutdownAsync();
                    }
                }
                catch (Exception exception) when (exception is IOException or OperationCanceledException
                    or AuthenticationException)
                {
                    // The client refused the certificate or left, or the test is over.
                    Failures.Enqueue(exception);
                }
            }
        }

        /// <summary>KDC-PROXY-MESSAGE (MS-KKDCP 2.2.2): the message is as on TCP, with its length.</summary>
        private async Task<byte[]> ForwardAsync(byte[] request)
        {
            var context = new Asn1Tag(TagClass.ContextSpecific, 0, true);
            var message = new AsnReader(request, AsnEncodingRules.DER).ReadSequence().ReadSequence(context).ReadOctetString();
            using var kdc = new TcpClient();
            await kdc.ConnectAsync(Kdc!, 88, _stopping.Token);
            var stream = kdc.GetStream();
            await stream.WriteAsync(message, _stopping.Token);
            var length = new byte[4];
            await stream.ReadExactlyAsync(length, _stopping.Token);
            var reply = new byte[BinaryPrimitives.ReadInt32BigEndian(length)];
            await stream.ReadExactlyAsync(reply, _stopping.Token);

            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            using (writer.PushSequence(context))
            {
                writer.WriteOctetString([.. length, .. reply]);
            }

            return writer.Encode();
        }
    }
}
