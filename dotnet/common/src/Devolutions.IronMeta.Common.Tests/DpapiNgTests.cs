using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using Devolutions.IronMeta.Security;
using Devolutions.IronMeta.Security.Native;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

[Collection(NativeHttpTests.Name)]
public sealed class DpapiNgTests
{
    private const string Sid = "S-1-5-21-1-2-3-500";
    private static readonly NetworkCredential s_alice = new("alice", "secret-password", "EXAMPLE");

    // A ContentInfo with EnvelopedData, and nothing in it.
    private static readonly byte[] s_emptyBlob =
        [0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03, 0xA0, 0x00];

    [Theory]
    [InlineData("")]
    [InlineData("30")]
    [InlineData("3000")]
    [InlineData("300D06092A864886F70D010701A000")]
    [InlineData("30840000FFFF")]
    [InlineData("0102030405060708090A0B0C0D0E0F10")]
    public async Task RefusesWhatIsNotABlob(string hex)
    {
        var error = await Assert.ThrowsAsync<DpapiNgException>(
            () => DpapiNg.UnprotectAsync(Convert.FromHexString(hex), Options()));
        Assert.Equal(DpapiNgError.InvalidBlob, error.Error);
    }

    [Fact]
    public async Task ReportsADamagedBlob()
    {
        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.UnprotectAsync(s_emptyBlob, Options()));
        Assert.Equal(DpapiNgError.Other, error.Error);
        Assert.NotEqual(0u, error.Status);
        Assert.DoesNotContain("secret", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task ChecksItsOptions()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => Unprotect(Options(new NetworkCredential())));
        await Assert.ThrowsAsync<ArgumentException>(() => Unprotect(Options(CredentialCache.DefaultNetworkCredentials)));
        await Assert.ThrowsAsync<ArgumentException>(() => Unprotect(Options(new NetworkCredential("a\0b", "x"))));
        await Assert.ThrowsAsync<ArgumentException>(() => DpapiNg.ProtectAsync(default, Sid, Options()));
        await Assert.ThrowsAsync<ArgumentException>(() => DpapiNg.ProtectAsync(new byte[1], "", Options()));
        await Assert.ThrowsAsync<NotSupportedException>(
            () => Unprotect(Options(kdcUrl: new Uri("udp://kdc.example.com:88"))));

        static Task Unprotect(DpapiNgOptions options) => DpapiNg.UnprotectAsync(s_emptyBlob, options);
    }

    /// <summary>The call runs as the process, but not the application's callback.</summary>
    [SkippableTheory]
    [MemberData(nameof(ImpersonationTests.Users), MemberType = typeof(ImpersonationTests))]
    public async Task ProtectsWhileTheCallerImpersonates(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        var asked = new List<TokenImpersonationLevel>();
        await ProtectAsync();
        await WindowsUser.RunAsync(kind, flows, ProtectAsync);
        Assert.Equal(2, asked.Count);
        Assert.Equal(TokenImpersonationLevel.None, asked[0]);
        Assert.Equal(flows, asked[1] != TokenImpersonationLevel.None);

        async Task<int> ProtectAsync()
        {
            var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.ProtectAsync(
                new byte[] { 1 },
                Sid,
                Options(getUrl: (_, _) =>
                {
                    asked.Add(OperatingSystem.IsWindows() ? WindowsUser.Current.Level : default);
                    throw new InvalidOperationException("no token today");
                })));
            Assert.Equal(DpapiNgError.NoConnectionUrl, error.Error);
            return 0;
        }
    }

    [Fact]
    public async Task AsksTheApplicationWhereToConnect()
    {
        Uri? asked = null;
        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.ProtectAsync(
            new byte[] { 1 },
            Sid,
            Options(getUrl: async (destination, _) =>
            {
                await Task.Yield();
                asked = destination;
                throw new InvalidOperationException("no token today");
            })));
        Assert.Equal(DpapiNgError.NoConnectionUrl, error.Error);
        Assert.IsType<InvalidOperationException>(error.InnerException);
        Assert.Equal(new Uri("tcp://dc.example.com:135"), asked);
    }

    /// <summary>The library's first buffer has 2048 bytes: it calls again, but the application is asked only once.</summary>
    [Fact]
    public async Task AsksOnceForALongUrl()
    {
        var count = 0;
        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.ProtectAsync(
            new byte[] { 1 },
            Sid,
            Options(
                getUrl: (_, _) =>
                {
                    count++;
                    return new(new Uri($"ws://127.0.0.1:1/jet/fwd/tcp/x?token={new string('t', 5000)}"));
                })));
        Assert.Equal(DpapiNgError.Other, error.Error);
        Assert.Equal(1, count);
        Assert.DoesNotContain("ttt", error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The name of the server does not resolve: only what the application gives is used to connect.</summary>
    [Fact]
    public async Task ConnectsToAnotherAddress()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var call = DpapiNg.ProtectAsync(
            new byte[] { 1 },
            Sid,
            Options(getUrl: (_, _) => new(new Uri($"tcp://{listener.LocalEndpoint}"))));
        using (var connection = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(30)))
        {
            // An RPC bind.
            var header = new byte[3];
            await connection.GetStream().ReadExactlyAsync(header).AsTask().WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Equal([5, 0, 11], header);
        }

        var error = await Assert.ThrowsAsync<DpapiNgException>(() => call.WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.Equal(DpapiNgError.Other, error.Error);
    }

    [Theory]
    [InlineData("tcp://10.0.0.1:135", "tcp://10.0.0.1:135")]
    [InlineData("tcp://[2001:db8::1]:49667/", "tcp://[2001:db8::1]:49667")]
    [InlineData("wss://gateway.example.com/a%20b/c?token=x%3D&d", "wss://gateway.example.com/a%20b/c?token=x%3D&d")]
    [InlineData("ws://b\u00FCcher.example:7171/", "ws://xn--bcher-kva.example:7171/")]
    [InlineData("https://gateway.example.com/secret", null)]
    [InlineData("tcp://dc.example.com", null)]
    [InlineData("/secret", null)]
    public void TakesTheUrlOfAConnection(string url, string? expected)
    {
        var uri = new Uri(url, UriKind.RelativeOrAbsolute);
        if (expected is not null)
        {
            Assert.Equal(expected, NativeDpapi.Parameters.Format(uri));
            return;
        }

        var error = Assert.Throws<NotSupportedException>(() => NativeDpapi.Parameters.Format(uri));
        Assert.DoesNotContain("secret", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CancellingReturnsAtOnce()
    {
        using var source = new CancellationTokenSource();
        var isAsked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<Uri>(TaskCreationOptions.RunContinuationsAsynchronously);
        var call = DpapiNg.ProtectAsync(
            new byte[] { 1 },
            Sid,
            Options(getUrl: (_, _) =>
            {
                isAsked.SetResult();
                return new(release.Task);
            }),
            source.Token);
        await isAsked.Task.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.False(call.IsCompleted);

        var watch = Stopwatch.StartNew();
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call.WaitAsync(TimeSpan.FromSeconds(30)));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10));
        release.SetException(new InvalidOperationException());

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => DpapiNg.UnprotectAsync(s_emptyBlob, Options(), source.Token));
    }

    [Theory]
    [InlineData("alice", "", "alice")]
    [InlineData("alice", "EXAMPLE", @"EXAMPLE\alice")]
    [InlineData("alice", "example.com", "alice@example.com")]
    [InlineData(@"EXAMPLE\alice", "", @"EXAMPLE\alice")]
    [InlineData("alice@example.com", "", "alice@example.com")]
    [InlineData("alice@example.com", "EXAMPLE", "alice@example.com")]
    public void NamesTheAccount(string user, string domain, string expected) =>
        Assert.Equal(
            expected, NativeDpapi.Parameters.Format(AccountName.Of(new NetworkCredential(user, "x", domain))));

    [Theory]
    [InlineData(0x80070005, DpapiNgError.AccessDenied)]
    [InlineData(0x8009002D, DpapiNgError.Other)]
    [InlineData(0x80090340, DpapiNgError.LogonDenied)]
    [InlineData(0x8009030C, DpapiNgError.LogonDenied)]
    [InlineData(0x80090311, DpapiNgError.NoAuthority)]
    [InlineData(0x80090303, DpapiNgError.UnknownTarget)]
    [InlineData(0x80090324, DpapiNgError.TimeSkew)]
    [InlineData(0x80098001, DpapiNgError.Other)]
    public void TellsWhy(uint status, DpapiNgError expected)
    {
        var error = NativeDpapi.Failure(status);
        Assert.Equal(expected, error.Error);
        Assert.Equal(status, error.Status);
        Assert.Contains(status.ToString("X8"), error.Message, StringComparison.Ordinal);
    }

    /// <summary>For the test account itself (<c>IRONMETA_TEST_SID</c>), then for somebody else.</summary>
    /// <param name="proxy">Whether to reach the KDC through <c>IRONMETA_TEST_KDC_PROXY</c>.</param>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProtectsWithTheKeysOfADomain(bool proxy)
    {
        var live = LiveServer.Get();
        var options = Live(live, live.Credential.Password, proxy);
        var secret = "a secret of the domain"u8.ToArray();
        var blob = await DpapiNg.ProtectAsync(secret, LiveServer.Variable("IRONMETA_TEST_SID"), options);
        Assert.Equal(secret, await DpapiNg.UnprotectAsync(blob, options));

        blob = await DpapiNg.ProtectAsync(secret, Sid, options);
        var error = await Assert.ThrowsAsync<DpapiNgException>(() => DpapiNg.UnprotectAsync(blob, options));
        Assert.Equal(DpapiNgError.AccessDenied, error.Error);
    }

    /// <summary>As well as the library tells: see <see cref="DpapiNgError.Other"/>.</summary>
    [SkippableFact]
    public async Task ReportsAWrongPassword()
    {
        var live = LiveServer.Get();
        var error = await Assert.ThrowsAsync<DpapiNgException>(
            () => DpapiNg.ProtectAsync(new byte[] { 1 }, Sid, Live(live, "not the password")));
        Assert.Contains(error.Error, new[] { DpapiNgError.LogonDenied, DpapiNgError.Other });
    }

    /// <summary>
    /// <c>IRONMETA_TEST_DPAPI_BLOB</c>, in Base64, is what <c>NCryptProtectSecret</c> made of the bytes of "ironmeta" on a
    /// Windows machine of the domain, for the test account.
    /// </summary>
    [SkippableFact]
    public async Task ReadsABlobOfWindows()
    {
        var live = LiveServer.Get();
        var blob = Convert.FromBase64String(LiveServer.Variable("IRONMETA_TEST_DPAPI_BLOB"));
        Assert.Equal(
            "ironmeta"u8.ToArray(), await DpapiNg.UnprotectAsync(blob, Live(live, live.Credential.Password)));
    }

    private static DpapiNgOptions Live(LiveServer live, string password, bool proxy = false) => new()
    {
        Server = live.Host,
        Credential = new NetworkCredential(live.Credential.UserName, password, live.Credential.Domain),
        KdcUrl = proxy ? new Uri(LiveServer.Variable("IRONMETA_TEST_KDC_PROXY")) : live.KdcUrl,
        KdcCertificateAuthorities = proxy ? LiveServer.KdcProxyAuthorities() : null,
    };

    private static DpapiNgOptions Options(
        NetworkCredential? credential = null,
        Uri? kdcUrl = null,
        Func<Uri, CancellationToken, ValueTask<Uri>>? getUrl = null) =>
        new()
        {
            Server = "dc.example.com",
            Credential = credential ?? s_alice,
            KdcUrl = kdcUrl,
            GetConnectionUrl = getUrl,
        };
}
