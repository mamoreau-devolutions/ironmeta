using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary><see cref="SecurityBackend"/>, and the SSPI of Windows with an account and its password.</summary>
public sealed class SystemBackendTests
{
    private const string Target = "host/server.example.com";
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");
    private static readonly NetworkCredential s_alice = new("alice", "Correct horse 9 battery é", "EXAMPLE");
    private static readonly NetworkCredential s_bob = new("bob", "Another horse 7 staple", "EXAMPLE");
    private static readonly Uri s_kdc = new("tcp://kdc.example.com:88");
    private static readonly Uri s_kdcProxy = new("https://gateway.example.com/KdcProxy");

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool bound)
    {
        SkipElsewhere();
        using var server = SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [s_alice],
            ChannelBinding = bound ? s_binding : null,
            RequireChannelBinding = bound,
        });
        using var client = SecurityContext.CreateClient(Options(s_alice, package, binding: bound ? s_binding : null));
        await AuthenticateAsync(client, server);

        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Equal(bound, server.IsChannelBound);
        Assert.Equal("NTLM", client.PackageName);
        Assert.Equal(server.GetSessionKey(), client.GetSessionKey());
        foreach (var (sender, receiver) in new[] { (client, server), (server, client), (client, server) })
        {
            var body = "a secret body"u8.ToArray();
            var token = sender.Seal("header"u8, body, "trailer"u8);
            Assert.NotEqual("a secret body"u8.ToArray(), body);
            receiver.Unseal("header"u8, body, "trailer"u8, token);
            Assert.Equal("a secret body"u8.ToArray(), body);
            receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
            Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
            Assert.True(encrypted);
        }
    }

    /// <summary>The domain apart, in the user name, or none for a server that accepts any.</summary>
    [SkippableTheory]
    [InlineData("alice", "EXAMPLE", @"EXAMPLE\alice")]
    [InlineData(@"EXAMPLE\alice", "", @"EXAMPLE\alice")]
    [InlineData("alice@example.com", "", "alice@example.com")]
    public async Task TakesTheNameAsThePortableOne(string user, string domain, string expected)
    {
        SkipElsewhere();
        var account = new NetworkCredential(expected.Split('\\')[^1], s_alice.Password);
        foreach (var backend in new[] { SecurityBackend.Portable, SecurityBackend.System })
        {
            using var server = Server(SecurityPackage.Ntlm, account);
            using var client = SecurityContext.CreateClient(
                Options(new NetworkCredential(user, s_alice.Password, domain), SecurityPackage.Ntlm, backend));
            await AuthenticateAsync(client, server);
            Assert.Equal(expected, server.ClientName);
        }
    }

    /// <summary>No password is an empty one, or none at all to some versions of Windows, never that of the current user.</summary>
    [SkippableFact]
    public async Task IsRefusedWithAnotherPassword()
    {
        SkipElsewhere();
        foreach (var (given, expected) in new[] { ("other", s_alice.Password), ("", s_alice.Password), ("other", "") })
        {
            using var server = Server(SecurityPackage.Ntlm, new NetworkCredential("alice", expected, "EXAMPLE"));
            using var client = SecurityContext.CreateClient(
                Options(new NetworkCredential("alice", given, "EXAMPLE"), SecurityPackage.Ntlm));
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(client, server));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
        }
    }

    /// <summary>Contexts of one user do not disturb each other: see <c>WindowsAccount</c>.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task AuthenticatesOnManyConnectionsAtOnce(SecurityPackage package)
    {
        SkipElsewhere();
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            for (var i = 0; i < 25; i++)
            {
                using var server = Server(package, s_alice);
                using var client = SecurityContext.CreateClient(Options(s_alice, package));
                await AuthenticateAsync(client, server);
                Assert.Equal(@"EXAMPLE\alice", server.ClientName);
            }
        })));
    }

    /// <summary>
    /// Contexts of one user with other credentials, for another package or with another password, do not disturb each other
    /// either: see <c>AccountGate</c>.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Ntlm, SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Negotiate, SecurityPackage.Negotiate, true)]
    public async Task IsNotDisturbedByOtherCredentialsOfTheUser(
        SecurityPackage package, SecurityPackage otherPackage, bool otherPassword)
    {
        SkipElsewhere();
        var other = otherPassword ? new NetworkCredential("alice", "other", "EXAMPLE") : s_alice;
        using var done = new CancellationTokenSource();
        var others = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
        {
            while (!done.IsCancellationRequested)
            {
                using var client = SecurityContext.CreateClient(Options(other, otherPackage));
                await client.StepAsync(default);
            }
        })).ToArray();
        var failures = 0;
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            for (var i = 0; i < 100; i++)
            {
                using var server = Server(package, s_alice);
                using var client = SecurityContext.CreateClient(Options(s_alice, package));
                try
                {
                    await AuthenticateAsync(client, server);
                }
                catch (SecurityContextException)
                {
                    Interlocked.Increment(ref failures);
                }
            }
        })));
        await done.CancelAsync();
        await Task.WhenAll(others);
        Assert.Equal(0, failures);
    }

    /// <summary>
    /// A first step waits while credentials of its user are acquired, and an acquisition while a first step runs. The wait
    /// can be cancelled, concerns no other user and leaves nothing behind.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task WaitsOnlyForItsUserAndCanBeCancelled(SecurityPackage package, bool acquires)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var carol = new NetworkCredential("carol", "One more horse 5", "EXAMPLE");
        var name = new AccountName("CAROL", "example");
        using var server = Server(package, carol, s_bob);
        using var bobServer = Server(package, carol, s_bob);
        using var client = SecurityContext.CreateClient(Options(carol, package));
        using var cancelled = SecurityContext.CreateClient(Options(carol, package));
        using var bob = SecurityContext.CreateClient(Options(s_bob, package));
        using var cancellation = new CancellationTokenSource();
        Task login;
        using (await AccountGate.EnterAsync(name, acquires, default))
        {
            var step = cancelled.StepAsync(default, cancellation.Token).AsTask();
            login = AuthenticateAsync(client, server);
            Assert.Equal(2, AccountGate.CountWaiters(name));
            await AuthenticateAsync(bob, bobServer).WaitAsync(TimeSpan.FromSeconds(60));
            Assert.False(step.IsCompleted);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => step.WaitAsync(TimeSpan.FromSeconds(60)));
            Assert.Equal(1, AccountGate.CountWaiters(name));
            Assert.False(login.IsCompleted);
        }

        await login.WaitAsync(TimeSpan.FromSeconds(60));
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
        Assert.False(AccountGate.IsInUse(name));
    }

    /// <summary>First steps go together, an acquisition alone and in its turn: many first steps do not keep it waiting.</summary>
    [SkippableFact]
    public async Task FirstStepsGoTogetherAndAcquisitionsAlone()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var name = new AccountName("dave", "EXAMPLE");
        var first = await AccountGate.EnterAsync(name, acquires: false, default);
        var second = await AccountGate.EnterAsync(name, acquires: false, default);
        using var cancellation = new CancellationTokenSource();
        var given = AccountGate.EnterAsync(name, acquires: true, cancellation.Token).AsTask();
        var acquisition = AccountGate.EnterAsync(name, acquires: true, default).AsTask();
        var third = AccountGate.EnterAsync(name, acquires: false, default).AsTask();
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => given);
        first.Dispose();
        first.Dispose();
        Assert.False(acquisition.IsCompleted);
        second.Dispose();
        using (await acquisition.WaitAsync(TimeSpan.FromSeconds(60)))
        {
            Assert.False(third.IsCompleted);
        }

        // The ones behind an acquisition that is given up go on at once.
        using var held = await third.WaitAsync(TimeSpan.FromSeconds(60));
        using var again = new CancellationTokenSource();
        var abandoned = AccountGate.EnterAsync(name, acquires: true, again.Token).AsTask();
        var fourth = AccountGate.EnterAsync(name, acquires: false, default).AsTask();
        await again.CancelAsync();
        (await fourth.WaitAsync(TimeSpan.FromSeconds(60))).Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned);
        held.Dispose();
        Assert.False(AccountGate.IsInUse(name));
    }

    /// <summary>
    /// Others in the process, who do not wait for our first steps, can break a handle for good. The next login gets another
    /// one, however long a context keeps the first. A broken handle fails with one status or another.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, "NTLM", null)]
    [InlineData(SecurityPackage.Negotiate, "Negotiate", "kerberos,ntlm")]
    public async Task AHandleThatMayBeBrokenIsNotSharedAnyMore(SecurityPackage package, string name, string? packageList)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var erin = new NetworkCredential("erin", "Yet another horse 3", "EXAMPLE");
        using var open = new WindowsAccount(name, packageList, erin);
        (await open.EnterFirstStepAsync(default)).Dispose();
        await FailAsync(static token => token[..8], 0x80090308);

        using var next = new WindowsAccount(name, packageList, erin);
        (await next.EnterFirstStepAsync(default)).Dispose();
        Assert.NotSame(open.Handle, next.Handle);
        Assert.False(open.Handle.IsClosed);

        // The end of the first one takes nothing from the next, and neither does a second report of its failure.
        open.StopSharing();
        open.Dispose();
        using (var other = new WindowsAccount(name, packageList, erin))
        {
            (await other.EnterFirstStepAsync(default)).Dispose();
            Assert.Same(next.Handle, other.Handle);
        }

        // Without EXTENDED_SESSIONSECURITY, which Windows does not accept.
        await FailAsync(
            static token =>
            {
                token[token.AsSpan().IndexOf("NTLMSSP\0"u8) + 22] &= 0xF7;
                return token;
            },
            0x80090302);
        using var last = new WindowsAccount(name, packageList, erin);
        (await last.EnterFirstStepAsync(default)).Dispose();
        Assert.NotSame(next.Handle, last.Handle);

        async Task FailAsync(Func<byte[], byte[]> alter, uint status)
        {
            using var server = Server(package, erin);
            using var client = SecurityContext.CreateClient(Options(erin, package));
            var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                async () => await client.StepAsync(alter(challenge.Token.ToArray())));
            Assert.Equal(status, error.Status);
        }
    }

    /// <summary>One that is disposed, before or after the end, takes nothing from the others.</summary>
    [SkippableFact]
    public async Task SharesNothingThatEnds()
    {
        SkipElsewhere();
        var options = Options(s_alice, SecurityPackage.Ntlm);
        using var server = Server(SecurityPackage.Ntlm, s_alice);
        using var client = SecurityContext.CreateClient(options);
        using (var started = SecurityContext.CreateClient(options))
        {
            await started.StepAsync(default);
        }

        var unused = SecurityContext.CreateClient(options);
        unused.Dispose();
        unused.Dispose();
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await unused.StepAsync(default));
    }

    /// <summary>The account is the one of the options, whomever the thread impersonates.</summary>
    [SkippableFact]
    public async Task IsTheAccountWhoeverTheThreadImpersonates()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var bob = WindowsUser.LogOn(s_bob);
        using var server = Server(SecurityPackage.Ntlm, s_alice, s_bob);
        await RunAsAsync(bob, async () =>
        {
            using var user = CapturedUser.Capture();
            using var client = user.CreateClient(SspiSecurityContextFactory.Instance, Options(s_alice, SecurityPackage.Ntlm));
            await AuthenticateAsync(client, server);
        });
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
    }

    /// <summary>Asking for delegation is no obstacle where there is none.</summary>
    [SkippableFact]
    public async Task AsksForDelegation()
    {
        SkipElsewhere();
        using var server = Server(SecurityPackage.Negotiate, s_alice);
        using var client = SecurityContext.CreateClient(Options(s_alice, SecurityPackage.Negotiate, delegates: true));
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
    }

    /// <summary>
    /// The server gets the user's identity only when it was asked for. NTLM can give it on the same machine, to a server that
    /// is Windows' own.
    /// </summary>
    [SkippableTheory]
    [InlineData("NTLM", SecurityPackage.Ntlm, false)]
    [InlineData("NTLM", SecurityPackage.Ntlm, true)]
    [InlineData("Negotiate", SecurityPackage.Negotiate, false)]
    [InlineData("Negotiate", SecurityPackage.Negotiate, true)]
    public async Task TellsWhetherTheServerCanActAsTheUser(string serverPackage, SecurityPackage package, bool delegates)
    {
        SkipElsewhere();
        using var server = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions { Package = serverPackage });
        using var client = SecurityContext.CreateClient(Options(null, package, target: "host/localhost", delegates: delegates));
        Assert.Throws<InvalidOperationException>(() => client.IsDelegated);
        var step = await client.StepAsync(default);
        while (!step.Token.IsEmpty && server.GetOutgoingBlob(step.Token.Span, out _) is { Length: > 0 } reply)
        {
            step = await client.StepAsync(reply);
        }

        Assert.True(client.IsComplete);
        Assert.Equal(delegates, client.IsDelegated);
    }

    [SkippableTheory]
    [InlineData(SecurityBackend.Portable)]
    [InlineData(SecurityBackend.System)]
    public async Task DelegatesNothingUnasked(SecurityBackend backend)
    {
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");
        using var server = Server(SecurityPackage.Ntlm, s_alice);
        using var client = SecurityContext.CreateClient(Options(s_alice, SecurityPackage.Ntlm, backend));
        await AuthenticateAsync(client, server);
        Assert.False(client.IsDelegated);
        Assert.False(server.IsDelegated);
    }

    /// <summary>
    /// A client that asked for encryption encrypts, or fails, whatever the challenge says of the server. The server's own flags
    /// were altered on the way here, which it notices.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Ntlm, SecurityBackend.System)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.Portable)]
    [InlineData(SecurityPackage.Negotiate, SecurityBackend.System)]
    public async Task NoChallengeTurnsProtectionOff(SecurityPackage package, SecurityBackend backend)
    {
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "only Windows has its SSPI");

        // SIGN, SEAL, both, ALWAYS_SIGN, EXTENDED_SESSIONSECURITY, 128, KEY_EXCH and all of them (MS-NLMP 2.2.2.5).
        foreach (var cleared in new uint[] { 0x10, 0x20, 0x30, 0x8000, 0x80000, 0x20000000, 0x40000000, 0x60088030 })
        {
            using var server = Server(package, s_alice);
            using var client = SecurityContext.CreateClient(Options(s_alice, package, backend));
            var challenge = (await server.StepAsync((await client.StepAsync(default)).Token)).Token.ToArray();
            var flags = challenge.AsSpan(challenge.AsSpan().IndexOf("NTLMSSP\0"u8) + 20, 4);
            var value = BinaryPrimitives.ReadUInt32LittleEndian(flags);
            Assert.Equal(cleared, value & cleared);
            BinaryPrimitives.WriteUInt32LittleEndian(flags, value & ~cleared);

            SecurityStep answer;
            try
            {
                answer = await client.StepAsync(challenge);
            }
            catch (SecurityContextException)
            {
                Assert.False(client.IsComplete);
                continue;
            }

            if (client.IsComplete)
            {
                var body = "a secret body"u8.ToArray();
                _ = client.Seal(default, body, default);
                Assert.NotEqual("a secret body"u8.ToArray(), body);
                Assert.True(client.Wrap("a secret body"u8).AsSpan().IndexOf("secret"u8) < 0);
            }

            await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(answer.Token));
        }
    }

    /// <summary>What Windows grants is less than what was asked for only when something is wrong.</summary>
    [Theory]
    [InlineData(true, true, 0x1001E, false, null)]
    [InlineData(true, true, 0x1001E, true, null)]
    [InlineData(true, true, 0x1000E, false, "protect")]
    [InlineData(true, true, 0x0001E, false, "protect")]
    [InlineData(true, true, 0x1001A, false, "protect")]
    [InlineData(true, true, 0x10016, true, "protect")]
    [InlineData(true, true, 0x1001C, false, "identity")]
    [InlineData(true, true, 0x1001C, true, null)]
    [InlineData(true, false, 0x1000E, false, null)]
    [InlineData(true, false, 0x00002, false, "protect")]
    [InlineData(false, false, 0x00002, false, null)]
    [InlineData(false, false, 0x00000, false, "identity")]
    [InlineData(false, false, 0x00000, true, null)]
    public void ALoginWithoutWhatWasAskedForFails(bool sign, bool encrypt, int granted, bool isNtlm, string? expected)
    {
        var asked = ContextFlags.Of(new ClientSecurityOptions
        {
            UseCurrentUser = true,
            Credential = null,
            TargetName = Target,
            Sign = sign,
            Encrypt = encrypt,
            Delegate = true,
        });
        var error = Record.Exception(() => ContextFlags.CheckGranted(asked, (uint)granted, isNtlm));
        if (expected is null)
        {
            Assert.Null(error);
        }
        else
        {
            Assert.Contains(expected, Assert.IsType<SecurityContextException>(error).Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void TheDefaultIsPortableForAnAccountAndWindowsForTheCurrentUser()
    {
        Assert.Equal(SecurityBackend.Auto, new ClientSecurityOptions { Credential = s_alice, TargetName = Target }.Backend);
        Assert.Equal(SecurityBackend.Portable, Options(s_alice, backend: SecurityBackend.Auto).ResolveBackend());
        Assert.Equal(SecurityBackend.Portable, Options(s_alice, backend: SecurityBackend.Portable, kdcUrl: s_kdc).ResolveBackend());
        foreach (var options in new[]
        {
            Options(null, backend: SecurityBackend.Auto),
            Options(null),
            Options(s_alice),
        })
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(SecurityBackend.System, options.ResolveBackend());
                SecurityContext.CreateClient(options).Dispose();
            }
            else
            {
                Assert.Throws<PlatformNotSupportedException>(() => options.ResolveBackend());
                Assert.Throws<PlatformNotSupportedException>(() => SecurityContext.CreateClient(options));
            }
        }
    }

    /// <summary>What a library cannot do is an error, and never makes another library or another user take over.</summary>
    [Fact]
    public void WhatALibraryCannotDoIsAnError()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=authority", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        Fails<NotSupportedException>(Options(null, backend: SecurityBackend.Portable), "current user");
        Fails<NotSupportedException>(Options(s_alice, backend: SecurityBackend.Portable, delegates: true), "delegate");
        Fails<NotSupportedException>(Options(s_alice, backend: SecurityBackend.Auto, delegates: true), "delegate");
        Fails<InvalidOperationException>(Options(s_alice, backend: (SecurityBackend)9), "unknown");
        foreach (var blank in new NetworkCredential?[]
        {
            null,
            new(),
            new("", "secret", "EXAMPLE"),
            new(@"EXAMPLE\", "secret"),
            CredentialCache.DefaultNetworkCredentials,
        })
        {
            Fails<ArgumentException>(
                new ClientSecurityOptions { Backend = SecurityBackend.System, Credential = blank, TargetName = Target }, "credential");
        }

        if (OperatingSystem.IsWindows())
        {
            Fails<NotSupportedException>(Options(s_alice, kdcUrl: s_kdc), "KDC");
            Fails<NotSupportedException>(Options(null, kdcUrl: s_kdc), "KDC");
            Fails<NotSupportedException>(Options(null, kdcUrl: new Uri("http://gateway.example.com/KdcProxy")), "https");
            Fails<NotSupportedException>(Options(null, kdcUrl: new Uri("/KdcProxy", UriKind.Relative)), "https");
            Fails<NotSupportedException>(Options(null, kdcUrl: s_kdcProxy, authorities: [certificate]), "authorities");
            Fails<NotSupportedException>(Options(s_alice, kdcUrl: s_kdcProxy, authorities: [certificate]), "authorities");
        }

        static void Fails<T>(ClientSecurityOptions options, string text)
            where T : Exception
        {
            Assert.Contains(text, Assert.Throws<T>(() => options.ResolveBackend()).Message, StringComparison.Ordinal);
            Assert.Throws<T>(() => SecurityContext.CreateClient(options));
        }
    }

    /// <summary>What a connector gives is for the portable library.</summary>
    [Fact]
    public void WhatAConnectorGivesIsPortable()
    {
        var plain = new ConnectedStream(Stream.Null);
        var credential = new ConnectedStream(Stream.Null) { Credential = s_bob };
        var kdc = new ConnectedStream(Stream.Null) { KdcUrl = s_kdc };

        var account = Options(s_alice, delegates: true);
        Assert.Equal((SecurityBackend.System, true), (account.For(plain).Backend, account.For(plain).Delegate));
        foreach (var given in new[] { credential, kdc })
        {
            var options = account.For(given);
            Assert.Equal(SecurityBackend.Portable, options.ResolveBackend());
            Assert.Same(given.Credential ?? s_alice, options.Credential);
            Assert.Equal(given.KdcUrl, options.KdcUrl);
        }

        var current = Options(null);
        Assert.Equal(SecurityBackend.System, current.For(plain).Backend);
        Assert.Equal(SecurityBackend.Portable, current.For(credential).ResolveBackend());

        // Nobody else can authenticate the current user, for whom Windows takes a KDC proxy.
        Assert.True(current.For(kdc).UseCurrentUser);
        if (OperatingSystem.IsWindows())
        {
            var proxy = current.For(new ConnectedStream(Stream.Null) { KdcUrl = s_kdcProxy });
            Assert.Equal((SecurityBackend.System, s_kdcProxy), (proxy.ResolveBackend(), proxy.KdcUrl));
        }

        var error = Record.Exception(() => current.For(kdc).ResolveBackend());
        Assert.IsType(OperatingSystem.IsWindows() ? typeof(NotSupportedException) : typeof(PlatformNotSupportedException), error);
    }

    [Theory]
    [InlineData("https://gateway.example.com/KdcProxy", "gateway.example.com:443:KdcProxy")]
    [InlineData("https://Gateway.example.com:7171/jet/KdcProxy/a.b-c_d", "gateway.example.com:7171:jet/KdcProxy/a.b-c_d")]
    [InlineData("https://192.0.2.1/KdcProxy/", "192.0.2.1:443:KdcProxy/")]
    public void WindowsKnowsAKdcProxyByAName(string url, string name) =>
        Assert.Equal(name, WindowsKdcProxy.NameOf(new Uri(url)));

    [SkippableTheory]
    [InlineData("https://gateway.example.com", true)]
    [InlineData("https://gateway.example.com/", true)]
    [InlineData("https://gateway.example.com/KdcProxy?token=1", false)]
    [InlineData("https://user@gateway.example.com/KdcProxy", false)]
    [InlineData("https://[2001:db8::1]/KdcProxy", false)]
    public void WhatTheNameOfAKdcProxyCannotSayIsAnError(string url, bool isArgument)
    {
        SkipElsewhere();
        foreach (var account in new[] { s_alice, null })
        {
            var error = Record.Exception(() => SecurityContext.CreateClient(Options(account, kdcUrl: new Uri(url))));
            Assert.IsType(isArgument ? typeof(ArgumentException) : typeof(NotSupportedException), error);

            // It has no use for one.
            SecurityContext.CreateClient(Options(account, SecurityPackage.Ntlm, kdcUrl: new Uri(url))).Dispose();
        }
    }

    [SkippableFact]
    public async Task WindowsAsksTheKdcProxyForAnAccount()
    {
        SkipElsewhere();
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var proxy = FirstByteAsync(listener, limit.Token);

        // A realm that nobody asked for yet, as Windows remembers what became of it.
        var realm = $"R{Guid.NewGuid():N}.EXAMPLE.COM";
        using var context = SecurityContext.CreateClient(Options(
            new NetworkCredential("alice", "Correct horse 9", realm),
            SecurityPackage.Kerberos,
            kdcUrl: new Uri($"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/KdcProxy")));
        await Assert.ThrowsAsync<SecurityContextException>(async () => await context.StepAsync(default, limit.Token));

        const byte tlsHandshake = 22;
        Assert.Equal(tlsHandshake, await proxy);

        static async Task<byte> FirstByteAsync(TcpListener listener, CancellationToken cancellationToken)
        {
            using var client = await listener.AcceptTcpClientAsync(cancellationToken);
            var first = new byte[1];
            await client.GetStream().ReadExactlyAsync(first, cancellationToken);

            // Windows tries again.
            listener.Stop();
            return first[0];
        }
    }

    /// <summary>
    /// Through the KDC proxy at <c>IRONMETA_TEST_KDC_PROXY</c>, whose certificate this machine trusts. The current user is the
    /// live account, which this machine or its domain has to know: see <see cref="ClientSecurityOptions.KdcUrl"/>.
    /// </summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Kerberos, true)]
    public async Task ReachesTheKdcThroughAProxy(SecurityPackage package, bool isCurrentUser)
    {
        var live = LiveServer.Get();
        var options = Options(
            isCurrentUser ? null : CurrentUserTests.Account(live),
            package,
            target: $"ldap/{live.Host}",
            kdcUrl: new Uri(LiveServer.Variable("IRONMETA_TEST_KDC_PROXY")));
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var context = isCurrentUser ? CreateAs(live.Credential, options) : SecurityContext.CreateClient(options);
        using var ldap = await LiveLdap.ConnectAsync(live.Host);
        if (package == SecurityPackage.Kerberos)
        {
            await ldap.BindGssApiAsync(context);
        }
        else
        {
            Assert.Equal(0, await ldap.BindAsync(context));
        }

        Assert.Equal("Kerberos", context.PackageName);
        Assert.EndsWith(
            $@"\{live.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
    }

    [SupportedOSPlatform("windows")]
    private static ISecurityContext CreateAs(NetworkCredential account, ClientSecurityOptions options)
    {
        try
        {
            using var token = WindowsUser.LogOnHere(account);
            return WindowsIdentity.RunImpersonated(token, () => SecurityContext.CreateClient(options));
        }
        catch (Win32Exception e)
        {
            throw new SkipException($"the live account cannot log on to this machine: {e.Message}");
        }
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate, "Kerberos")]
    [InlineData(SecurityPackage.Kerberos, "Kerberos")]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    public async Task ProtectsLdap(SecurityPackage package, string expected)
    {
        SkipElsewhere();
        var live = LiveServer.Get();
        await Task.WhenAll(Enumerable.Range(0, 4).Select(async _ =>
        {
            using var context = SecurityContext.CreateClient(
                Options(CurrentUserTests.Account(live), package, target: $"ldap/{live.Host}"));
            using var ldap = await LiveLdap.ConnectAsync(live.Host);
            if (package == SecurityPackage.Kerberos)
            {
                await ldap.BindGssApiAsync(context);
            }
            else
            {
                Assert.Equal(0, await ldap.BindAsync(context));
            }

            Assert.Equal(expected, context.PackageName);
            Assert.EndsWith(
                $@"\{live.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }));
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ProtectsRpc(SecurityPackage package)
    {
        SkipElsewhere();
        var live = LiveServer.Get();
        using var context = SecurityContext.CreateClient(
            Options(CurrentUserTests.Account(live), package, target: $"host/{live.Host}", dceStyle: true));
        var type = package switch
        {
            SecurityPackage.Ntlm => LiveRpc.Ntlm,
            SecurityPackage.Kerberos => LiveRpc.Kerberos,
            _ => LiveRpc.Negotiate,
        };
        using var rpc = await LiveRpc.ConnectAsync(live.Host, context, type, encrypt: true);
        await rpc.BindAsync();
        Assert.Equal(0u, await rpc.LookupAsync());
        Assert.Equal(0u, await rpc.LookupAsync());
    }

    [SkippableFact]
    public async Task TellsAWrongPasswordFromAnUnknownTarget()
    {
        SkipElsewhere();
        var live = LiveServer.Get();
        var account = CurrentUserTests.Account(live);
        using var target = SecurityContext.CreateClient(
            Options(account, SecurityPackage.Kerberos, target: $"nothing/{live.Host}"));
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await target.StepAsync(default));
        Assert.Equal(SecurityError.UnknownTarget, error.Error);

        using var password = SecurityContext.CreateClient(Options(
            new NetworkCredential("nobody-" + Guid.NewGuid().ToString("N")[..8], "wrong", account.Domain),
            SecurityPackage.Kerberos,
            target: $"ldap/{live.Host}"));
        error = await Assert.ThrowsAsync<SecurityContextException>(async () => await password.StepAsync(default));
        Assert.Equal(SecurityError.LogonDenied, error.Error);
    }

    /// <summary>Of an account, or of the current user when it is null.</summary>
    private static ClientSecurityOptions Options(
        NetworkCredential? credential,
        SecurityPackage package = SecurityPackage.Negotiate,
        SecurityBackend backend = SecurityBackend.System,
        string target = Target,
        byte[]? binding = null,
        Uri? kdcUrl = null,
        X509Certificate2Collection? authorities = null,
        bool dceStyle = false,
        bool delegates = false) =>
        new()
        {
            Package = package,
            Backend = backend,
            Credential = credential,
            UseCurrentUser = credential is null,
            Delegate = delegates,
            TargetName = target,
            KdcUrl = kdcUrl,
            KdcCertificateAuthorities = authorities,
            ChannelBinding = binding,
            DceStyle = dceStyle,
        };

    private static ISecurityContext Server(SecurityPackage package, params NetworkCredential[] accounts) =>
        SecurityContext.CreateServer(new ServerSecurityOptions { Package = package, Accounts = accounts });

    private static Task AuthenticateAsync(ISecurityContext client, ISecurityContext server) =>
        CurrentUserTests.AuthenticateAsync(client, server);

    private static void SkipElsewhere() => Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its SSPI");

    private static SkipException WindowsOnly() => new("only Windows has its SSPI");

    [SupportedOSPlatform("windows")]
    private static Task RunAsAsync(Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token, Func<Task> run) =>
        WindowsIdentity.RunImpersonatedAsync(token, async () =>
        {
            using var identity = WindowsIdentity.GetCurrent();
            Skip.If(
                identity.ImpersonationLevel < TokenImpersonationLevel.Impersonation,
                "Windows does not let this process act as another logon session");
            await run();
        });
}
