using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.Kerberos;
using Devolutions.IronSspi.Windows;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary><see cref="SecurityBackend"/>, and the SSPI of Windows with an account and its password.</summary>
/// <remarks>
/// The users are of this class only: when another one gives them to Windows at the same time, as
/// <see cref="NegotiateAuthentication"/> does, the logins here may fail. See <see cref="WindowsAccount"/>.
/// </remarks>
public sealed class SystemBackendTests
{
    private const string Target = "host/server.example.com";
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");
    private static readonly NetworkCredential s_carol = new("carol", "Correct horse 9 battery é", "EXAMPLE");
    private static readonly NetworkCredential s_dave = new("dave", "Another horse 7 staple", "EXAMPLE");
    private static readonly NetworkCredential s_erin = new("erin.backend", "A third horse 5 clip", "EXAMPLE");
    private static readonly Uri s_kdc = new("tcp://kdc.example.com:88");

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool bound)
    {
        SkipElsewhere();
        using var server = ManagedSecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [s_carol],
            ChannelBinding = bound ? s_binding : null,
            RequireChannelBinding = bound,
        });
        using var client = CreateClient(Options(s_carol, package, binding: bound ? s_binding : null));
        await AuthenticateAsync(client, server);

        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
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
    [InlineData("carol", "EXAMPLE", @"EXAMPLE\carol")]
    [InlineData(@"EXAMPLE\carol", "", @"EXAMPLE\carol")]
    [InlineData("carol@example.com", "", "carol@example.com")]
    public async Task TakesTheNameAsThePortableOne(string user, string domain, string expected)
    {
        SkipElsewhere();
        var account = new NetworkCredential(expected.Split('\\')[^1], s_carol.Password);
        foreach (var backend in new[] { SecurityBackend.Portable, SecurityBackend.System })
        {
            using var server = Server(SecurityPackage.Ntlm, account);
            using var client = CreateClient(
                Options(new NetworkCredential(user, s_carol.Password, domain), SecurityPackage.Ntlm, backend));
            await AuthenticateAsync(client, server);
            Assert.Equal(expected, server.ClientName);
        }
    }

    /// <summary>
    /// No password is an empty one, or none at all to some versions of Windows, never that of the current user.
    /// </summary>
    [SkippableFact]
    public async Task IsRefusedWithAnotherPassword()
    {
        SkipElsewhere();
        foreach (var (given, expected) in new[] { ("other", s_carol.Password), ("", s_carol.Password), ("other", "") })
        {
            using var server = Server(SecurityPackage.Ntlm, new NetworkCredential("carol", expected, "EXAMPLE"));
            using var client = CreateClient(
                Options(new NetworkCredential("carol", given, "EXAMPLE"), SecurityPackage.Ntlm));
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(client, server));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
        }
    }

    /// <summary>Contexts of one user do not disturb each other: see <see cref="WindowsAccount"/>.</summary>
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
                using var server = Server(package, s_carol);
                using var client = CreateClient(Options(s_carol, package));
                await AuthenticateAsync(client, server);
                Assert.Equal(@"EXAMPLE\carol", server.ClientName);
            }
        })));
    }

    /// <summary>
    /// Contexts of one user with other credentials, for another package or with another password, do not disturb each
    /// other either: see <see cref="WindowsAccount"/>.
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
        var other = otherPassword ? new NetworkCredential("Carol", "other", "Example") : s_carol;
        using var done = new CancellationTokenSource();
        var others = Enumerable.Range(0, 2).Select(_ => Task.Run(async () =>
        {
            while (!done.IsCancellationRequested)
            {
                using var client = CreateClient(Options(other, otherPackage));
                await client.StepAsync(default);
            }
        })).ToArray();
        var failures = 0;

        // Windows sometimes takes a second for each logon, whoever asks: then it is fewer of them.
        var watch = Stopwatch.StartNew();
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            for (var i = 0; i < 100 && watch.Elapsed < TimeSpan.FromSeconds(20); i++)
            {
                using var server = Server(package, s_carol);
                using var client = CreateClient(Options(s_carol, package));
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

    /// <summary>Waiting for another context is for the first step, which can be given up.</summary>
    [SkippableFact]
    public async Task WaitsForOtherContextsOnlyInTheFirstStep()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var started = new SemaphoreSlim(0);
        using var ends = new ManualResetEventSlim();
        using var other = new WindowsAccount("NTLM", null, new NetworkCredential("CAROL", "other", "example"));
        var step = TakeFirstStep(other, started, ends);
        await started.WaitAsync();
        try
        {
            using var givenUp = CreateClient(Options(s_carol, SecurityPackage.Ntlm));
            using var source = new CancellationTokenSource();
            var waiting = givenUp.StepAsync(default, source.Token).AsTask();
            await Task.Delay(100);
            Assert.False(waiting.IsCompleted);
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
        }
        finally
        {
            ends.Set();
        }

        Assert.True(await step);
        using var server = Server(SecurityPackage.Ntlm, s_carol);
        using var client = CreateClient(Options(s_carol, SecurityPackage.Ntlm));
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
    }

    /// <summary>One that is disposed, before or after the end, takes nothing from the others.</summary>
    [SkippableFact]
    public async Task SharesNothingThatEnds()
    {
        SkipElsewhere();
        var options = Options(s_carol, SecurityPackage.Ntlm);
        using var server = Server(SecurityPackage.Ntlm, s_carol);
        using var client = CreateClient(options);
        using (var started = CreateClient(options))
        {
            await started.StepAsync(default);
        }

        var unused = CreateClient(options);
        unused.Dispose();
        unused.Dispose();
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await unused.StepAsync(default));
    }

    /// <summary>Credentials that may be broken stay with who has them, and the next login gets others.</summary>
    [SkippableFact]
    public async Task DoesNotShareCredentialsAfterAFailure()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        var options = Options(s_erin, SecurityPackage.Ntlm);
        using var before = new WindowsAccount("NTLM", null, s_erin);
        using var after = new WindowsAccount("NTLM", null, s_erin);
        using var last = new WindowsAccount("NTLM", null, s_erin);
        using var server = Server(SecurityPackage.Ntlm, s_erin);
        using var client = CreateClient(options);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        using (var failing = CreateClient(options))
        {
            await failing.StepAsync(default);
            before.Acquire();
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                async () => await failing.StepAsync("NTLMSSP\0nothing"u8.ToArray()));
            Assert.Equal(0x80090308, error.Status);
            after.Acquire();
            Assert.NotSame(before.Credentials, after.Credentials);
        }

        // Those who have the former credentials go on with them, and take the new ones from nobody when they end.
        await server.StepAsync((await client.StepAsync(challenge.Token)).Token);
        Assert.True(client.IsComplete && server.IsComplete);
        client.Dispose();
        before.Dispose();
        last.Acquire();
        Assert.Same(after.Credentials, last.Credentials);
    }

    /// <summary>The account is the one of the options, whomever the thread impersonates.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task IsTheAccountWhoeverTheThreadImpersonates(SecurityPackage package)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var dave = WindowsUser.LogOn(s_dave);
        using var server = Server(package, s_carol, s_dave);
        await RunAsAsync(dave, async () =>
        {
            using var user = CapturedUser.Capture();
            using var client = user.CreateClient(IronSspiSecurityContextFactory.Instance, Options(s_carol, package));
            await AuthenticateAsync(client, server);
        });
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
    }

    /// <summary>Nor does it need a user with rights of their own, as the current user does.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, WindowsUserKind.Identified, false)]
    [InlineData(SecurityPackage.Ntlm, WindowsUserKind.Identified, true)]
    [InlineData(SecurityPackage.Ntlm, WindowsUserKind.Anonymous, false)]
    [InlineData(SecurityPackage.Negotiate, WindowsUserKind.Identified, false)]
    [InlineData(SecurityPackage.Negotiate, WindowsUserKind.Identified, true)]
    [InlineData(SecurityPackage.Negotiate, WindowsUserKind.Anonymous, false)]
    public async Task IsTheAccountEvenOfAThreadWithoutRights(SecurityPackage package, WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw WindowsOnly();
        }

        using var server = Server(package, s_carol);

        // Loads what is needed, which that user may not be able to do.
        using (var first = CreateClient(Options(s_carol, package)))
        {
            await first.StepAsync(default);
        }

        using var client = await WindowsUser.RunAsync(kind, flows, async () =>
        {
            var context = CreateClient(Options(s_carol, package));
            var step = await context.StepAsync(default);
            step = await server.StepAsync(step.Token);
            while (!server.IsComplete)
            {
                step = await context.StepAsync(step.Token);
                step = await server.StepAsync(step.Token);
            }

            return context;
        });
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
    }

    /// <summary>Asking for delegation is no obstacle where there is none.</summary>
    [SkippableFact]
    public async Task AsksForDelegation()
    {
        SkipElsewhere();
        using var server = Server(SecurityPackage.Negotiate, s_carol);
        using var client = CreateClient(Options(s_carol, SecurityPackage.Negotiate, delegates: true));
        await AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\carol", server.ClientName);
    }

    /// <summary>
    /// The server gets the user's identity only when it was asked for. NTLM can give it on the same machine, to a
    /// server that is Windows' own.
    /// </summary>
    [SkippableTheory]
    [InlineData("NTLM", SecurityPackage.Ntlm, false)]
    [InlineData("NTLM", SecurityPackage.Ntlm, true)]
    [InlineData("Negotiate", SecurityPackage.Negotiate, false)]
    [InlineData("Negotiate", SecurityPackage.Negotiate, true)]
    public async Task TellsWhetherTheServerCanActAsTheUser(string serverPackage, SecurityPackage package, bool delegates)
    {
        SkipElsewhere();
        using var server = new NegotiateAuthentication(
            new NegotiateAuthenticationServerOptions { Package = serverPackage });
        using var client = CreateClient(Options(null, package, target: "host/localhost", delegates: delegates));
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
        using var server = Server(SecurityPackage.Ntlm, s_carol);
        using var client = CreateClient(Options(s_carol, SecurityPackage.Ntlm, backend));
        await AuthenticateAsync(client, server);
        Assert.False(client.IsDelegated);
        Assert.False(server.IsDelegated);
    }

    /// <summary>
    /// A client that asked for encryption encrypts, or fails, whatever the challenge says of the server. The server
    /// notices that its flags were altered on the way.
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
            using var server = Server(package, s_carol);
            using var client = CreateClient(Options(s_carol, package, backend));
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
        Assert.Equal(SecurityBackend.Auto, new ClientSecurityOptions { Credential = s_carol, TargetName = Target }.Backend);
        Assert.Equal(SecurityBackend.Portable, Options(s_carol, backend: SecurityBackend.Auto).ResolveBackend());
        Assert.Equal(
            SecurityBackend.Portable, Options(s_carol, backend: SecurityBackend.Portable, kdcUrl: s_kdc).ResolveBackend());
        foreach (var options in new[]
        {
            Options(null, backend: SecurityBackend.Auto),
            Options(null),
            Options(s_carol),
        })
        {
            if (OperatingSystem.IsWindows())
            {
                Assert.Equal(SecurityBackend.System, options.ResolveBackend());
                CreateClient(options).Dispose();
            }
            else
            {
                // The system may have the ticket of the current user, but this library does not read it.
                Assert.Throws<PlatformNotSupportedException>(() => CreateClient(options));
            }
        }
    }

    /// <summary>
    /// What a library cannot do is an error, and never makes another library or another user take over.
    /// </summary>
    [Fact]
    public void WhatALibraryCannotDoIsAnError()
    {
        Fails<NotSupportedException>(Options(null, backend: SecurityBackend.Portable), "current user");
        Fails<NotSupportedException>(Options(s_carol, backend: SecurityBackend.Portable, delegates: true), "delegate");
        Fails<NotSupportedException>(Options(s_carol, backend: SecurityBackend.Auto, delegates: true), "delegate");
        Fails<InvalidOperationException>(Options(s_carol, backend: (SecurityBackend)9), "unknown");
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
                new ClientSecurityOptions { Backend = SecurityBackend.System, Credential = blank, TargetName = Target },
                "credential");
        }

        if (OperatingSystem.IsWindows())
        {
            Fails<NotSupportedException>(Options(s_carol, kdcUrl: s_kdc), "KDC");
            Fails<NotSupportedException>(Options(null, kdcUrl: s_kdc), "KDC");
        }

        static void Fails<T>(ClientSecurityOptions options, string text)
            where T : Exception
        {
            Assert.Contains(text, Assert.Throws<T>(() => options.ResolveBackend()).Message, StringComparison.Ordinal);
            Assert.Throws<T>(() => CreateClient(options));
        }
    }

    /// <summary>What only the library of the port has is not left out in silence.</summary>
    [Fact]
    public void RefusesWhatOnlyThePortHas()
    {
        const string hash = "$NTLM$:32ed87bdb5fdc5e9cba88547376818d4";
        var options = Options(new NetworkCredential("carol", hash, "EXAMPLE"));
        var error = Assert.ThrowsAny<NotSupportedException>(() => CreateClient(options));
        Assert.DoesNotContain("32ed87bd", error.ToString(), StringComparison.Ordinal);
        foreach (var kerberos in new KerberosClientOptions[] { new() { UserToUser = true }, new() { Forwardable = true } })
        {
            Assert.ThrowsAny<NotSupportedException>(
                () => CreateClient(Options(s_carol), kerberos));
        }

        // Nor does the portable part, which has no other library, do what was meant for Windows.
        Assert.ThrowsAny<NotSupportedException>(
            () => ManagedSecurityContext.CreateClient(Options(s_carol), static () => throw new InvalidOperationException()));
    }

    /// <summary>Windows' Kerberos client against our server: see <see cref="LiveServer.GetService"/>.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesToOurKerberosServer(SecurityPackage package, bool dceStyle)
    {
        SkipElsewhere();
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var client = CreateClient(Options(
            CurrentUserTests.Account(live),
            package,
            target: service.ServicePrincipalName,
            binding: s_binding,
            dceStyle: dceStyle));
        await KerberosServerTests.AuthenticatesAsync(client, service, package, dceStyle, live.Credential.UserName);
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
        foreach (var account in new[] { s_carol, null })
        {
            var error = Record.Exception(() => CreateClient(Options(account, kdcUrl: new Uri(url))));
            Assert.IsType(isArgument ? typeof(ArgumentException) : typeof(NotSupportedException), error);

            // It has no use for one.
            CreateClient(Options(account, SecurityPackage.Ntlm, kdcUrl: new Uri(url))).Dispose();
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
        using var context = CreateClient(Options(
            new NetworkCredential("carol", "Correct horse 9", realm),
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

        using var context = isCurrentUser ? CreateAs(live.Credential, options) : CreateClient(options);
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
            return WindowsIdentity.RunImpersonated(token, () => CreateClient(options));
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
            using var context = CreateClient(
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
        using var context = CreateClient(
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
        using var target = CreateClient(
            Options(account, SecurityPackage.Kerberos, target: $"nothing/{live.Host}"));
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await target.StepAsync(default));
        Assert.Equal(SecurityError.UnknownTarget, error.Error);

        using var password = CreateClient(Options(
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
            ChannelBinding = binding,
            DceStyle = dceStyle,
        };

    private static ISecurityContext CreateClient(ClientSecurityOptions options, KerberosClientOptions? kerberos = null) =>
        IronSspiSecurityContextFactory.Instance.CreateClient(options, kerberos ?? new KerberosClientOptions());

    /// <summary>On a thread of its own, until it is told to end.</summary>
    [SupportedOSPlatform("windows")]
    private static Task<bool> TakeFirstStep(WindowsAccount account, SemaphoreSlim started, ManualResetEventSlim ends) =>
        Task.Factory.StartNew(
            () => account.TakeFirstStep(() =>
            {
                started.Release();
                return ends.Wait(TimeSpan.FromMinutes(1));
            }),
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);

    private static ISecurityContext Server(SecurityPackage package, params NetworkCredential[] accounts) =>
        ManagedSecurityContext.CreateServer(new ServerSecurityOptions { Package = package, Accounts = accounts });

    private static Task AuthenticateAsync(ISecurityContext client, ISecurityContext server) =>
        Peers.AuthenticateAsync(client, server);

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
