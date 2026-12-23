using System.Collections.Concurrent;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>Our Kerberos client against our server, with tickets of a KDC in memory.</summary>
[Collection(NativeHttpTests.Name)]
public sealed class KerberosServerTests
{
    internal static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");

    [Theory]
    [InlineData(SecurityPackage.Kerberos, false, 32)]
    [InlineData(SecurityPackage.Kerberos, true, 32)]
    [InlineData(SecurityPackage.Kerberos, false, 16)]
    [InlineData(SecurityPackage.Negotiate, false, 32)]
    [InlineData(SecurityPackage.Negotiate, true, 32)]
    [InlineData(SecurityPackage.Negotiate, false, 16)]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool dceStyle, int keyLength)
    {
        await using var kdc = new TestKdc { ServiceKeyLength = keyLength };
        using var client = Client(kdc, package, dceStyle: dceStyle);
        using var server = Server(kdc, package, dceStyle: dceStyle);
        await SecurityContextTests.AuthenticateAsync(client, server);

        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Assert.False(server.IsChannelBound);
        Assert.True(server.IsSigningRequested);
        Assert.True(server.IsEncryptionRequested);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        Assert.Equal(client.Sizes, server.Sizes);
        Assert.Equal(dceStyle ? 76 : 60, server.Sizes.SecurityTrailer);

        ExchangesMessages(client, server, dceStyle);
    }

    /// <summary>
    /// As protocols do: RPC signs a trailer after whole blocks of encrypted data, and the others wrap messages.
    /// </summary>
    private static void ExchangesMessages(ISecurityContext client, ISecurityContext server, bool isDceStyle)
    {
        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                var data = "a secret of 16 b"u8.ToArray();
                var suffix = isDceStyle ? "trailer"u8 : default;
                var token = sender.Seal("header"u8, data, suffix);
                Assert.NotEqual("a secret of 16 b"u8.ToArray(), data);
                receiver.Unseal("header"u8, data, suffix, token);
                Assert.Equal("a secret of 16 b"u8.ToArray(), data);

                var signature = sender.Sign("signed"u8);
                Assert.Equal(sender.Sizes.MaxSignature, signature.Length);
                receiver.VerifySignature("signed"u8, signature);
                if (!isDceStyle)
                {
                    Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
                    Assert.True(encrypted);
                }
            }
        }
    }

    /// <summary>A server that ends the exchange without its AP-REP did not prove that it has the key of the service.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    public async Task TheServerHasToProveItself(SecurityPackage package, bool protects)
    {
        await using var kdc = new TestKdc();
        using var client = Client(kdc, package, sign: protects, encrypt: protects);
        Assert.False((await client.StepAsync(default)).IsComplete);

        // Either nothing, or SPNEGO's accept-completed without a token.
        var end = package == SecurityPackage.Kerberos ? Array.Empty<byte>() : [0xA1, 7, 0x30, 5, 0xA0, 3, 0x0A, 1, 0];
        await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(end));
        Assert.False(client.IsComplete);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ChecksTheChannelBinding(SecurityPackage package)
    {
        byte[] other = [.. s_binding, 1];
        await using var kdc = new TestKdc();
        Assert.True(await RunAsync(s_binding, s_binding, true));
        Assert.True(await RunAsync(s_binding, s_binding, false));
        Assert.Null(await RunAsync(s_binding, null, false));
        Assert.False(await RunAsync(null, s_binding, false));
        await RefusesAsync(null, true);
        await RefusesAsync(other, true);
        await RefusesAsync(other, false);

        async Task RefusesAsync(byte[]? clientBinding, bool require)
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                () => RunAsync(clientBinding, s_binding, require));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }

        async Task<bool?> RunAsync(byte[]? clientBinding, byte[]? serverBinding, bool require)
        {
            using var client = Client(kdc, package, binding: clientBinding);
            using var server = Server(kdc, package, binding: serverBinding, requireBinding: require);
            await SecurityContextTests.AuthenticateAsync(client, server);
            return server.IsChannelBound;
        }
    }

    /// <summary>With the tickets of a Windows KDC, which has the authorization data of the client in them.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesWithTheTicketsOfWindows(SecurityPackage package, bool dceStyle)
    {
        var live = LiveServer.Get();
        var service = LiveServer.GetService();
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = live.Credential,
            TargetName = service.ServicePrincipalName,
            KdcUrl = live.KdcUrl,
            DceStyle = dceStyle,
            ChannelBinding = s_binding,
        });
        await AuthenticatesAsync(client, service, package, dceStyle, live.Credential.UserName);
    }

    /// <summary>
    /// Authenticates to a server of <paramref name="service"/> that requires <see cref="s_binding"/>, then exchanges messages.
    /// </summary>
    internal static async Task AuthenticatesAsync(
        ISecurityContext client, KerberosServiceKey service, SecurityPackage package, bool dceStyle, string user)
    {
        using var server = SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [],
            KerberosKey = service,
            DceStyle = dceStyle,
            ChannelBinding = s_binding,
            RequireChannelBinding = true,
        });
        await SecurityContextTests.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", client.PackageName);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal($"{user}@{service.Realm}", server.ClientName, ignoreCase: true);
        Assert.True(server.IsChannelBound);
        Assert.True(server.IsEncryptionRequested);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        ExchangesMessages(client, server, dceStyle);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TellsWhatTheClientAskedFor(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        foreach (var (sign, encrypt) in new[] { (false, false), (true, false), (true, true) })
        {
            using var client = Client(kdc, package, sign: sign, encrypt: encrypt);
            using var server = Server(kdc, package);
            await SecurityContextTests.AuthenticateAsync(client, server);
            Assert.Equal(sign, server.IsSigningRequested);
            Assert.Equal(encrypt, server.IsEncryptionRequested);
            if (!encrypt)
            {
                Assert.Throws<InvalidOperationException>(() => server.Wrap([1]));
            }
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesOtherKeysNamesTimesAndReplays(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        await RefusesAsync(kdc, Key(password: "wrong"), SecurityError.Other);
        await RefusesAsync(kdc, Key(salt: "EXAMPLE.COMformer-name"), SecurityError.Other);
        await RefusesAsync(kdc, Key(name: "host/other.example.com"), SecurityError.InvalidToken);

        // A ticket of yesterday, then one of tomorrow.
        foreach (var days in new[] { -1, 1 })
        {
            await using var shifted = new TestKdc { TicketShift = TimeSpan.FromDays(days) };
            await RefusesAsync(shifted, shifted.Service, SecurityError.InvalidToken);
        }

        var token = await TicketAsync(kdc, package);
        using (var server = Server(kdc, package))
        {
            Assert.True((await server.StepAsync(token)).IsComplete);
        }

        using var again = Server(kdc, package);
        await Assert.ThrowsAsync<SecurityContextException>(async () => await again.StepAsync(token));
        Assert.False(again.IsComplete);

        KerberosServiceKey Key(string? password = null, string? name = null, string? salt = null) => new()
        {
            ServicePrincipalName = name ?? kdc.Service.ServicePrincipalName,
            Realm = TestKdc.Realm,
            Account = new NetworkCredential("svc-server", password ?? kdc.Service.Account.Password),
            Salt = salt,
        };

        async Task RefusesAsync(TestKdc issuer, KerberosServiceKey key, SecurityError expected)
        {
            using var server = SecurityContext.CreateServer(
                new ServerSecurityOptions { Package = package, Accounts = [], KerberosKey = key });
            var token = await TicketAsync(issuer, package);
            var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
            Assert.Equal(expected, error.Error);
            Assert.False(server.IsComplete);
            Assert.Throws<InvalidOperationException>(() => server.ClientName);
        }
    }

    [Fact]
    public async Task ANegotiateServerStillTakesNtlm()
    {
        await using var kdc = new TestKdc();
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            // Without a service ticket for an address, Negotiate offers NTLM alone.
            using var client = SecurityContext.CreateClient(new ClientSecurityOptions
            {
                Package = package,
                Credential = TestKdc.Client,
                TargetName = "host/192.0.2.1",
            });
            using var server = Server(kdc, SecurityPackage.Negotiate);
            await SecurityContextTests.AuthenticateAsync(client, server);
            Assert.Equal("NTLM", server.PackageName);
            Assert.Equal(@"EXAMPLE.COM\alice", server.ClientName);
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesAnyAlteredToken(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        using var client = Client(kdc, package);
        var token = (await client.StepAsync(default)).Token.ToArray();
        var accepted = 0;
        for (var at = 0; at < token.Length; at++)
        {
            token[at] ^= 1;
            using var server = Server(kdc, package);
            try
            {
                accepted += (await server.StepAsync(token)).IsComplete ? 1 : 0;
            }
            catch (SecurityContextException)
            {
            }

            token[at] ^= 1;
        }

        // Some fields are not protected, such as the version of the key. The first of these uses up the authenticator.
        Assert.InRange(accepted, 0, 1);
    }

    [Theory]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesGarbage(SecurityPackage package)
    {
        await using var kdc = new TestKdc();
        var random = new Random(20261222);
        for (var round = 0; round < 200; round++)
        {
            foreach (var dceStyle in new[] { false, true })
            {
                using var server = Server(kdc, package, dceStyle: dceStyle);
                var token = new byte[random.Next(0, 200)];
                random.NextBytes(token);
                var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
                Assert.Equal(SecurityError.InvalidToken, error.Error);
            }
        }
    }

    /// <summary>The example of <see cref="ServerSecurityOptions"/>, and the same server without its key or its accounts.</summary>
    [Fact]
    public async Task AcceptsBothMechanisms()
    {
        await using var kdc = new TestKdc();
        Assert.Equal(("Kerberos", "alice@EXAMPLE.COM"), await RunAsync(SecurityPackage.Negotiate, kdc.Service, [TestKdc.Client]));
        Assert.Equal(("NTLM", @"EXAMPLE.COM\alice"), await RunAsync(SecurityPackage.Ntlm, kdc.Service, [TestKdc.Client]));

        // Without the key, the same client uses NTLM, and nothing tells.
        Assert.Equal(("NTLM", @"EXAMPLE.COM\alice"), await RunAsync(SecurityPackage.Negotiate, null, [TestKdc.Client]));

        // Without accounts, Kerberos only.
        Assert.Equal(("Kerberos", "alice@EXAMPLE.COM"), await RunAsync(SecurityPackage.Negotiate, kdc.Service, []));
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            () => RunAsync(SecurityPackage.Ntlm, kdc.Service, []));
        Assert.Equal(SecurityError.LogonDenied, error.Error);

        async Task<(string, string?)> RunAsync(
            SecurityPackage ofClient, KerberosServiceKey? key, IReadOnlyList<NetworkCredential> accounts)
        {
            using var client = Client(kdc, ofClient);
            using var server = SecurityContext.CreateServer(new ServerSecurityOptions
            {
                Accounts = accounts,
                KerberosKey = key,
                NetBiosDomainName = "EXAMPLE",
                NetBiosComputerName = "SERVER",
                DnsDomainName = "example.com",
                DnsComputerName = "server.example.com",
            });
            await SecurityContextTests.AuthenticateAsync(client, server);
            return (server.PackageName, server.ClientName);
        }
    }

    [Fact]
    public async Task ReportsMisuse()
    {
        await using var kdc = new TestKdc();
        Assert.Throws<NotSupportedException>(() => SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Kerberos, Accounts = [] }));
        Assert.Throws<ArgumentException>(() => SecurityContext.CreateServer(
            new ServerSecurityOptions { Accounts = [], NetBiosComputerName = "SERVER\0" }));
        foreach (var account in new NetworkCredential[] { new("svc-server", ""), new("", "x"), new("svc@example.com", "x") })
        {
            Assert.Throws<ArgumentException>(() => SecurityContext.CreateServer(new ServerSecurityOptions
            {
                Accounts = [],
                KerberosKey = new KerberosServiceKey
                {
                    ServicePrincipalName = "host/server.example.com",
                    Realm = TestKdc.Realm,
                    Account = account,
                },
            }));
        }

        foreach (var name in new[] { "", "host/", "host/server@EXAMPLE.COM", "host/s\uD800rver", "host/server\0" })
        {
            Assert.Throws<ArgumentException>(() => SecurityContext.CreateServer(new ServerSecurityOptions
            {
                Accounts = [],
                KerberosKey = new KerberosServiceKey
                {
                    ServicePrincipalName = name,
                    Realm = TestKdc.Realm,
                    Account = kdc.Service.Account,
                },
            }));
        }
    }

    /// <summary>Names are UTF-8 (MS-KILE), and have no case, also outside ASCII.</summary>
    [Theory]
    [InlineData(SecurityPackage.Kerberos, "host/sérver.example.com")]
    [InlineData(SecurityPackage.Negotiate, "host/sérver.example.com")]
    [InlineData(SecurityPackage.Kerberos, "HOST/SÉRVER.example.com")]
    public async Task TakesAServiceNameOutsideAscii(SecurityPackage package, string target)
    {
        await using var kdc = new TestKdc
        {
            Service = new KerberosServiceKey
            {
                ServicePrincipalName = "host/sérver.example.com",
                Realm = TestKdc.Realm,
                Account = new NetworkCredential("svc-sérver", "Another 7 staple ü"),
            },
        };
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = TestKdc.Client,
            TargetName = target,
            KdcUrl = kdc.MemoryUrl,
        });
        using var server = Server(kdc, package);
        await SecurityContextTests.AuthenticateAsync(client, server);
        Assert.Equal("Kerberos", server.PackageName);
        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
    }

    /// <summary>What Active Directory salts the keys with, for a user and for a computer (MS-KILE 3.1.1.2).</summary>
    [Theory]
    [InlineData("Service", "EXAMPLE.COMService")]
    [InlineData("SERVER$", "EXAMPLE.COMhostserver.example.com")]
    public void SaltsAsActiveDirectoryDoes(string user, string expected) =>
        Assert.Equal(expected, KerberosServiceKeys.DefaultSalt(new KerberosServiceKey
        {
            ServicePrincipalName = "host/server.example.com",
            Realm = "example.com",
            Account = new NetworkCredential(user, "x"),
        }));

    /// <summary>The KDC of a context may be slow, and the threads of the pool are few: a step has its own.</summary>
    [Fact]
    public async Task AStepWaitsOnItsOwnThread()
    {
        var isOfThePool = true;
        await using var kdc = new TestKdc
        {
            Altering = reply =>
            {
                isOfThePool = Thread.CurrentThread.IsThreadPoolThread;
                return reply;
            },
        };
        using var client = Client(kdc, SecurityPackage.Kerberos);
        _ = await client.StepAsync(default);
        Assert.False(isOfThePool);
    }

    /// <summary>The native call of a cancelled step goes on, and its failure is nobody's concern.</summary>
    [Fact]
    public async Task ACancelledStepFailsInSilence()
    {
        var unobserved = new ConcurrentQueue<Exception>();
        void Report(object? sender, UnobservedTaskExceptionEventArgs e) => unobserved.Enqueue(e.Exception);
        TaskScheduler.UnobservedTaskException += Report;
        try
        {
            await CancelAsync();
            for (var i = 0; i < 20 && unobserved.IsEmpty; i++)
            {
                await Task.Delay(20);
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Report;
        }

        Assert.DoesNotContain(unobserved, static error => error.GetBaseException() is SecurityContextException);

        [MethodImpl(MethodImplOptions.NoInlining)]
        static async Task CancelAsync()
        {
            var asked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var answer = new ManualResetEventSlim();
            await using var kdc = new TestKdc
            {
                Altering = _ =>
                {
                    asked.SetResult();
                    answer.Wait();
                    throw new IOException();
                },
            };
            using var source = new CancellationTokenSource();
            using var client = Client(kdc, SecurityPackage.Kerberos);
            var step = client.StepAsync(default, source.Token).AsTask();
            try
            {
                // The step ends first when it fails before it asks.
                await (await Task.WhenAny(asked.Task, step).WaitAsync(TimeSpan.FromSeconds(60)));
                await source.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => step.WaitAsync(TimeSpan.FromSeconds(60)));
            }
            finally
            {
                answer.Set();
            }
        }
    }

    /// <summary>The first token of a client, with a ticket.</summary>
    private static async Task<ReadOnlyMemory<byte>> TicketAsync(TestKdc kdc, SecurityPackage package)
    {
        using var client = Client(kdc, package);
        return (await client.StepAsync(default)).Token;
    }

    private static ISecurityContext Client(
        TestKdc kdc,
        SecurityPackage package,
        bool dceStyle = false,
        byte[]? binding = null,
        bool sign = true,
        bool encrypt = true) =>
        SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = TestKdc.Client,
            TargetName = "host/server.example.com",
            KdcUrl = kdc.MemoryUrl,
            DceStyle = dceStyle,
            ChannelBinding = binding,
            Sign = sign,
            Encrypt = encrypt,
        });

    private static ISecurityContext Server(
        TestKdc kdc, SecurityPackage package, bool dceStyle = false, byte[]? binding = null, bool requireBinding = false) =>
        SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [TestKdc.Client],
            KerberosKey = kdc.Service,
            DceStyle = dceStyle,
            ChannelBinding = binding,
            RequireChannelBinding = requireBinding,
        });
}
