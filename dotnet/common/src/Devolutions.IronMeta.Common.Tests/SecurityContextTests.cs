using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>Our client against our server, in memory.</summary>
public sealed class SecurityContextTests
{
    private const string Password = "Correct horse 9 battery é";
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");

    public static TheoryData<SecurityPackage, bool> Exchanges => new()
    {
        { SecurityPackage.Ntlm, false },
        { SecurityPackage.Ntlm, true },
        { SecurityPackage.Negotiate, false },
        { SecurityPackage.Negotiate, true },
    };

    [Theory]
    [MemberData(nameof(Exchanges))]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool dceStyle)
    {
        using var client = Client(package, dceStyle: dceStyle);
        using var server = Server(package, dceStyle: dceStyle);
        await AuthenticateAsync(client, server);

        Assert.Equal("NTLM", client.PackageName);
        Assert.Equal("NTLM", server.PackageName);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Null(client.ClientName);
        Assert.False(server.IsChannelBound);
        Assert.True(server.IsSigningRequested);
        Assert.True(server.IsEncryptionRequested);
        Assert.Null(client.IsSigningRequested);
        Assert.Null(client.IsEncryptionRequested);
        Assert.Equal(16, client.GetSessionKey().Length);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        Assert.Equal(new SecuritySizes(16, 16, 0), client.Sizes);

        for (var round = 0; round < 3; round++)
        {
            foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
            {
                Exchange(sender, receiver, "header"u8.ToArray(), "a secret body"u8.ToArray(), "trailer"u8.ToArray());
                Exchange(sender, receiver, [], [1], []);
                Exchange(sender, receiver, [], [], [7]);
                receiver.VerifySignature("signed"u8, sender.Sign("signed"u8));
                receiver.VerifySignature(default, sender.Sign(default));
                Assert.Equal("wrapped"u8.ToArray(), receiver.Unwrap(sender.Wrap("wrapped"u8), out var encrypted));
                Assert.True(encrypted);
            }
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesAWrongPasswordAndAnUnknownUser(SecurityPackage package)
    {
        foreach (var credential in new[]
        {
            new NetworkCredential("alice", "wrong", "EXAMPLE"),
            new NetworkCredential("alice", string.Empty, "EXAMPLE"),
            new NetworkCredential("mallory", Password, "EXAMPLE"),
            new NetworkCredential("alice", Password, "OTHER"),
            new NetworkCredential("none", string.Empty),
        })
        {
            using var client = Client(package, credential);
            using var server = Server(package);
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(client, server));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
            Assert.False(server.IsComplete);
            Assert.Throws<InvalidOperationException>(() => server.ClientName);
            Assert.Throws<InvalidOperationException>(() => server.GetSessionKey());
            await Assert.ThrowsAsync<InvalidOperationException>(async () => await server.StepAsync(default));
        }
    }

    [Theory]
    [InlineData("alice", "EXAMPLE", "alice", "EXAMPLE")]
    [InlineData("ALICE", "example", "alice", "EXAMPLE")]
    [InlineData("alice", "", "alice", "EXAMPLE")]
    [InlineData("alice", "ANY", "alice", "")]
    [InlineData(@"EXAMPLE\alice", "", "alice", "EXAMPLE")]
    [InlineData("alice@example.com", "", "alice", "example.com")]
    [InlineData("alice@example.com", "", "alice@example.com", "")]
    public async Task FindsTheAccountOfTheClient(string user, string domain, string accountUser, string accountDomain)
    {
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            using var client = Client(package, new NetworkCredential(user, Password, domain));
            using var server = SecurityContext.CreateServer(new ServerSecurityOptions
            {
                Package = package,
                Accounts =
                [
                    new NetworkCredential("bob", "another", "EXAMPLE"),
                    new NetworkCredential(accountUser, Password, accountDomain),
                ],
            });
            await AuthenticateAsync(client, server);
            Assert.Contains("alice", server.ClientName, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task ChecksTheChannelBinding(SecurityPackage package)
    {
        byte[] other = [.. s_binding, 1];
        await RunAsync(s_binding, s_binding, true, null, true);
        await RunAsync(s_binding, s_binding, false, null, true);
        await RunAsync(null, s_binding, false, null, false);
        await RunAsync(s_binding, null, false, null, null);
        await RunAsync(null, s_binding, true, SecurityError.BadChannelBinding, null);
        await RunAsync(other, s_binding, false, SecurityError.BadChannelBinding, null);

        async Task RunAsync(byte[]? clientBinding, byte[]? serverBinding, bool require, SecurityError? expected, bool? bound)
        {
            using var client = Client(package, binding: clientBinding);
            using var server = Server(package, binding: serverBinding, requireBinding: require);
            if (expected is { } error)
            {
                var exception = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(client, server));
                Assert.Equal(error, exception.Error);
                return;
            }

            await AuthenticateAsync(client, server);
            Assert.Equal(bound, server.IsChannelBound);
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesAlteredMessages(SecurityPackage package)
    {
        // What is altered: 0 the prefix, 1 the data, 2 the suffix, 3 and above a byte of the token.
        for (var target = 0; target < 3 + 16; target++)
        {
            using var client = Client(package);
            using var server = Server(package);
            await AuthenticateAsync(client, server);

            var parts = new[] { "header"u8.ToArray(), "a secret body"u8.ToArray(), "trailer"u8.ToArray() };
            var token = client.Seal(parts[0], parts[1], parts[2]);
            if (target < 3)
            {
                parts[target][1] ^= 1;
            }
            else
            {
                token[target - 3] ^= 1;
            }

            var error = Assert.Throws<SecurityContextException>(() => server.Unseal(parts[0], parts[1], parts[2], token));
            Assert.Equal(SecurityError.MessageAltered, error.Error);
            Assert.All(parts[1], b => Assert.Equal(0, b));
            Assert.Throws<InvalidOperationException>(() => server.Sign([1]));
        }
    }

    [Fact]
    public async Task RefusesReplayedReorderedAndMisshapenMessages()
    {
        await RunAsync((client, server) =>
        {
            var token = client.Sign("one"u8);
            server.VerifySignature("one"u8, token);
            server.VerifySignature("one"u8, token);
        });
        await RunAsync((client, server) =>
        {
            _ = client.Sign("one"u8);
            server.VerifySignature("two"u8, client.Sign("two"u8));
        });
        await RunAsync((client, server) => server.VerifySignature("onf"u8, client.Sign("one"u8)));
        await RunAsync((client, server) => server.VerifySignature("one"u8, client.Sign("one"u8).AsSpan(1)));
        await RunAsync((client, server) => server.VerifySignature("ne"u8, (byte[])[.. client.Sign("one"u8), (byte)'o']));
        await RunAsync((client, server) => server.VerifySignature("one"u8, server.Sign("one"u8)));
        await RunAsync((client, server) => server.Unwrap(client.Wrap("one"u8).AsSpan(0, 15), out _));
        await RunAsync((client, server) => server.Unwrap((byte[])[.. client.Wrap("one"u8), 0], out _));
        await RunAsync((client, server) => server.Unwrap(default, out _));
        await RunAsync((client, server) =>
        {
            // Signed only, but presented as sealed.
            var token = client.Sign("one"u8);
            server.Unseal(default, "one"u8.ToArray(), default, token);
        });

        static async Task RunAsync(Action<ISecurityContext, ISecurityContext> action)
        {
            using var client = Client(SecurityPackage.Ntlm);
            using var server = Server(SecurityPackage.Ntlm);
            await AuthenticateAsync(client, server);
            var error = Assert.Throws<SecurityContextException>(() => action(client, server));
            Assert.Equal(SecurityError.MessageAltered, error.Error);
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task RefusesAnyAlteredExchange(SecurityPackage package)
    {
        // Every byte of what the client sends, one at a time. The exchange must never complete on both sides with
        // different ideas of it; most bytes make it fail.
        var lengths = new List<int>();
        using (var client = Client(package))
        using (var server = Server(package))
        {
            await AuthenticateAsync(client, server, (_, token) => lengths.Add(token.Length));
        }

        var accepted = 0;
        for (var step = 0; step < lengths.Count; step++)
        {
            for (var at = 0; at < lengths[step]; at += 3)
            {
                using var client = Client(package);
                using var server = Server(package);
                try
                {
                    await AuthenticateAsync(client, server, (index, token) =>
                    {
                        if (index == step && at < token.Length)
                        {
                            token[at] ^= 0x01;
                        }
                    });
                    accepted++;
                    Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
                }
                catch (SecurityContextException)
                {
                }
            }
        }

        // What the package leaves out of the MIC: SPNEGO's own framing, and the MIC field itself never is.
        Assert.InRange(accepted, 0, package == SecurityPackage.Ntlm ? 0 : 8);
    }

    [Fact]
    public async Task ANegotiateServerNeedsTheMechListMic()
    {
        using var client = Client(SecurityPackage.Negotiate);
        using var server = Server(SecurityPackage.Negotiate);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        var answer = (await client.StepAsync(challenge.Token)).Token.ToArray();

        // The mechListMIC is the last field: [3] { OCTET STRING of 16 bytes }, 20 bytes in all. Without it, the server
        // asks for it; then an answer without one is refused.
        var step = await server.StepAsync(WithoutMechListMic(answer));
        Assert.False(step.IsComplete);
        Assert.False(server.IsComplete);
        var error = await Assert.ThrowsAsync<SecurityContextException>(
            async () => await server.StepAsync(new byte[] { 0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00 }));
        Assert.Equal(SecurityError.InvalidToken, error.Error);
        Assert.False(server.IsComplete);
    }

    [Fact]
    public async Task ANegotiateServerTakesALateMechListMic()
    {
        using var client = Client(SecurityPackage.Negotiate);
        using var server = Server(SecurityPackage.Negotiate);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        var answer = (await client.StepAsync(challenge.Token)).Token.ToArray();
        _ = await server.StepAsync(WithoutMechListMic(answer));
        byte[] late = [0xA1, 0x16, 0x30, 0x14, .. answer[^20..]];
        var step = await server.StepAsync(late);
        Assert.True(step.IsComplete);
        Assert.True(server.IsComplete);
    }

    /// <summary>
    /// A server may leave its mechListMIC out when it kept the client's first mechanism (RFC 4178 5), but not end the
    /// exchange before it was authenticated.
    /// </summary>
    [Fact]
    public async Task ANegotiateClientTakesAnEndWithoutMechListMicOnlyAtTheEnd()
    {
        byte[] completed = [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];
        using (var client = Client(SecurityPackage.Negotiate))
        using (var server = Server(SecurityPackage.Negotiate))
        {
            var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
            Assert.False((await client.StepAsync(challenge.Token)).IsComplete);
            Assert.True((await client.StepAsync(completed)).IsComplete);
            Assert.Equal("NTLM", client.PackageName);
        }

        using (var client = Client(SecurityPackage.Negotiate))
        {
            _ = await client.StepAsync(default);
            await Assert.ThrowsAsync<SecurityContextException>(async () => await client.StepAsync(completed));
            Assert.False(client.IsComplete);
        }
    }

    /// <summary>
    /// Servers with Extended Protection want the target's name in AUTHENTICATE. The other tests tell that its MIC and its
    /// proof stay right.
    /// </summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task NtlmNamesItsTarget(SecurityPackage package)
    {
        using var client = Client(package);
        using var server = Server(package);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        var answer = (await client.StepAsync(challenge.Token)).Token.ToArray();
        var name = Encoding.Unicode.GetBytes("host/192.0.2.1");
        byte[] pair = [9, 0, (byte)name.Length, 0, .. name];
        Assert.True(answer.AsSpan().IndexOf(pair) >= 0);
        Assert.False(challenge.Token.Span.IndexOf(pair) >= 0);
        _ = await server.StepAsync(answer);
        Assert.True(server.IsComplete);
    }

    /// <summary>The names of the options are in the messages, in place of the library's own.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task NtlmMessagesHaveTheNamesOfTheOptions(SecurityPackage package)
    {
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
            TargetName = "host/192.0.2.1",
            Workstation = "WORKPLACE",
        });
        using var server = SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [new NetworkCredential("alice", Password, "EXAMPLE")],
            NetBiosDomainName = "SHORT",
            NetBiosComputerName = "BOX",
            DnsDomainName = "long.example.com",
            DnsComputerName = "box.long.example.com",
        });
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        foreach (var (id, name) in new (byte, string)[]
        {
            (1, "BOX"), (2, "SHORT"), (3, "box.long.example.com"), (4, "long.example.com"),
        })
        {
            byte[] pair = [id, 0, (byte)(2 * name.Length), 0, .. Encoding.Unicode.GetBytes(name)];
            Assert.True(challenge.Token.Span.IndexOf(pair) >= 0, name);
        }

        var answer = await client.StepAsync(challenge.Token);
        Assert.True(answer.Token.Span.IndexOf(Encoding.Unicode.GetBytes("WORKPLACE")) >= 0);
        _ = await server.StepAsync(answer.Token);
        Assert.True(server.IsComplete);
    }

    /// <summary>
    /// The names and the time in the target information are the server's to give. The channel binding, the flags and the rest
    /// are the client's own, and what the server puts there instead is left out.
    /// </summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AnNtlmClientDecidesOnItsOwnPairs(SecurityPackage package, bool isBound)
    {
        var expected = await AnswerAsync([]);
        var alone = expected.Where(static pair => pair.Item1 is 6 or 9 or 10);
        foreach (var (id, length) in new (ushort, int)[] { (6, 4), (8, 48), (9, 16), (10, 16), (11, 1), (0x7777, 0) })
        {
            var value = Enumerable.Repeat((byte)0xEE, length).ToArray();
            Assert.Equal(expected, await AnswerAsync([(id, value)]));

            // The list ends before it, and before the names.
            Assert.Equal(alone, await AnswerAsync([(0, []), (id, value)]));
        }

        async Task<List<(ushort, string)>> AnswerAsync((ushort, byte[])[] added)
        {
            using var client = Client(package, binding: isBound ? s_binding : null);
            using var server = Server(package);
            var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
            var answer = (await client.StepAsync(WithPairs(challenge.Token.ToArray(), added))).Token.ToArray();
            var message = answer[answer.AsSpan().IndexOf("NTLMSSP\0"u8)..];
            Assert.Equal(isBound, NtlmAuthenticateMessage.Parse(message).HasChannelBinding);

            // The time is the only value that differs from one exchange to the next.
            var response = BitConverter.ToInt32(message, 24);
            return [.. ReadPairs(message.AsSpan(response + 44)).Select(
                pair => (pair.Id, pair.Id == 7 ? string.Empty : Convert.ToHexString(pair.Value)))];
        }
    }

    [Fact]
    public async Task AnNtlmClientRefusesMalformedPairs()
    {
        foreach (var (id, length) in new (ushort, int)[] { (7, 4), (1, 3) })
        {
            await RefusesAsync(challenge => WithPairs(challenge, (id, new byte[length])));
        }

        // Longer than what is left, and nowhere.
        await RefusesAsync(challenge =>
        {
            BitConverter.TryWriteBytes(challenge.AsSpan(BitConverter.ToInt32(challenge, 44) + 2), ushort.MaxValue);
            return challenge;
        });
        await RefusesAsync(challenge =>
        {
            BitConverter.TryWriteBytes(challenge.AsSpan(44), challenge.Length);
            return challenge;
        });

        static async Task RefusesAsync(Func<byte[], byte[]> alter)
        {
            using var client = Client(SecurityPackage.Ntlm);
            using var server = Server(SecurityPackage.Ntlm);
            var challenge = (await server.StepAsync((await client.StepAsync(default)).Token)).Token.ToArray();
            var error = await Assert.ThrowsAsync<SecurityContextException>(
                async () => await client.StepAsync(alter(challenge)));
            Assert.Equal(SecurityError.InvalidToken, error.Error);
        }
    }

    [Fact]
    public async Task AnNtlmServerRefusesTwoChannelBindings()
    {
        using var client = Client(SecurityPackage.Ntlm, binding: s_binding);
        using var server = Server(SecurityPackage.Ntlm);
        var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
        var answer = (await client.StepAsync(challenge.Token)).Token.ToArray();

        // The target name of the options has 14 characters: its pair becomes a second binding, then a name of 4.
        var name = answer.AsSpan().IndexOf((byte[])[9, 0, 28, 0]);
        ((byte[])[10, 0, 16, 0]).CopyTo(answer, name);
        ((byte[])[1, 0, 8, 0]).CopyTo(answer, name + 20);
        var error = await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(answer));
        Assert.Equal(SecurityError.InvalidToken, error.Error);
    }

    [Fact]
    public async Task OnlyOneOfTwoStepsAtOnceRuns()
    {
        for (var round = 0; round < 2000; round++)
        {
            using var client = Client(SecurityPackage.Ntlm);
            using var together = new Barrier(2);
            var errors = await Task.WhenAll(OnItsThread(), OnItsThread());
            var error = Assert.Single(errors, static error => error is not null);

            // Refused, without harm to the other one; or a step of its own when it came later, which needs a token then.
            if (error is InvalidOperationException)
            {
                error = await Record.ExceptionAsync(async () => await client.StepAsync(default));
            }

            Assert.Equal(SecurityError.InvalidToken, Assert.IsType<SecurityContextException>(error).Error);

            // They wait for each other: two threads of the pool could be all that a small machine has.
            Task<Exception?> OnItsThread() => Task.Factory.StartNew(
                StepAsync, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap();

            async Task<Exception?> StepAsync()
            {
                together.SignalAndWait();
                return await Record.ExceptionAsync(async () => await client.StepAsync(default));
            }
        }
    }

    [Fact]
    public async Task AServerKeepsTheAccountsItWasCreatedWith()
    {
        var accounts = new List<NetworkCredential> { new("alice", Password, "EXAMPLE") };
        using var client = Client(SecurityPackage.Ntlm);
        using var server = SecurityContext.CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Ntlm, Accounts = accounts });
        accounts.Clear();
        await AuthenticateAsync(client, server);
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public void RefusesATargetNameWithANullCharacter(SecurityPackage package) =>
        Assert.Throws<ArgumentException>(() => SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
            TargetName = "host/server\0.example.com",
        }));

    [Fact]
    public async Task ReportsMisuse()
    {
        using var client = Client(SecurityPackage.Ntlm);
        Assert.Throws<InvalidOperationException>(() => client.PackageName);
        Assert.Throws<InvalidOperationException>(() => client.Sign([1]));
        await Assert.ThrowsAsync<ArgumentException>(async () => await client.StepAsync(new byte[] { 1 }));

        Assert.Throws<ArgumentException>(() => Client(SecurityPackage.Ntlm, new NetworkCredential(string.Empty, "x")));
        Assert.Throws<ArgumentException>(() => Server(SecurityPackage.Ntlm, requireBinding: true));
        Assert.Throws<NotSupportedException>(() => SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Credential = new NetworkCredential("alice", "x"),
            TargetName = "host/server.example.com",
            KdcUrl = new Uri("udp://kdc.example.com:88"),
        }));

        client.Dispose();
        client.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await client.StepAsync(default));
        Assert.Throws<ObjectDisposedException>(() => client.Sizes);
    }

    [Fact]
    public async Task SignsOnlyWhenEncryptionIsNotAskedFor()
    {
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
            TargetName = "host/server.example.com",
            Encrypt = false,
        });
        using var server = Server(SecurityPackage.Ntlm);
        await AuthenticateAsync(client, server);
        Assert.True(server.IsSigningRequested);
        Assert.False(server.IsEncryptionRequested);
        server.VerifySignature("one"u8, client.Sign("one"u8));
        Assert.Throws<InvalidOperationException>(() => client.Seal(default, new byte[1], default));
        Assert.Throws<InvalidOperationException>(() => server.Wrap([1]));

        // What such a peer wraps is its signature and the data in clear.
        byte[] wrapped = [.. client.Sign("two"u8), .. "two"u8];
        Assert.Equal("two"u8.ToArray(), server.Unwrap(wrapped, out var encrypted));
        Assert.False(encrypted);
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Negotiate)]
    public async Task TellsWhenTheClientAskedForNoProtection(SecurityPackage package)
    {
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
            TargetName = "host/192.0.2.1",
            Sign = false,
            Encrypt = false,
        });
        using var server = Server(package);
        Assert.Throws<InvalidOperationException>(() => server.IsSigningRequested);
        await AuthenticateAsync(client, server);
        Assert.False(server.IsSigningRequested);
        Assert.False(server.IsEncryptionRequested);
    }

    [Fact]
    public async Task ServersRefuseGarbage()
    {
        var random = new Random(20261222);
        foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
        {
            for (var round = 0; round < 200; round++)
            {
                using var server = Server(package);
                var token = new byte[random.Next(0, 200)];
                random.NextBytes(token);
                await Assert.ThrowsAsync<SecurityContextException>(async () => await server.StepAsync(token));
            }
        }
    }

    internal static async Task AuthenticateAsync(
        ISecurityContext client, ISecurityContext server, Action<int, byte[]>? alterClientToken = null)
    {
        byte[] token = [];
        for (var index = 0; index < 5; index++)
        {
            if (!client.IsComplete)
            {
                token = (await client.StepAsync(token)).Token.ToArray();
                alterClientToken?.Invoke(index, token);
            }

            if (server.IsComplete)
            {
                break;
            }

            token = (await server.StepAsync(token)).Token.ToArray();
        }

        if (!client.IsComplete && token.Length != 0)
        {
            _ = await client.StepAsync(token);
        }

        Assert.True(client.IsComplete);
        Assert.True(server.IsComplete);
    }

    private static void Exchange(ISecurityContext sender, ISecurityContext receiver, byte[] prefix, byte[] data, byte[] suffix)
    {
        var clear = data.ToArray();
        var token = sender.Seal(prefix, data, suffix);
        if (data.Length > 4)
        {
            Assert.NotEqual(clear, data);
        }

        Assert.Equal(sender.Sizes.SecurityTrailer, token.Length);
        receiver.Unseal(prefix, data, suffix, token);
        Assert.Equal(clear, data);
    }

    /// <summary>Takes the last 20 bytes off a NegTokenResp, and fixes the lengths before them.</summary>
    private static byte[] WithoutMechListMic(byte[] token)
    {
        Assert.Equal(new byte[] { 0xA3, 0x12, 0x04, 0x10 }, token[^20..^16]);
        var fields = token.AsSpan(8, token.Length - 28).ToArray();
        Assert.Equal(0x82, token[1]);
        Assert.Equal(0x82, token[5]);
        var length = fields.Length;
        return
        [
            0xA1, 0x82, (byte)((length + 4) >> 8), (byte)(length + 4),
            0x30, 0x82, (byte)(length >> 8), (byte)length,
            .. fields,
        ];
    }

    /// <summary>The challenge, alone or in SPNEGO, with these pairs before its own.</summary>
    private static byte[] WithPairs(byte[] token, params (ushort Id, byte[] Value)[] added)
    {
        if (added.Length == 0)
        {
            return token;
        }

        if (!token.AsSpan().StartsWith("NTLMSSP\0"u8))
        {
            var response = NegotiationResponse.Parse(token);
            return (response with { ResponseToken = WithPairs(response.ResponseToken!, added) }).Encode();
        }

        var info = new WireWriter();
        foreach (var (id, value) in added)
        {
            info.WriteUInt16LittleEndian(id);
            info.WriteUInt16LittleEndian((ushort)value.Length);
            info.WriteBytes(value);
        }

        info.WriteBytes(token.AsSpan(BitConverter.ToInt32(token, 44), BitConverter.ToUInt16(token, 40)));
        byte[] changed = [.. token, .. info.WrittenSpan];
        BitConverter.TryWriteBytes(changed.AsSpan(40), (ushort)info.Length);
        BitConverter.TryWriteBytes(changed.AsSpan(42), (ushort)info.Length);
        BitConverter.TryWriteBytes(changed.AsSpan(44), token.Length);
        return changed;
    }

    private static List<(ushort Id, byte[] Value)> ReadPairs(ReadOnlySpan<byte> list)
    {
        var pairs = new List<(ushort, byte[])>();
        var reader = new WireReader(list);
        while (reader.ReadUInt16LittleEndian() is var id && id != 0)
        {
            pairs.Add((id, reader.ReadBytes(reader.ReadUInt16LittleEndian()).ToArray()));
        }

        return pairs;
    }

    private static ISecurityContext Client(
        SecurityPackage package, NetworkCredential? credential = null, byte[]? binding = null, bool dceStyle = false) =>
        SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = credential ?? new NetworkCredential("alice", Password, "EXAMPLE"),

            // An address: SPNEGO goes straight to NTLM instead of looking for a KDC.
            TargetName = "host/192.0.2.1",
            ChannelBinding = binding,
            DceStyle = dceStyle,
        });

    private static ISecurityContext Server(
        SecurityPackage package, byte[]? binding = null, bool requireBinding = false, bool dceStyle = false) =>
        SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [new NetworkCredential("alice", Password, "EXAMPLE")],
            ChannelBinding = binding,
            RequireChannelBinding = requireBinding,
            DceStyle = dceStyle,
        });
}
