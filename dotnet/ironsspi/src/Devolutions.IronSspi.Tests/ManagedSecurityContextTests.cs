using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Negotiate;
using Devolutions.IronSspi.Ntlm;
using Xunit;
using static Devolutions.IronSspi.Tests.Peers;

namespace Devolutions.IronSspi.Tests;

/// <summary>
/// Our client against our server, in memory. These are the tests that <c>dotnet/common</c> has for the contexts of
/// sspi-rs, which the port must pass as they are.
/// </summary>
public sealed class ManagedSecurityContextTests
{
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

        ExchangeMessages(client, server);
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
            using var server = ManagedSecurityContext.CreateServer(new ServerSecurityOptions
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
        byte[] other = [.. Binding, 1];
        await RunAsync(Binding, Binding, true, null, true);
        await RunAsync(Binding, Binding, false, null, true);
        await RunAsync(null, Binding, false, null, false);
        await RunAsync(Binding, null, false, null, null);
        await RunAsync(null, Binding, true, SecurityError.BadChannelBinding, null);
        await RunAsync(other, Binding, false, SecurityError.BadChannelBinding, null);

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
    /// Servers with Extended Protection want the target's name in AUTHENTICATE. The other tests tell that its MIC and
    /// its proof stay right.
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
        using var client = ManagedSecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
            TargetName = "host/192.0.2.1",
            Workstation = "WORKPLACE",
        });
        using var server = ManagedSecurityContext.CreateServer(new ServerSecurityOptions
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
    /// The names and the time in the target information are the server's to give. The channel binding, the flags and
    /// the rest are the client's own, and what the server puts there instead is left out.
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
            using var client = Client(package, binding: isBound ? Binding : null);
            using var server = Server(package);
            var challenge = await server.StepAsync((await client.StepAsync(default)).Token);
            var answer = (await client.StepAsync(WithPairs(challenge.Token.ToArray(), added))).Token.ToArray();
            var message = answer[answer.AsSpan().IndexOf("NTLMSSP\0"u8)..];
            var sent = NtResponse.Decode(AuthenticateMessage.Decode(message).NtResponse).Pairs;
            Assert.Equal(isBound, TargetInfo.Find(sent, AvId.ChannelBindings) is not null);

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
        using var client = Client(SecurityPackage.Ntlm, binding: Binding);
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
        var clients = Enumerable.Range(0, 2000).Select(static _ => Client(SecurityPackage.Ntlm)).ToArray();
        using var together = new Barrier(2);

        // The same two threads all along: starting them takes much longer than a step.
        var errors = await Task.WhenAll(OnItsThread(), OnItsThread());
        for (var round = 0; round < clients.Length; round++)
        {
            var client = clients[round];
            var error = Assert.Single([errors[0][round], errors[1][round]], static error => error is not null);

            // Refused, without harm to the other one; or a step of its own when it came later, which needs a token
            // then.
            if (error is InvalidOperationException)
            {
                error = await Record.ExceptionAsync(async () => await client.StepAsync(default));
            }

            Assert.Equal(SecurityError.InvalidToken, Assert.IsType<SecurityContextException>(error).Error);
            client.Dispose();
        }

        // They wait for each other: two threads of the pool could be all that a small machine has.
        Task<Exception?[]> OnItsThread() => Task.Factory.StartNew(
            () => clients.Select(StepTogether).ToArray(),
            CancellationToken.None,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default);

        Exception? StepTogether(ISecurityContext client)
        {
            together.SignalAndWait();

            // NTLM waits for nobody, so the step is over when it returns. Throwing here would leave the other thread alone.
            var step = client.StepAsync(default).AsTask();
            return step.IsCompleted ? step.Exception?.InnerException : new TimeoutException();
        }
    }

    [Fact]
    public async Task AServerKeepsTheAccountsItWasCreatedWith()
    {
        var accounts = new List<NetworkCredential> { new("alice", Password, "EXAMPLE") };
        using var client = Client(SecurityPackage.Ntlm);
        using var server = ManagedSecurityContext.CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Ntlm, Accounts = accounts });
        accounts.Clear();
        await AuthenticateAsync(client, server);
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    [InlineData(SecurityPackage.Negotiate)]
    public void RefusesATargetNameWithANullCharacter(SecurityPackage package) =>
        Assert.Throws<ArgumentException>(() => ManagedSecurityContext.CreateClient(new ClientSecurityOptions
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
        Assert.Throws<NotSupportedException>(() => ManagedSecurityContext.CreateClient(new ClientSecurityOptions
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
    public void RefusesWhatIsNotSupportedYet()
    {
        Assert.Throws<NotSupportedException>(() => Client(SecurityPackage.Kerberos));
        Assert.Throws<NotSupportedException>(() => Server(SecurityPackage.Kerberos));
        foreach (var options in new ClientSecurityOptions[]
        {
            new() { Credential = null, TargetName = TargetName, UseCurrentUser = true, Package = SecurityPackage.Ntlm },
            new() { TargetName = TargetName, Credential = Account, Delegate = true },
        })
        {
            Assert.ThrowsAny<NotSupportedException>(() => ManagedSecurityContext.CreateClient(options));
        }
    }

    [Fact]
    public async Task SignsOnlyWhenEncryptionIsNotAskedFor()
    {
        using var client = ManagedSecurityContext.CreateClient(new ClientSecurityOptions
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
        using var client = ManagedSecurityContext.CreateClient(new ClientSecurityOptions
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
            var response = SpnegoResponse.Decode(token);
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
}
