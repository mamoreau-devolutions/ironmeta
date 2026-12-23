using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>The port against sspi-rs, from which it was made, in both roles.</summary>
public sealed class NativeInteropTests
{
    public static TheoryData<SecurityPackage, bool, bool> Exchanges
    {
        get
        {
            var data = new TheoryData<SecurityPackage, bool, bool>();
            foreach (var package in new[] { SecurityPackage.Ntlm, SecurityPackage.Negotiate })
            {
                foreach (var isClientOurs in new[] { false, true })
                {
                    data.Add(package, isClientOurs, false);
                    data.Add(package, isClientOurs, true);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Exchanges))]
    public async Task AuthenticatesAndProtectsMessagesBothWays(SecurityPackage package, bool isClientOurs, bool dceStyle)
    {
        var binding = dceStyle ? null : Peers.Binding;
        using var client = Client(isClientOurs, Peers.ClientOptions(package, binding: binding, dceStyle: dceStyle));
        using var server = Server(!isClientOurs, Peers.ServerOptions(package, binding, binding is not null, dceStyle));
        await Peers.AuthenticateAsync(client, server);
        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Equal(binding is not null, server.IsChannelBound);
        Assert.Equal(client.GetSessionKey(), server.GetSessionKey());
        Assert.Equal((client.PackageName, client.Sizes), (server.PackageName, server.Sizes));
        Peers.ExchangeMessages(client, server);
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task AuthenticatesWithoutProtection(SecurityPackage package, bool isClientOurs)
    {
        foreach (var sign in new[] { false, true })
        {
            using var client = Client(isClientOurs, Peers.ClientOptions(package, sign: sign, encrypt: false));
            using var server = Server(!isClientOurs, Peers.ServerOptions(package));
            await Peers.AuthenticateAsync(client, server);
            Assert.Equal(sign, server.IsSigningRequested);
            Assert.False(server.IsEncryptionRequested);
            server.VerifySignature("one"u8, client.Sign("one"u8));
            client.VerifySignature("two"u8, server.Sign("two"u8));
        }
    }

    [Theory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Ntlm, true)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Negotiate, true)]
    public async Task RefusesTheSameClients(SecurityPackage package, bool isClientOurs)
    {
        foreach (var credential in new NetworkCredential[] { new("alice", "wrong", "EXAMPLE"), new("bob", Peers.Password) })
        {
            await RefusesAsync(Peers.ClientOptions(package, credential), SecurityError.LogonDenied);
        }

        await RefusesAsync(Peers.ClientOptions(package, binding: [1, 2, 3]), SecurityError.BadChannelBinding);
        await RefusesAsync(Peers.ClientOptions(package), SecurityError.BadChannelBinding);

        async Task RefusesAsync(ClientSecurityOptions options, SecurityError expected)
        {
            using var client = Client(isClientOurs, options);
            var binding = expected == SecurityError.BadChannelBinding ? Peers.Binding : null;
            using var server = Server(!isClientOurs, Peers.ServerOptions(package, binding, binding is not null));
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => Peers.AuthenticateAsync(client, server));
            Assert.Equal(expected, error.Error);
        }
    }

    [Theory]
    [InlineData("ALICE", "example")]
    [InlineData(@"EXAMPLE\alice", "")]
    [InlineData("alice", "")]
    [InlineData("Élodie", "Société")]
    public async Task NamesMeanTheSame(string user, string domain)
    {
        foreach (var isClientOurs in new[] { false, true })
        {
            var credential = new NetworkCredential(user, Peers.Password, domain);
            using var client = Client(isClientOurs, Peers.ClientOptions(SecurityPackage.Ntlm, credential));
            using var server = Server(!isClientOurs, new ServerSecurityOptions
            {
                Package = SecurityPackage.Ntlm,
                Accounts = [Peers.Account, new NetworkCredential("élodie", Peers.Password, "Société")],
            });
            await Peers.AuthenticateAsync(client, server);
        }
    }

    /// <summary>
    /// The key comes from the capitals of the name, so a login fails when the two have another one for any character.
    /// </summary>
    [Fact]
    public async Task NamesHaveTheSameCapitals()
    {
        // Without the surrogates, and what separates a name from its domain.
        var characters = Enumerable.Range(0x20, 0xD800 - 0x20).Concat(Enumerable.Range(0xE000, 0x2000))
            .Select(static value => (char)value)
            .Where(static value => value is not ('\\' or '@' or '/'));
        foreach (var chunk in characters.Chunk(1024))
        {
            // When it fails, half of the characters fail too, down to the one that does.
            var (name, error) = (chunk, await LogOnAsync(chunk));
            while (error is not null && name.Length > 1)
            {
                var half = name[..(name.Length / 2)];
                (name, error) = await LogOnAsync(half) is { } first
                    ? (half, first)
                    : (name[half.Length..], error);
            }

            Assert.True(error is null, $"U+{(int)name[0]:X4}: {error?.Message}");
        }

        static async Task<Exception?> LogOnAsync(char[] name)
        {
            var credential = new NetworkCredential("a" + new string(name) + "a", Peers.Password, "EXAMPLE");
            using var client = Client(true, Peers.ClientOptions(SecurityPackage.Ntlm, credential));
            using var server = Server(
                false, new ServerSecurityOptions { Package = SecurityPackage.Ntlm, Accounts = [credential] });
            return await Record.ExceptionAsync(() => Peers.AuthenticateAsync(client, server));
        }
    }

    [Fact]
    public async Task AnNtHashIsAPasswordForBoth()
    {
        var hash = "$NTLM$:" + Convert.ToHexString(NtlmComputations.NtHash(Peers.Password));
        foreach (var isClientOurs in new[] { false, true })
        {
            var credential = new NetworkCredential("alice", hash, "EXAMPLE");
            using var client = Client(isClientOurs, Peers.ClientOptions(SecurityPackage.Ntlm, credential));
            using var server = Server(!isClientOurs, Peers.ServerOptions(SecurityPackage.Ntlm));
            await Peers.AuthenticateAsync(client, server);
        }
    }

    /// <summary>Both messages of a client, byte for byte, when it makes the same random choices.</summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task AClientSendsTheSameBytes(bool sign, bool encrypt)
    {
        var options = new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = Peers.Account,
            TargetName = Peers.TargetName,
            ChannelBinding = Peers.Binding,
            Workstation = await ComputerNameAsync(),
            Sign = sign,
            Encrypt = encrypt,
        };
        using var native = SspiSecurityContextFactory.Instance.CreateClient(options);
        using var server = Peers.Server(SecurityPackage.Ntlm);
        var negotiate = (await native.StepAsync(default)).Token;
        var challenge = (await server.StepAsync(negotiate)).Token;
        var authenticate = (await native.StepAsync(challenge)).Token;
        _ = await server.StepAsync(authenticate);

        var random = new Queue<byte[]>(
            [AuthenticateMessage.Decode(authenticate).NtResponse.Slice(32, 8).ToArray(), server.GetSessionKey()]);
        using var ours = new NtlmClient(options, AccountName.Of(Peers.Account))
        {
            FillRandom = bytes => random.Dequeue().CopyTo(bytes, 0),
        };
        Assert.Equal(Convert.ToHexString(negotiate.Span), Convert.ToHexString(ours.Step(default).Token.Span));
        Assert.Equal(Convert.ToHexString(authenticate.Span), Convert.ToHexString(ours.Step(challenge).Token.Span));
    }

    [Fact]
    public async Task AServerSendsTheSameBytes()
    {
        var options = new ServerSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Accounts = [Peers.Account],
            NetBiosDomainName = "SHORT",
            NetBiosComputerName = "BOX",
            DnsDomainName = "long.example.com",
            DnsComputerName = "box.long.example.com",
        };
        using var client = Peers.Client(SecurityPackage.Ntlm);
        using var native = SspiSecurityContextFactory.Instance.CreateServer(options);
        var negotiate = (await client.StepAsync(default)).Token;
        var expected = (await native.StepAsync(negotiate)).Token;
        var challenge = ChallengeMessage.Decode(expected);
        var time = BitConverter.ToInt64(TargetInfo.Find(TargetInfo.Read(challenge.TargetInfo), AvId.Timestamp)!.Value.Span);
        using var ours = new NtlmServer(options)
        {
            Clock = new FixedClock(DateTimeOffset.FromFileTime(time)),
            FillRandom = bytes => challenge.ServerChallenge.CopyTo(bytes),
        };
        Assert.Equal(Convert.ToHexString(expected.Span), Convert.ToHexString(ours.Step(negotiate).Token.Span));
    }

    /// <summary>The framing of SPNEGO, whose tokens differ only in what NTLM puts there.</summary>
    [Fact]
    public async Task SpnegoTokensHaveTheSameShape()
    {
        var shapes = new List<string>();
        var workstation = await ComputerNameAsync();
        foreach (var (isClientOurs, isServerOurs) in new[] { (false, false), (true, true) })
        {
            using var client = Client(isClientOurs, new ClientSecurityOptions
            {
                Package = SecurityPackage.Negotiate,
                Credential = Peers.Account,
                TargetName = Peers.TargetName,
                Workstation = workstation,
            });
            using var server = Server(isServerOurs, new ServerSecurityOptions
            {
                Package = SecurityPackage.Negotiate,
                Accounts = [Peers.Account],
                NetBiosDomainName = "SHORT",
                NetBiosComputerName = "BOX",
                DnsDomainName = "long.example.com",
                DnsComputerName = "box.long.example.com",
            });
            var shape = string.Empty;
            ReadOnlyMemory<byte> token = default;
            while (!client.IsComplete)
            {
                token = (await client.StepAsync(token)).Token;
                shape += Shape(token);
                if (!server.IsComplete)
                {
                    token = (await server.StepAsync(token)).Token;
                    shape += Shape(token);
                }
            }

            shapes.Add(shape);
        }

        Assert.Equal(shapes[0], shapes[1]);

        static string Shape(ReadOnlyMemory<byte> token)
        {
            var start = token.Span.IndexOf("NTLMSSP"u8);
            return $"{token.Length}:{Convert.ToHexString(token.Span[..(start < 0 ? Math.Min(token.Length, 9) : start)])} ";
        }
    }

    /// <summary>
    /// The name that sspi-rs has in NEGOTIATE whatever the options say, which is that of this computer. The port sends
    /// only what the options have.
    /// </summary>
    private static async Task<string> ComputerNameAsync()
    {
        using var native = SspiSecurityContextFactory.Instance.CreateClient(Peers.ClientOptions(SecurityPackage.Ntlm));
        return Encoding.ASCII.GetString((await native.StepAsync(default)).Token.Span[40..]);
    }

    private static ISecurityContext Client(bool ours, ClientSecurityOptions options) =>
        Factory(ours).CreateClient(options);

    private static ISecurityContext Server(bool ours, ServerSecurityOptions options) =>
        Factory(ours).CreateServer(options);

    private static ISecurityContextFactory Factory(bool ours) =>
        ours ? IronSspiSecurityContextFactory.Instance : SspiSecurityContextFactory.Instance;
}
