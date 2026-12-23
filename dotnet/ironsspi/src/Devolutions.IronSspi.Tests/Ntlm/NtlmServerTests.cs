using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Ntlm;

/// <summary>What a server makes of the AUTHENTICATE of clients that are not like ours.</summary>
public sealed class NtlmServerTests
{
    private const NtlmFlags Flags = NtlmFlags.Unicode | NtlmFlags.Ntlm | NtlmFlags.ExtendedSessionSecurity | NtlmFlags.Version;

    /// <summary>MS-NLMP 4.2.4 has no MIC: only the proof ties such an exchange to the password.</summary>
    [Fact]
    public void AcceptsTheProofOfTheSpecificationWithoutAMic()
    {
        // The time of the client is not that of the challenge, which is not an error.
        var response = NtResponse.Encode(
            NtlmComputationsTests.SpecResponseKey,
            NtlmComputationsTests.SpecServerChallenge,
            NtlmComputationsTests.SpecClientChallenge,
            0,
            NtlmComputationsTests.SpecTargetInfo);
        using var server = Server(Account("Password"));
        Assert.True(server.Step(Authenticate(response)).IsComplete);
        Assert.Equal(@"Domain\User", server.ClientName);
        Assert.False(server.IsChannelBound);

        // Without a key of the client's choice, it is the one of the exchange.
        Assert.Equal("8DE40CCADBC14A82F15CB0AD0DE95CA3", Convert.ToHexString(server.GetSessionKey()));
    }

    [Fact]
    public void RefusesAWrongProofWithoutAMic()
    {
        var response = NtResponse.Encode(
            NtlmComputationsTests.SpecResponseKey,
            NtlmComputationsTests.SpecServerChallenge,
            NtlmComputationsTests.SpecClientChallenge,
            0,
            NtlmComputationsTests.SpecTargetInfo);
        Refuses(response, "WrongPassword");
        Refuses([.. new byte[16], .. response[16..]], "Password");

        // The proof, the time, the client's challenge and the target information.
        foreach (var at in new[] { 0, 15, 24, 32, 48 })
        {
            var altered = response.ToArray();
            altered[at] ^= 1;
            Refuses(altered, "Password");
        }

        static void Refuses(byte[] response, string password)
        {
            using var server = Server(Account(password));
            var error = Assert.Throws<SecurityContextException>(() => server.Step(Authenticate(response)));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
            Assert.Throws<InvalidOperationException>(() => server.GetSessionKey());
        }
    }

    [Fact]
    public void RefusesAnAnonymousClient()
    {
        // Its response is empty (MS-NLMP 3.2.5.1.2), or one that anybody can make.
        using (var server = Server(Account("Password")))
        {
            Assert.Throws<WireFormatException>(() => server.Step(Authenticate([], user: string.Empty, domain: string.Empty)));
        }

        var key = NtlmComputations.ResponseKey(NtlmComputations.NtHash(string.Empty), string.Empty, string.Empty);
        var response = NtResponse.Encode(key, NtlmComputationsTests.SpecServerChallenge, new byte[8], 0, new byte[4]);
        using (var server = Server(new NetworkCredential(string.Empty, string.Empty)))
        {
            var error = Assert.Throws<SecurityContextException>(
                () => server.Step(Authenticate(response, user: string.Empty, domain: string.Empty)));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
        }
    }

    /// <summary>
    /// The MIC is checked when the client's response, which the proof covers, announces it (MS-NLMP 3.2.5.1.2). The
    /// flags of the message itself do not count: whoever alters them could take the MIC away.
    /// </summary>
    [Theory]
    [InlineData(nameof(NtlmFlags.TargetInfo))]
    [InlineData(nameof(NtlmFlags.AlwaysSign))]
    [InlineData(nameof(NtlmFlags.Seal))]
    [InlineData(nameof(NtlmFlags.Version))]
    public void RefusesAlteredFlags(string altered)
    {
        var (server, message) = FromOurClient();
        using (server)
        {
            var flags = BitConverter.ToUInt32(message, 60);
            BitConverter.TryWriteBytes(message.AsSpan(60), flags ^ (uint)Enum.Parse<NtlmFlags>(altered));
            var error = Assert.Throws<SecurityContextException>(() => server.Step(message));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
        }
    }

    /// <summary>The other bits of MsvAvFlags (MS-NLMP 2.2.2.1) do not hide the one of the MIC.</summary>
    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(6)]
    public void WantsTheMicThatIsAnnounced(byte flags)
    {
        var response = NtResponse.Encode(
            NtlmComputationsTests.SpecResponseKey,
            NtlmComputationsTests.SpecServerChallenge,
            NtlmComputationsTests.SpecClientChallenge,
            0,
            [6, 0, 4, 0, flags, 0, 0, 0, 0, 0, 0, 0]);
        using var server = Server(Account("Password"));
        var error = Assert.Throws<SecurityContextException>(() => server.Step(Authenticate(response)));
        Assert.Equal(SecurityError.LogonDenied, error.Error);
    }

    [Fact]
    public void RefusesARepeatedPair()
    {
        var (server, message) = FromOurClient();
        using (server)
        {
            // The four names of the server, all empty: the first one becomes the second.
            var names = message.AsSpan().IndexOf((byte[])[2, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0]);
            message[names] = 1;
            Assert.Throws<WireFormatException>(() => server.Step(message));
        }
    }

    /// <summary>What MS-NLMP 2.2.2.1 has clients send when they have no binding is the same as nothing.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ABindingOfZerosIsNone(bool required)
    {
        var response = NtResponse.Encode(
            NtlmComputationsTests.SpecResponseKey,
            NtlmComputationsTests.SpecServerChallenge,
            NtlmComputationsTests.SpecClientChallenge,
            0,
            [10, 0, 16, 0, .. new byte[16], 0, 0, 0, 0]);
        using var server = Server(Account("Password"), Peers.Binding, required);
        if (required)
        {
            var error = Assert.Throws<SecurityContextException>(() => server.Step(Authenticate(response)));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
            return;
        }

        Assert.True(server.Step(Authenticate(response)).IsComplete);
        Assert.False(server.IsChannelBound);
    }

    /// <summary>A server whose challenge was sent, and the answer of our client.</summary>
    private static (NtlmServer Server, byte[] Message) FromOurClient()
    {
        using var client = NtlmMessageTests.Client();
        var server = new NtlmServer(new ServerSecurityOptions { Accounts = [Account("Password")] });
        var challenge = server.Step(client.Step(default).Token);
        return (server, client.Step(challenge.Token).Token.ToArray());
    }

    /// <summary>A server that has sent the challenge of the specification.</summary>
    private static NtlmServer Server(NetworkCredential account, byte[]? binding = null, bool required = false)
    {
        var options = new ServerSecurityOptions
        {
            Accounts = [account],
            ChannelBinding = binding,
            RequireChannelBinding = required,
        };
        var server = new NtlmServer(options)
        {
            FillRandom = static bytes => NtlmComputationsTests.SpecServerChallenge.CopyTo(bytes, 0),
        };
        _ = server.Step(NtlmVectors.LocalNegotiate);
        return server;
    }

    private static NetworkCredential Account(string password) => new("User", password, "Domain");

    private static byte[] Authenticate(byte[] response, string user = "User", string domain = "Domain") =>
        new AuthenticateMessage { Flags = Flags, User = user, Domain = domain, NtResponse = response }.Encode();
}
