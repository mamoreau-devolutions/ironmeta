using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Ntlm;

/// <summary>The three messages alone, and what each side makes of real ones.</summary>
public sealed class NtlmMessageTests
{
    private const int FlagsOffset = 60;
    private static readonly byte[] s_random = Convert.FromHexString("000102030405060708090A0B0C0D0E0F");

    [Fact]
    public void AClientWritesNegotiate()
    {
        using var client = Client();
        var step = client.Step(default);
        Assert.False(step.IsComplete);

        // The message of sspi-rs, but for the version of Windows that it names.
        var expected = NtlmVectors.LocalNegotiate;
        NtlmMessage.DefaultVersion.CopyTo(expected.AsSpan(32));
        Assert.Equal(expected, step.Token.ToArray());
    }

    [Fact]
    public void ReadsNegotiate()
    {
        Assert.Equal(0xE20882B7, (uint)NegotiateMessage.Decode(NtlmVectors.LocalNegotiate));
        Assert.Equal(0xE0088297, (uint)NegotiateMessage.Decode(NtlmVectors.BareNegotiate));
        foreach (var (at, value) in new (int, byte)[] { (1, 0x55), (8, 2), (12, 0) })
        {
            var message = NtlmVectors.LocalNegotiate;
            message[at] = value;
            Assert.Throws<WireFormatException>(() => NegotiateMessage.Decode(message));
        }
    }

    [Fact]
    public void AServerWritesChallenge()
    {
        var now = new DateTimeOffset(2026, 12, 23, 1, 2, 3, TimeSpan.Zero);
        using var server = new NtlmServer(new ServerSecurityOptions { Accounts = [], NetBiosDomainName = "D" })
        {
            Clock = new FixedClock(now),
            FillRandom = static bytes => s_random.AsSpan(0, bytes.Length).CopyTo(bytes),
        };
        var step = server.Step(NtlmVectors.LocalNegotiate);
        Assert.False(step.IsComplete);
        var info = TargetInfo.ForChallenge(new NtlmServerNames("D"), now.ToFileTime());
        Assert.Equal(
            "4E544C4D5353500002000000" + "0000000038000000" + "B78288E2" + "0001020304050607" + "0000000000000000"
            + $"{info.Length:X2}00{info.Length:X2}0038000000" + "0A0063450000000F" + Convert.ToHexString(info),
            Convert.ToHexString(step.Token.Span));
    }

    [Fact]
    public void ReadsChallenge()
    {
        var challenge = ChallengeMessage.Decode(NtlmVectors.LocalChallenge);
        Assert.Equal(0xE28882B7, (uint)challenge.Flags);
        Assert.Equal("266ECD75AA41E76F", Convert.ToHexString(challenge.ServerChallenge.Span));
        Assert.Equal(NtlmVectors.LocalTargetInfo, challenge.TargetInfo.ToArray());
        foreach (var (at, value) in new (int, byte)[] { (1, 0x55), (8, 3) })
        {
            var message = NtlmVectors.LocalChallenge;
            message[at] = value;
            Assert.Throws<WireFormatException>(() => ChallengeMessage.Decode(message));
        }
    }

    [Fact]
    public void AClientAnswersAServerThatTellsNothing()
    {
        // No target information, so no time either: the client's own counts.
        var now = new DateTimeOffset(2026, 12, 23, 1, 2, 3, TimeSpan.Zero);
        using var client = Client(clock: new FixedClock(now));
        _ = client.Step(default);
        var step = client.Step(NtlmVectors.BareChallenge);
        Assert.True(step.IsComplete);
        var message = AuthenticateMessage.Decode(step.Token);
        Assert.Equal(now.ToFileTime(), BitConverter.ToInt64(message.NtResponse.Span[24..]));
    }

    [Fact]
    public void AClientWritesAuthenticate()
    {
        using var client = Client();
        _ = client.Step(default);
        var token = client.Step(NtlmVectors.LocalChallenge).Token;
        var message = token.ToArray();

        // The fields point at the domain, then the user, after the MIC.
        Assert.Equal("4E544C4D5353500003000000", Convert.ToHexString(message.AsSpan(0, 12)));
        Assert.Equal("0C000C0058000000", Convert.ToHexString(message.AsSpan(28, 8)));
        Assert.Equal("0800080064000000", Convert.ToHexString(message.AsSpan(36, 8)));
        Assert.Equal("DomainUser", Encoding.Unicode.GetString(message.AsSpan(88, 20)));

        var decoded = AuthenticateMessage.Decode(token);
        Assert.Equal(("Domain", "User", 72), (decoded.Domain, decoded.User, decoded.MicOffset));
        Assert.Equal(24, decoded.LmResponse.Length);
        var response = NtResponse.Decode(decoded.NtResponse);
        Assert.True(response.IsValid(NtlmComputationsTests.SpecResponseKey, Convert.FromHexString("266ECD75AA41E76F")));

        // The time is the server's.
        Assert.Equal(0x01CB_B06C_1A9B_8DA9, BitConverter.ToInt64(decoded.NtResponse.Span[24..]));
    }

    /// <summary>MS-NLMP 2.2.1.3 and 2.2.2.5: the name has its field, and a flag tells that it is there.</summary>
    [Theory]
    [InlineData(null)]
    [InlineData("PC1")]
    public void AClientNamesItsWorkstationWhenItHasOne(string? workstation)
    {
        using var client = Client(workstation);
        var negotiate = client.Step(default).Token.ToArray();
        var message = client.Step(NtlmVectors.LocalChallenge).Token.ToArray();
        var length = BitConverter.ToUInt16(message, 44);
        var name = Encoding.Unicode.GetString(message, BitConverter.ToInt32(message, 48), length);
        Assert.Equal(workstation ?? string.Empty, name);
        Assert.Equal(workstation is not null, (BitConverter.ToUInt32(message, FlagsOffset) & 0x2000) != 0);

        // In NEGOTIATE it is in ASCII.
        Assert.Equal(workstation is not null, (BitConverter.ToUInt32(negotiate, 12) & 0x2000) != 0);
        Assert.Equal(workstation ?? string.Empty, Encoding.ASCII.GetString(negotiate.AsSpan(40)));
    }

    [Fact]
    public void ReadsAuthenticate()
    {
        var local = AuthenticateMessage.Decode(NtlmVectors.LocalAuthenticate);
        Assert.Equal((string.Empty, "a"), (local.Domain, local.User));
        Assert.Equal("C21DCE10C5D195013FB18C26709F508B", Convert.ToHexString(local.EncryptedSessionKey.Span));
        Assert.Equal(
            "EC30BA0F97BABD1EA621165E9251FCE7", Convert.ToHexString(NtlmVectors.LocalAuthenticate.AsSpan(local.MicOffset, 16)));
        var flags = TargetInfo.Find(NtResponse.Decode(local.NtResponse).Pairs, AvId.Flags)!.Value;
        Assert.Equal(TargetInfo.HasMic, BitConverter.ToUInt32(flags.Span));

        var domain = AuthenticateMessage.Decode(NtlmVectors.DomainAuthenticate);
        Assert.Equal(("AWAKECODING", "Administrator"), (domain.Domain, domain.User));
        Assert.Equal(
            "122800A0B22947121E8E54F829DB521E", Convert.ToHexString(NtlmVectors.DomainAuthenticate.AsSpan(domain.MicOffset, 16)));
        Assert.Equal(NtlmVectors.DomainTargetInfo, domain.NtResponse[44..].ToArray());

        // Without a version, the MIC would be where it is. The names are not looked into.
        var bare = AuthenticateMessage.Decode(NtlmVectors.BareAuthenticate);
        Assert.Equal(64, bare.MicOffset);
        Assert.Equal(3, bare.Domain.Length);
    }

    [Fact]
    public void RefusesMalformedAuthenticate()
    {
        // The signature, the type, a session key of 15 bytes, one without the flag for it, and names that are not in
        // Unicode.
        foreach (var (at, value) in new (int, byte)[] { (3, 0), (8, 2), (52, 15), (FlagsOffset + 3, 0xA0), (FlagsOffset, 0x34) })
        {
            var message = NtlmVectors.DomainAuthenticate;
            message[at] = value;
            Assert.Throws<WireFormatException>(() => AuthenticateMessage.Decode(message));
        }
    }

    [Fact]
    public void RefusesFieldsOutsideOfTheMessage()
    {
        // The offsets of all six fields, with values that a careless addition would let through.
        for (var field = 0; field < 6; field++)
        {
            foreach (var offset in new[] { 570u, 569u, 0x7FFF_FFFFu, 0x8000_0000u, uint.MaxValue })
            {
                var message = NtlmVectors.DomainAuthenticate;
                BitConverter.TryWriteBytes(message.AsSpan(16 + (8 * field)), offset);
                if (field == 4)
                {
                    // The workstation, which nothing reads.
                    _ = AuthenticateMessage.Decode(message);
                    continue;
                }

                Assert.Throws<WireFormatException>(() => AuthenticateMessage.Decode(message));
            }
        }
    }

    [Fact]
    public void RefusesMessagesThatAreCutOff()
    {
        for (var length = 0; length < 40; length++)
        {
            Assert.Throws<WireFormatException>(() => NegotiateMessage.Decode(NtlmVectors.LocalNegotiate.AsSpan(0, length)));
        }

        for (var length = 0; length < NtlmVectors.LocalChallenge.Length; length++)
        {
            Assert.Throws<WireFormatException>(() => ChallengeMessage.Decode(NtlmVectors.LocalChallenge.AsMemory(0, length)));
        }

        // Without a name or target information, whose places would be the first thing to be wrong.
        for (var length = 0; length < 48; length++)
        {
            var message = NtlmVectors.BareChallenge;
            message[12] = 0;
            Assert.Throws<WireFormatException>(() => ChallengeMessage.Decode(message.AsMemory(0, length)));
        }

        for (var length = 0; length < NtlmVectors.DomainAuthenticate.Length; length++)
        {
            Assert.Throws<WireFormatException>(
                () => AuthenticateMessage.Decode(NtlmVectors.DomainAuthenticate.AsMemory(0, length)));
        }
    }

    internal static NtlmClient Client(string? workstation = null, TimeProvider? clock = null)
    {
        var options = new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = new NetworkCredential("User", "Password", "Domain"),
            TargetName = string.Empty,
            Workstation = workstation,
        };
        return new NtlmClient(options, new AccountName("User", "Domain")) { Clock = clock ?? TimeProvider.System };
    }
}
