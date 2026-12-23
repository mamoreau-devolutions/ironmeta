using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Ntlm;

public sealed class NtlmProtectionTests
{
    private const uint Sequence = 1_234_567_890;
    private static readonly byte[] s_sessionKey = [.. Enumerable.Repeat((byte)0x55, 16)];
    private static readonly byte[] s_list = "mech types"u8.ToArray();

    private static byte[] SealingKey => Convert.FromHexString("A4F1BAA67CDC1A1220C02B3DC061A773");

    private static byte[] SigningKey => Convert.FromHexString("20C02B3DC061A773A4F1BAA67CDC1A12");

    /// <summary>MS-NLMP 4.2.4.4, with the session key of 4.2.1.</summary>
    [Fact]
    public void HasTheVectorOfTheSpecification()
    {
        using var client = new NtlmProtection(s_sessionKey, NtlmFlags.KeyExchange, isClient: true);
        var data = Utf16.GetBytes("Plaintext");
        var signature = client.Seal([], data, []);
        Assert.Equal("54E50165BF1936DC996020C1811B0F06FB5F", Convert.ToHexString(data));
        Assert.Equal("010000007FB38EC5C55D497600000000", Convert.ToHexString(signature));
    }

    /// <summary>The vectors of sspi-rs. The checksum is encrypted only when the client chose the session key.</summary>
    [Theory]
    [InlineData(true, "0100000058274D351F2D3CFDD2029649")]
    [InlineData(false, "01000000469443D410A4A9A7D2029649")]
    public void EncryptsAndSigns(bool encryptsChecksum, string expected)
    {
        using var direction = new NtlmProtection.Direction(SigningKey, SealingKey, encryptsChecksum);
        var data = "Hello, World!!!"u8.ToArray();
        var digest = new byte[16];
        direction.ComputeDigest(Sequence, [], data, [], digest);
        direction.Cipher.Process(data);
        Assert.Equal("202EDDD9565EC45942DB94FD6BF311", Convert.ToHexString(data));
        Assert.Equal(expected, Convert.ToHexString(direction.MakeSignature(Sequence, digest)));
    }

    [Fact]
    public void TheListOfMechanismsLeavesTheStreamsAsTheyWere()
    {
        var (client, server) = Pair();
        using (client)
        using (server)
        {
            // CredSSP does so: the server's signature comes, then messages, before the client looks at that signature.
            Check(client, server);
            Check(server, client);
            var signature = server.SignMechanismList(s_list);
            Check(client, server);
            var data = "server pubKeyAuth"u8.ToArray();
            var token = server.Seal([], data, []);
            client.VerifyMechanismList(s_list, signature);
            client.Unseal([], data, [], token);
            Assert.Equal("server pubKeyAuth"u8.ToArray(), data);

            server.VerifyMechanismList(s_list, client.SignMechanismList(s_list));
            Check(client, server);
            Check(server, client);
        }
    }

    [Fact]
    public void RefusesAnotherListOfMechanisms()
    {
        var (client, server) = Pair();
        using (client)
        using (server)
        {
            var signature = client.SignMechanismList(s_list);
            var error = Assert.Throws<SecurityContextException>(() => server.VerifyMechanismList("other"u8, signature));
            Assert.Equal(SecurityError.MessageAltered, error.Error);
        }
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(12)]
    public void RefusesAnAlteredSignature(int at)
    {
        var (client, server) = Pair();
        using (client)
        using (server)
        {
            var signature = client.Sign("data"u8);
            signature[at] ^= 2;
            var error = Assert.Throws<SecurityContextException>(() => server.VerifySignature("data"u8, signature));
            Assert.Equal(SecurityError.MessageAltered, error.Error);
        }
    }

    private static (NtlmProtection Client, NtlmProtection Server) Pair() => (
        new NtlmProtection(s_sessionKey, NtlmFlags.KeyExchange, isClient: true),
        new NtlmProtection(s_sessionKey, NtlmFlags.KeyExchange, isClient: false));

    private static void Check(NtlmProtection sender, NtlmProtection receiver)
    {
        var data = "client pubKeyAuth"u8.ToArray();
        var token = sender.Seal([], data, []);
        Assert.NotEqual("client pubKeyAuth"u8.ToArray(), data);
        receiver.Unseal([], data, [], token);
        Assert.Equal("client pubKeyAuth"u8.ToArray(), data);
    }
}
