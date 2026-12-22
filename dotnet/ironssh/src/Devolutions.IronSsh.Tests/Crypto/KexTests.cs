using System.Numerics;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using Xunit;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests.Crypto;

public class KexTests
{
    private const string Shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";

    private static readonly KexTranscript Transcript = new(
        [.. "SSH-2.0-client"u8], [.. "SSH-2.0-server"u8], [20, 1, 2, 3], [20, 4, 5, 6]);

    private static readonly SshAlgorithms Legacy = SshAlgorithms.Default.WithLegacy();

    public static TheoryData<string> Methods => new(
        Legacy.KexMethods.Select(method => method.Name).Where(name => !name.Contains("group-exchange")));

    [Theory]
    [MemberData(nameof(Methods))]
    public void BothSidesAgree(string name)
    {
        var method = Legacy.FindKexMethod(name)!;
        using var hostKey = UserKey.Generate();
        var algorithm = hostKey.KeyType.Name;
        for (var i = 0; i < (name.Contains("group1") ? 3 : 20); i++)
        {
            using var client = method.CreateClient();
            var init = new KexEcdhInit(client.PublicKey);
            var (reply, server) = method.Respond(Transcript, init, hostKey.PublicKeyBlob, Sign);
            var (key, output) = client.Finish(Transcript, reply, algorithm);
            Assert.Equal(server.ExchangeHash, output.ExchangeHash);
            Assert.Equal(server.Secret.Encoded.ToArray(), output.Secret.Encoded.ToArray());
            Assert.Equal(hostKey.PublicKeyBlob, key.Blob);

            if (i > 0)
            {
                continue;
            }

            // The server signs what was said.
            var other = Transcript with { ServerKexInit = [20] };
            Fails(SshCryptoError.BadSignature, () => client.Finish(other, reply, algorithm));

            // A shorter number is one too: see FiniteFieldGroups.
            if (name.StartsWith("diffie-hellman", StringComparison.Ordinal))
            {
                continue;
            }

            // Public values of any other length, and altered ones.
            foreach (var length in Lengths(client.PublicKey))
            {
                Fails(SshCryptoError.InvalidPublicKey, () => method.Respond(
                    Transcript, new KexEcdhInit(client.PublicKey[..length]), hostKey.PublicKeyBlob, Sign));
            }

            foreach (var length in Lengths(reply.ServerPublicKey))
            {
                Fails(SshCryptoError.InvalidPublicKey, () => client.Finish(
                    Transcript, reply with { ServerPublicKey = reply.ServerPublicKey[..length] }, algorithm));
            }

            Fails(SshCryptoError.InvalidPublicKey, () => method.Respond(
                Transcript, new KexEcdhInit([.. client.PublicKey, 0]), hostKey.PublicKeyBlob, Sign));
            Fails(SshCryptoError.InvalidPublicKey, () => client.Finish(
                Transcript, reply with { ServerPublicKey = [.. reply.ServerPublicKey, 0] }, algorithm));
            for (var at = 0; at < reply.ServerPublicKey.Length; at += 13)
            {
                var altered = (byte[])reply.ServerPublicKey.Clone();
                altered[at] ^= 1;
                Assert.Throws<SshCryptoException>(() => client.Finish(
                    Transcript, reply with { ServerPublicKey = altered }, algorithm));
            }
        }

        static IEnumerable<int> Lengths(byte[] value) =>
            new[] { 0, 1, 31, 100, value.Length - 1 }.Where(length => length < value.Length);

        byte[] Sign(byte[] hash) => hostKey.Sign(algorithm, hash);
    }

    [Fact]
    public void PublicValueSizes()
    {
        foreach (var (name, init, reply, secret) in new[]
        {
            ("mlkem768x25519-sha256", 1184 + 32, 1088 + 32, 32),
            ("mlkem768nistp256-sha256", 1184 + 65, 1088 + 65, 32),
            ("mlkem1024nistp384-sha384", 1568 + 97, 1568 + 97, 48),
        })
        {
            if (SshAlgorithms.Default.FindKexMethod(name) is not { } method)
            {
                continue;
            }

            using var client = method.CreateClient();
            var (message, output) = method.Respond(Transcript, new KexEcdhInit(client.PublicKey), [], hash => hash);
            Assert.Equal((init, reply), (client.PublicKey.Length, message.ServerPublicKey.Length));
            Assert.Equal(4 + secret, output.Secret.Encoded.Length);

            // An encapsulation key with a coefficient that is not reduced (FIPS 203 section 7.2).
            var unreduced = (byte[])client.PublicKey.Clone();
            unreduced[0] = 0xff;
            unreduced[1] |= 0x0f;
            Fails(SshCryptoError.InvalidPublicKey, () => method.Respond(
                Transcript, new KexEcdhInit(unreduced), [], hash => hash));
        }
    }

    /// <summary>The primes are safe, and the values outside <c>[2, p - 2]</c> refused.</summary>
    [Theory]
    [InlineData("group1-sha1", 1024)]
    [InlineData("group14-sha256", 2048)]
    [InlineData("group16-sha512", 4096)]
    [InlineData("group18-sha512", 8192)]
    public void FiniteFieldGroups(string name, int bits)
    {
        var method = SshAlgorithms.LegacyKexMethods.Single(method => method.Name == $"diffie-hellman-{name}");
        var group = Answer(bits);
        var prime = new BigInteger(group.Prime.TwosComplement, isBigEndian: true);
        Assert.Equal(bits, prime.GetBitLength());
        Assert.Equal(Mpint.FromInt64(2), group.Generator);
        if (bits <= 4096)
        {
            Assert.True(BigInteger.ModPow(3, prime - 1, prime).IsOne);
            Assert.True(BigInteger.ModPow(3, prime / 2 - 1, prime / 2).IsOne);
        }

        foreach (var value in new[] { 0, 1, -1, -2, prime - 1, prime, prime + 2, prime << 64 })
        {
            Fails(SshCryptoError.InvalidPublicKey, () => method.Respond(
                Transcript, new KexEcdhInit(value.ToByteArray(isBigEndian: true)), [], hash => hash));
        }

        Fails(SshCryptoError.InvalidPublicKey, () => method.Respond(Transcript, new KexEcdhInit([]), [], hash => hash));
        method.Respond(Transcript, new KexEcdhInit([2]), [], hash => hash);
    }

    /// <summary>What a server gives to a client that wants a group of one size.</summary>
    private static KexDhGexGroup Answer(int bits) => KexDhGexGroup.Decode(
        Legacy.FindKexMethod("diffie-hellman-group-exchange-sha1")!.CreateServer().Answer(
            Transcript, new KexDhGexRequest((uint)bits, (uint)bits, (uint)bits).ToArray(), [], hash => hash).Message);

    [Theory]
    [InlineData("diffie-hellman-group-exchange-sha256", 4096)]
    [InlineData("diffie-hellman-group-exchange-sha1", 2048)]
    public void GroupExchange(string name, int bits)
    {
        var method = Legacy.FindKexMethod(name)!;
        using var hostKey = UserKey.Generate();
        var algorithm = hostKey.KeyType.Name;
        using var client = method.CreateClient();
        var server = method.CreateServer();
        Assert.Throws<WireFormatException>(() => client.PublicKey);
        var (group, none) = server.Answer(Transcript, client.GetFirstMessage(), hostKey.PublicKeyBlob, Sign);
        Assert.Null(none);
        Assert.Equal(bits, new BigInteger(KexDhGexGroup.Decode(group).Prime.TwosComplement, isBigEndian: true).GetBitLength());
        var init = client.GetNextMessage(group)!;
        var (reply, expected) = server.Answer(Transcript, init, hostKey.PublicKeyBlob, Sign);
        Assert.Null(client.GetNextMessage(reply));
        var (key, output) = client.Finish(Transcript, reply, algorithm);
        Assert.Equal(expected!.ExchangeHash, output.ExchangeHash);
        Assert.Equal(expected.Secret.Encoded.ToArray(), output.Secret.Encoded.ToArray());
        Assert.Equal(hostKey.PublicKeyBlob, key.Blob);

        // A second group instead of the reply, and a second request.
        Assert.ThrowsAny<WireFormatException>(() => client.Finish(Transcript, group, algorithm));
        Assert.ThrowsAny<WireFormatException>(
            () => server.Answer(Transcript, client.GetFirstMessage(), hostKey.PublicKeyBlob, Sign));

        // The signature covers the group: with another generator, the client computes another hash.
        using var fooled = method.CreateClient();
        var decoded = KexDhGexGroup.Decode(group);
        fooled.GetNextMessage((decoded with { Generator = Mpint.FromInt64(3) }).ToArray());
        Assert.Throws<SshCryptoException>(() => fooled.Finish(Transcript, reply, algorithm));

        byte[] Sign(byte[] hash) => hostKey.Sign(algorithm, hash);
    }

    [Fact]
    public void GroupExchangeRefusesBadGroups()
    {
        var method = Legacy.FindKexMethod("diffie-hellman-group-exchange-sha256")!;
        var good = Answer(2048);
        var prime = new BigInteger(good.Prime.TwosComplement, isBigEndian: true);
        foreach (var (p, g) in new (BigInteger, BigInteger)[]
        {
            (0, 2), (23, 5), (-prime, 2), (prime - 1, 2), (prime, 0), (prime, 1), (prime, -2), (prime, prime - 1), (prime, prime),
            (new BigInteger(Answer(1024).Prime.TwosComplement, isBigEndian: true), 2),
            (new BigInteger(Answer(8192).Prime.TwosComplement, isBigEndian: true), 2),
        })
        {
            using var client = method.CreateClient();
            var message = new KexDhGexGroup(ToMpint(p), ToMpint(g)).ToArray();
            Fails(SshCryptoError.InvalidPublicKey, () => client.GetNextMessage(message));
        }

        // The sizes a client may ask for.
        Assert.Throws<WireFormatException>(() => Request(4096, 2048, 8192));
        Assert.Throws<WireFormatException>(() => Request(1024, 8192, 4096));
        Fails(SshCryptoError.Unsupported, () => Request(1024, 1024, 1024));
        Fails(SshCryptoError.Unsupported, () => Request(2049, 3000, 4095));
        Fails(SshCryptoError.Unsupported, () => Request(uint.MaxValue, uint.MaxValue, uint.MaxValue));
        Assert.Equal(good.Prime, Request(0, 0, uint.MaxValue).Prime);
        Assert.Equal(good.Prime, Request(1024, 3072, 3072).Prime);
        Assert.Equal(Answer(8192).Prime, Request(1024, uint.MaxValue, uint.MaxValue).Prime);

        KexDhGexGroup Request(uint min, uint preferred, uint max) => KexDhGexGroup.Decode(method.CreateServer().Answer(
            Transcript, new KexDhGexRequest(min, preferred, max).ToArray(), [], hash => hash).Message);

        static Mpint ToMpint(BigInteger value) => Mpint.FromTwosComplement(value.ToByteArray(isBigEndian: true));
    }

    [Fact]
    public void DefaultsPreferPostQuantum()
    {
        var methods = SshAlgorithms.Default.KexMethods;
        Assert.Contains(methods, method => method.Name == "ecdh-sha2-nistp256");
        Assert.DoesNotContain(methods, method => method.Name.StartsWith("diffie-hellman", StringComparison.Ordinal));
        Assert.Equal(methods.OrderByDescending(method => method.IsPostQuantum), methods);
        Assert.Equal(MLKem.IsSupported, methods[0].IsPostQuantum);
        Assert.True(MLKem.IsSupported || !OperatingSystem.IsWindowsVersionAtLeast(10, 0, 26100));
    }

    [Fact]
    public void X25519RefusesLowOrderPoints()
    {
        if (!KeyAgreement.SystemX25519.IsSupported)
        {
            return;
        }

        using var key = KeyAgreement.SystemX25519.Generate();
        foreach (var point in new[]
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        })
        {
            Fails(SshCryptoError.InvalidPublicKey, () => key.DeriveSecret(Hex.Bytes(point)));
        }
    }

    /// <summary>The vectors of the Rust tests, computed with Python's <c>hashlib</c>.</summary>
    [Fact]
    public void ExchangeHashVector()
    {
        using var secret = SharedSecret.FromUnsigned(Hex.Bytes(Shared));
        var hash = Transcript.ExchangeHash(
            HashAlgorithmName.SHA256,
            [0xaa, 0xaa, 0xaa],
            Hex.Bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            Hex.Bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
            secret);
        Assert.Equal(Hex.Bytes("4daf0dbaf49da31cfd11aae8e8daa755d2186247395884f5752145b76dfd762c"), hash);
    }

    [Fact]
    public void KeyDerivationVectors()
    {
        const string longest =
            "dfa4867e6ab9f46023fe2e578a83948da9652e246cd76ad4333d0b7de00c7218" +
            "c33705ab410652651f800e3c82c71de85d9f0874d3261639a77d5aaad9b3b3c6" +
            "34094723998ad4e39cdac261b029e760";
        using var output = new KexOutput(
            SharedSecret.FromUnsigned(Hex.Bytes(Shared)),
            [.. Enumerable.Range(0, 32).Select(i => (byte)i)],
            HashAlgorithmName.SHA256);
        byte[] sessionId = [.. Enumerable.Range(100, 32).Select(i => (byte)i)];
        Assert.Equal(Hex.Bytes("aa40a9c7f1878b9e29ecd3c9"), SessionKeys.DeriveKey(output, 'A', sessionId, 12));
        for (var length = 0; length <= 80; length++)
        {
            Assert.Equal(Hex.Bytes(longest)[..length], SessionKeys.DeriveKey(output, 'C', sessionId, length));
        }

        using var toServer = SessionKeys.ClientToServer(output, sessionId, new PacketKeySizes(12, 80, 32));
        using var toClient = SessionKeys.ServerToClient(output, sessionId, new PacketKeySizes(12, 80, 32));
        Assert.Equal(Hex.Bytes(longest), toServer.EncryptionKey);
        Assert.Equal(Hex.Bytes("aa40a9c7f1878b9e29ecd3c9"), toServer.Iv);
        Assert.Equal(SessionKeys.DeriveKey(output, 'E', sessionId, 32), toServer.IntegrityKey);
        Assert.Equal(SessionKeys.DeriveKey(output, 'B', sessionId, 12), toClient.Iv);
        Assert.Equal(SessionKeys.DeriveKey(output, 'D', sessionId, 80), toClient.EncryptionKey);
        Assert.Equal(SessionKeys.DeriveKey(output, 'F', sessionId, 32), toClient.IntegrityKey);
    }

    [Fact]
    public void SharedSecretEncoding()
    {
        Assert.Equal([0, 0, 0, 3, 0, 0x80, 1], SharedSecret.FromUnsigned([0x80, 1]).Encoded.ToArray());
        Assert.Equal([0, 0, 0, 1, 0x12], SharedSecret.FromUnsigned([0, 0, 0x12]).Encoded.ToArray());
        Assert.Equal([0, 0, 0, 0], SharedSecret.FromUnsigned([0, 0]).Encoded.ToArray());
        Assert.Equal([0, 0, 0, 2, 0, 0x80], SharedSecret.FromString([0, 0x80]).Encoded.ToArray());
        var secret = SharedSecret.FromString([1, 2]);
        secret.Dispose();
        Assert.Equal(new byte[6], secret.Encoded.ToArray());
        using var output = new KexOutput(SharedSecret.FromString([171]), [1], HashAlgorithmName.SHA256);
        Assert.DoesNotContain("171", output.ToString());
    }
}
