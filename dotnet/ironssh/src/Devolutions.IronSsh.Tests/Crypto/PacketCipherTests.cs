using System.Buffers.Binary;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using Xunit;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests.Crypto;

public class PacketCipherTests
{
    private static readonly SshAlgorithms Every = SshAlgorithms.Default.WithLegacy();

    public static TheoryData<string, string?> Algorithms
    {
        get
        {
            var data = new TheoryData<string, string?>();
            foreach (var cipher in Every.Ciphers)
            {
                foreach (var mac in cipher.IsAead ? (MacAlgorithm?[])[null] : [.. Every.Macs])
                {
                    data.Add(cipher.Name, mac?.Name);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void RoundTrip(string cipher, string? mac)
    {
        using var sealer = Create(cipher, mac, 7);
        using var opener = Create(cipher, mac, 7);
        for (uint number = 3; number < 40; number++)
        {
            var plain = Plain(sealer.Framing, (int)(number * number * 9));
            var packet = (byte[])plain.Clone();
            sealer.Seal(number, packet);
            var bodyLength = plain.Length - sealer.Framing.MacLength;
            Assert.NotEqual(plain[4..bodyLength], packet[4..bodyLength]);
            for (var i = 0; i < 2; i++)
            {
                Assert.Equal((uint)bodyLength - 4, opener.ReadLength(number, packet.AsSpan(0, opener.HeaderSize)));
            }

            opener.Open(number, packet);
            Assert.Equal(plain[..bodyLength], packet[..bodyLength]);
        }
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public void TamperingIsDetected(string cipher, string? mac)
    {
        using var first = Create(cipher, mac, 9);
        var plain = Plain(first.Framing, 20);
        for (var at = 0; at < plain.Length; at++)
        {
            using var sealer = Create(cipher, mac, 9);
            using var opener = Create(cipher, mac, 9);
            var packet = (byte[])plain.Clone();
            sealer.Seal(1, packet);
            packet[at] ^= 1;
            Fails(SshCryptoError.PacketAuthentication, () => opener.Open(1, packet));
        }

        if (mac is not null)
        {
            using var sealer = Create(cipher, mac, 9);
            using var opener = Create(cipher, mac, 9);
            sealer.Seal(1, plain);
            Fails(SshCryptoError.PacketAuthentication, () => opener.Open(2, plain));
        }
    }

    /// <summary>NIST SP 800-38A, F.5.1 and F.5.5.</summary>
    [Theory]
    [InlineData(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff" +
        "5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee")]
    [InlineData(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5" +
        "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6")]
    public void CounterModeVectors(string key, string expected)
    {
        var plain = Hex.Bytes(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        var counter = Hex.Bytes("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        using var whole = new AesCtr(Hex.Bytes(key), counter);
        using var pieces = new AesCtr(Hex.Bytes(key), counter);
        var (a, b) = ((byte[])plain.Clone(), (byte[])plain.Clone());
        whole.Transform(a);
        pieces.Transform(b.AsSpan(0, 16));
        Assert.Equal(BinaryPrimitives.ReadUInt32BigEndian(Hex.Bytes(expected).AsSpan(16)) ^
            BinaryPrimitives.ReadUInt32BigEndian(plain.AsSpan(16)), pieces.PeekKeyStream());
        pieces.Transform(b.AsSpan(16));
        Assert.Equal(Hex.Bytes(expected), a);
        Assert.Equal(a, b);
        Assert.Throws<ArgumentException>(() => whole.Transform(new byte[15]));
    }

    /// <summary>NIST SP 800-38A, F.2.1 and F.2.5, in one packet or two.</summary>
    [Theory]
    [InlineData(
        "2b7e151628aed2a6abf7158809cf4f3c",
        "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2" +
        "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7")]
    [InlineData(
        "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
        "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d" +
        "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b")]
    public void BlockChainingVectors(string key, string expected)
    {
        var plain = Hex.Bytes(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
            "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        using var keys = new DirectionKeys(Hex.Bytes("000102030405060708090a0b0c0d0e0f"), Hex.Bytes(key), []);
        foreach (var split in new[] { 16, 48, 64 })
        {
            using var encryptor = new CbcMode(System.Security.Cryptography.Aes.Create(), keys);
            using var decryptor = new CbcMode(System.Security.Cryptography.Aes.Create(), keys);
            var data = (byte[])plain.Clone();
            encryptor.Encrypt(data.AsSpan(0, split));
            if (split < data.Length)
            {
                encryptor.Encrypt(data.AsSpan(split));
            }

            Assert.Equal(Hex.Bytes(expected), data);
            Assert.Equal(0x6bc1bee2u, decryptor.PeekUInt32(data));
            decryptor.Decrypt(data.AsSpan(0, split));
            if (split < data.Length)
            {
                decryptor.Decrypt(data.AsSpan(split));
            }

            Assert.Equal(plain, data);
        }
    }

    /// <summary>The counter wraps around, and carries across its halves.</summary>
    [Fact]
    public void CounterCarries()
    {
        var key = new byte[16];
        foreach (var start in new[] { "0000000000000000ffffffffffffffff", "ffffffffffffffffffffffffffffffff" })
        {
            var next = new byte[16];
            BinaryPrimitives.WriteUInt128BigEndian(
                next, unchecked(BinaryPrimitives.ReadUInt128BigEndian(Hex.Bytes(start)) + 1));
            var (a, b) = (new byte[32], new byte[16]);
            using var ctr = new AesCtr(key, Hex.Bytes(start));
            ctr.Transform(a);
            using var after = new AesCtr(key, next);
            after.Transform(b);
            Assert.Equal(b, a[16..]);
        }
    }

    [Fact]
    public void ACtrCipherNeedsAMac() =>
        Assert.Throws<ArgumentNullException>(() => Create("aes128-ctr", null, 1));

    [Fact]
    public void NoProtection()
    {
        var packet = Plain(Framing.Initial, 5);
        var before = (byte[])packet.Clone();
        PacketCipher.None.Seal(0, packet);
        PacketCipher.None.Open(0, packet);
        Assert.Equal(before, packet);
    }

    private static PacketCipher Create(string cipher, string? mac, byte seed)
    {
        var algorithm = Every.FindCipher(cipher)!;
        var macAlgorithm = mac is null ? null : Every.FindMac(mac);
        var sizes = algorithm.GetKeySizes(macAlgorithm);
        using var keys = new DirectionKeys(
            Fill(sizes.Iv, 0x10), Fill(sizes.EncryptionKey, 0x20), Fill(sizes.IntegrityKey, 0x30));
        return algorithm.Create(keys, macAlgorithm);

        byte[] Fill(int length, int offset) => [.. Enumerable.Range(0, length).Select(i => (byte)(seed ^ offset ^ i))];
    }

    /// <summary>A packet of whole blocks around some payload, with room for its MAC.</summary>
    private static byte[] Plain(Framing framing, int payload)
    {
        var length = payload + 5 + 4;
        while ((length - (framing.LengthAligned ? 0 : 4)) % framing.BlockSize != 0)
        {
            length++;
        }

        var packet = new byte[length + framing.MacLength];
        new Random(payload).NextBytes(packet.AsSpan(0, length));
        BinaryPrimitives.WriteInt32BigEndian(packet, length - 4);
        return packet;
    }
}
