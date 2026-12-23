using System.Buffers.Binary;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

public sealed class KerberosProtectionTests
{
    private const uint ClientNumber = 0xFFFFFFFF;
    private const uint ServerNumber = 7;

    private static readonly byte[] s_key =
        Convert.FromHexString("9E8F7D6C5B4A39281706F5E4D3C2B1A0102132435465768798A9BACBDCEDFE0F");

    public static TheoryData<int, bool> Kinds => new()
    {
        { 17, false }, { 17, true }, { 18, false }, { 18, true }, { 19, false }, { 19, true }, { 20, false }, { 20, true },
    };

    /// <summary>A request of Windows' RPC, from the tests of sspi-rs.</summary>
    [Fact]
    public void UnsealsWhatWindowsSealed()
    {
        var header = Convert.FromHexString("05000003100000003C014C0001000000D000000000000000");
        var data = Convert.FromHexString(
            "2955C0EF68BCB464E54953C74D534F11A3CEF11D5A1C59CB53B0A0FCC5DD4C71B98D10C8953720601D31397CB5936EC6"
            + "7D74962F23E075190AE5C9DE9965835DCC200991BA2DE0A08317EC6F583036047672817782A4B2046E4A2501D7B110CC"
            + "EE53FF28F020D1D55A137E3A2221480FCE60430FA9F8B009ADC49FEFFA78CE3435E5E642406D64154DC10328B7D1B198"
            + "A5AB6C97708635A5809193A7054823652AB7436530FF54D070C79A3EB957CCE42D1EB82F8191F5A876AE3062AEA7D000"
            + "71F6DB1DC0AB61757378732D2C713E27");
        var trailer = Convert.FromHexString("1006080000000000");
        var token = Convert.FromHexString(
            "050406FF0010001C00000000289ADE21AAB1DA5DB005D22C26F2B3A8F9CAF2C73FA221286ABABB1C0BE5CFDB4256F310"
            + "9E64859F5799C40EFBA9A40C1255B638481E89EE327A495F6DC23C78");
        using var server = new KerberosProtection(
            new KerberosKey(
                EncryptionType.Aes256Sha1,
                Convert.FromHexString("5B0BBCE30A5BB4F64081FBC876526D41F1B16D207C277FABDE84C7C77E6E03A6")),
            isClient: false,
            hasAcceptorSubkey: true,
            sending: 1,
            receiving: 0x289ADE21,
            isDceStyle: true);
        server.Unseal(header, data, trailer, token);
        Assert.Equal(
            "6C000000000000006C000000000000000100048054000000600000000000000014000000020040000200000000002400"
            + "03000000010500000000000515000000DFF389585683533569DA6D215004000000001400020000000101000000000001"
            + "00000000010100000000000512000000010100000000000512000000000000000000000000000000FFFFFFFFFFFFFFFF"
            + "FFFFFFFF8AE3137102F4367102402800605978B94F52DF118B6D83DCDED720850100000033057171BABE37498319B5DB"
            + "EF9CCC36010000000000000000000000",
            Convert.ToHexString(data));
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void ProtectsBothWays(int type, bool isDceStyle)
    {
        var (client, server) = Create(type, isDceStyle);
        using (client)
        using (server)
        {
            for (var round = 0; round < 3; round++)
            {
                foreach (var (sender, receiver) in new[] { (client, server), (server, client) })
                {
                    foreach (var length in new[] { 0, 1, 15, 16, 17, 32, 100, 5000 })
                    {
                        var clear = new byte[length];
                        Random.Shared.NextBytes(clear);
                        byte[] data = [.. clear];
                        var token = sender.Seal("header"u8, data, "trailer"u8);
                        Assert.Equal(sender.Sizes.SecurityTrailer, token.Length);
                        receiver.Unseal("header"u8, data, "trailer"u8, token);
                        Assert.Equal(clear, data);

                        var signature = sender.Sign(clear);
                        Assert.Equal(sender.Sizes.MaxSignature, signature.Length);
                        receiver.VerifySignature(clear, signature);

                        Assert.Equal(clear, receiver.Unwrap(sender.Wrap(clear), out var encrypted));
                        Assert.True(encrypted);
                    }
                }
            }
        }
    }

    /// <summary>The first number of the client is the last of 32 bits, so that the second has more.</summary>
    [Fact]
    public void NumbersTheMessagesAsAnnounced()
    {
        var (client, server) = Create(18);
        using (client)
        using (server)
        {
            Assert.Equal([0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF], client.Sign("one"u8)[8..16]);
            var token = client.Seal(default, new byte[1], default);
            Assert.Equal([5, 4, 6, 0xFF, 0, 0, 0, 28, 0, 0, 0, 1, 0, 0, 0, 0], token[..16]);
            Assert.Equal([4, 4, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 7], server.Sign("one"u8)[..16]);
        }
    }

    [Theory]
    [MemberData(nameof(Kinds))]
    public void RefusesWhatWasAltered(int type, bool isDceStyle)
    {
        byte[] clear = [.. "a secret of more than one block"u8];
        foreach (var part in Enumerable.Range(0, 4))
        {
            for (var index = 0; ; index++)
            {
                var (client, server) = Create(type, isDceStyle);
                using (client)
                using (server)
                {
                    byte[] prefix = [.. "header"u8];
                    byte[] data = [.. clear];
                    byte[] suffix = [.. "trailer"u8];
                    var token = client.Seal(prefix, data, suffix);
                    var target = new[] { prefix, data, suffix, token }[part];
                    if (index == target.Length)
                    {
                        break;
                    }

                    target[index] ^= 1;
                    Refuses(() => server.Unseal(prefix, data, suffix, token));
                }
            }
        }

        var (signer, verifier) = Create(type, isDceStyle);
        using (signer)
        using (verifier)
        {
            var signature = signer.Sign(clear);
            for (var i = 0; i < signature.Length; i++)
            {
                byte[] altered = [.. signature];
                altered[i] ^= 1;
                Refuses(() => verifier.VerifySignature(clear, altered));
            }

            Refuses(() => verifier.VerifySignature(clear[..^1], signature));
            Refuses(() => verifier.VerifySignature(clear, [.. signature, 0]));
            verifier.VerifySignature(clear, signature);
        }
    }

    [Fact]
    public void RefusesReplaysReflectionsAndOtherOrders()
    {
        var (client, server) = Create(18);
        using (client)
        using (server)
        {
            var first = client.Sign("one"u8);
            var second = client.Sign("two"u8);
            Refuses(() => server.VerifySignature("two"u8, second));
            server.VerifySignature("one"u8, first);
            Refuses(() => server.VerifySignature("one"u8, first));
            Refuses(() => client.VerifySignature("one"u8, first));
            server.VerifySignature("two"u8, second);
            var wrapped = client.Wrap("three"u8);
            Refuses(() => client.Unwrap(wrapped, out _));
            Refuses(() => server.VerifySignature("three"u8, wrapped));
            _ = server.Unwrap(wrapped, out _);
            Refuses(() => server.Unwrap(wrapped, out _));
        }
    }

    /// <summary>
    /// The rotation is up to the sender (RFC 4121 4.2.5). Those who add extra bytes rotate by their count too, as
    /// Windows does.
    /// </summary>
    [Theory]
    [InlineData(0, 0)]
    [InlineData(5, 0)]
    [InlineData(28, 0)]
    [InlineData(1000, 0)]
    [InlineData(65535, 0)]
    [InlineData(28, 4)]
    public void HonorsTheRotation(int rotation, int extraCount)
    {
        using var client = Client();
        Assert.Equal("a rotated message"u8.ToArray(), client.Unwrap(Seal(rotation, extraCount), out var encrypted));
        Assert.True(encrypted);
    }

    [Fact]
    public void RefusesAHeaderThatIsNotTheOneInTheMessage()
    {
        using var client = Client();
        var token = Seal(0, 0);
        token[15] ^= 1;
        Refuses(() => client.Unwrap(token, out _));
        token[15] ^= 1;
        token[5] = 4;
        Refuses(() => client.Unwrap(token, out _));
        token[5] = 0;
        _ = client.Unwrap(token, out _);
    }

    [Fact]
    public void RefusesTokensThatAreTooShort()
    {
        var (client, server) = Create(18);
        using (client)
        using (server)
        {
            for (var length = 0; length < 60; length++)
            {
                foreach (var flags in new byte[] { 5, 7 })
                {
                    foreach (var (extra, rotation) in new[] { (0, 0), (12, 0), (12, 28), (0xFFFF, 0xFFFF) })
                    {
                        byte[] token =
                        [
                            5, 4, flags, 0xFF, (byte)(extra >> 8), (byte)extra, (byte)(rotation >> 8), (byte)rotation,
                            .. new byte[7], 7, .. new byte[44],
                        ];
                        Refuses(() => client.Unwrap(token[..length], out _));
                        Refuses(() => client.Unseal(default, new byte[3], default, token[..length]));
                        token[0] = 4;
                        Refuses(() => client.VerifySignature(default, token[..length]));
                    }
                }
            }
        }
    }

    /// <summary>A server that has no confidentiality (RFC 4121 4.2.4).</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(12)]
    [InlineData(1000)]
    public void UnwrapsWhatIsOnlySigned(int rotation)
    {
        using var key = new KerberosKey(EncryptionType.Aes256Sha1, [.. s_key]);
        byte[] header = [5, 4, 1, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        var clear = "GSSAPI integrity-only payload"u8.ToArray();
        byte[] body = [.. clear, .. key.ComputeChecksum(22, clear, header)];
        header[5] = 12;
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), (ushort)rotation);
        byte[] token = [.. header, .. RotateRight(body, rotation)];

        using var client = Client(hasAcceptorSubkey: false);
        for (var i = 0; i < token.Length; i++)
        {
            byte[] altered = [.. token];
            altered[i] ^= 1;
            if (i is not (6 or 7))
            {
                Refuses(() => client.Unwrap(altered, out _));
            }
        }

        Assert.Equal(clear, client.Unwrap(token, out var encrypted));
        Assert.False(encrypted);
    }

    /// <summary>Windows has the number 0 for the list of mechanisms, and does not count it. Others do.</summary>
    [Theory]
    [InlineData(0, ServerNumber)]
    [InlineData(ServerNumber, ServerNumber + 1)]
    public void ChecksTheListOfMechanisms(uint number, uint next)
    {
        using var server = new KerberosProtection(
            new KerberosKey(EncryptionType.Aes256Sha1, [.. s_key]), false, true, number, 1, false);
        using var messages = new KerberosProtection(
            new KerberosKey(EncryptionType.Aes256Sha1, [.. s_key]), false, true, next, 1, false);
        using var client = Client();
        var signature = server.Sign("list"u8);
        Refuses(() => client.VerifyMechanismList("lost"u8, signature));
        client.VerifyMechanismList("list"u8, signature);
        client.VerifySignature("data"u8, messages.Sign("data"u8));
    }

    private static KerberosProtection Client(bool hasAcceptorSubkey = true) => new(
        new KerberosKey(EncryptionType.Aes256Sha1, [.. s_key]), true, hasAcceptorSubkey, ClientNumber, ServerNumber, false);

    private static (KerberosProtection Client, KerberosProtection Server) Create(int id, bool isDceStyle = false)
    {
        var type = EncryptionType.Find(id)!;
        return (
            new(new(type, s_key[..type.KeyLength]), true, true, ClientNumber, ServerNumber, isDceStyle),
            new(new(type, s_key[..type.KeyLength]), false, true, ServerNumber, ClientNumber, isDceStyle));
    }

    /// <summary>A message of a server that rotates it as it likes.</summary>
    private static byte[] Seal(int rotation, int extraCount)
    {
        using var key = new KerberosKey(EncryptionType.Aes256Sha1, [.. s_key]);
        byte[] header = [5, 4, 7, 0xFF, 0, (byte)extraCount, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        var body = key.Encrypt(22, [.. "a rotated message"u8, .. new byte[extraCount], .. header]);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6), (ushort)rotation);
        return [.. header, .. RotateRight(body, rotation + extraCount)];
    }

    private static byte[] RotateRight(byte[] data, int count)
    {
        var at = data.Length - (count % data.Length);
        return [.. data[at..], .. data[..at]];
    }

    private static void Refuses(Action action) => Assert.Equal(
        SecurityError.MessageAltered, Assert.Throws<SecurityContextException>(action).Error);
}
