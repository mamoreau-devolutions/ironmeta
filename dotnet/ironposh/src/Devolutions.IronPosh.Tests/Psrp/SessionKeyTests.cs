using System.Security.Cryptography;
using Devolutions.IronPosh.Psrp;
using Xunit;

namespace Devolutions.IronPosh.Tests.Psrp;

public class SessionKeyTests
{
    [Fact]
    public void Session_key_of_the_Windows_CryptoAPI_is_decrypted()
    {
        var rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(Vectors.Bytes("rsa_key.der"), out _);
        using var exchange = new SessionKeyExchange(rsa);

        using var key = exchange.Decrypt(Convert.ToBase64String(Vectors.Bytes("simple_blob.bin")));

        using var expected = new SessionKey(Vectors.Bytes("session_key.bin"));
        var secret = PsSecureString.From("secret");
        Assert.Equal(expected.Encrypt(secret), key.Encrypt(secret));
    }

    [Fact]
    public void Keys_are_exchanged()
    {
        using var exchange = new SessionKeyExchange();
        using var serverKey = SessionKey.Generate();

        using var clientKey = exchange.Decrypt(serverKey.EncryptFor(exchange.PublicKey));

        foreach (var text in new[] { "", "a", "12345678", new string('x', 1000) })
        {
            Assert.Equal(text, clientKey.Decrypt(serverKey.Encrypt(PsSecureString.From(text))).Reveal());
        }
    }

    [Fact]
    public void Public_key_has_the_header_of_a_blob()
    {
        using var exchange = new SessionKeyExchange();
        var blob = Convert.FromBase64String(exchange.PublicKey);
        Assert.Equal(276, blob.Length);
        Assert.Equal("06020000" + "00A40000" + "52534131" + "00080000" + "01000100", Convert.ToHexString(blob.AsSpan(0, 20)));
    }

    [Fact]
    public void Wrong_keys_are_errors()
    {
        using var exchange = new SessionKeyExchange();
        using var other = new SessionKeyExchange();
        using var key = SessionKey.Generate();
        Assert.Throws<PsrpException>(() => exchange.Decrypt("?"));
        Assert.Throws<PsrpException>(() => exchange.Decrypt("AAAA"));
        Assert.Throws<PsrpException>(() => key.EncryptFor("AAAA"));
        Assert.Throws<PsrpException>(() => key.EncryptFor(Convert.ToBase64String(new byte[276])));
        Assert.Throws<PsrpException>(() => key.Decrypt(new byte[15]));
        Assert.Throws<ArgumentException>(() => new SessionKey(new byte[16]));
        Assert.ThrowsAny<PsrpException>(() => exchange.Decrypt(key.EncryptFor(exchange.PublicKey)[..^8]));
    }
}
