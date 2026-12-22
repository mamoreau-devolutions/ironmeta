using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Crypto;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Tests;

public class CryptoTests
{
    /// <summary>The test vectors of [RFC 4493] section 4, split at every position.</summary>
    [Theory]
    [InlineData(0, "bb1d6929e95937287fa37d129b756746")]
    [InlineData(16, "070a16b46b4d4144f79bdd9dd04a287c")]
    [InlineData(40, "dfa66747de9ae63030ca32611497c827")]
    [InlineData(64, "51f0bebf7e3b9d92fc49741779363cfe")]
    public void AesCmacVectors(int length, string tag)
    {
        var key = TestData.Hex("2b7e151628aed2a6abf7158809cf4f3c");
        var message = TestData.Hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
            + "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710")[..length];
        var output = new byte[AesCmac.TagSize];
        for (var split = 0; split <= length; split++)
        {
            AesCmac.Compute(key, message.AsSpan(0, split), message.AsSpan(split), output);
            Assert.Equal(TestData.Hex(tag), output);
        }
    }

    /// <summary>Messages around the internal chunk size give the same tag however they are split.</summary>
    [Fact]
    public void AesCmacOfLongMessages()
    {
        var key = TestData.Noise(16, 1);
        var whole = new byte[AesCmac.TagSize];
        var split = new byte[AesCmac.TagSize];
        foreach (var length in (int[])[4095, 4096, 4097, 8192, 10_000])
        {
            var message = TestData.Noise(length, 2);
            AesCmac.Compute(key, message, [], whole);
            AesCmac.Compute(key, message.AsSpan(0, 64), message.AsSpan(64), split);
            Assert.Equal(whole, split);
            message[^1] ^= 1;
            AesCmac.Compute(key, message, [], split);
            Assert.NotEqual(whole, split);
        }
    }

    /// <summary>
    /// SMB 3.0 signing key from the "SMB 2 and SMB 3 security in Windows 10" article.
    /// </summary>
    [Fact]
    public void Smb30SigningKeyVector() => Assert.Equal(
        TestData.Hex("F773CD23C18FD1E08EE510CADA7CF852"),
        Kdf.Derive(TestData.Hex("B4546771B515F766A86735532DD6C4F0"), "SMB2AESCMAC\0"u8, "SmbSign\0"u8, 16));

    [Fact]
    public void KdfLengths()
    {
        var shorter = Kdf.Derive("k"u8, "l\0"u8, "c"u8, 16);
        var longer = Kdf.Derive("k"u8, "l\0"u8, "c"u8, 48);
        Assert.Equal(16, shorter.Length);
        Assert.Equal(48, longer.Length);

        // L is part of the input, so a longer output does not start with the shorter one.
        Assert.NotEqual(shorter, longer[..16]);
    }

    [Theory]
    [InlineData(SigningAlgorithm.HmacSha256)]
    [InlineData(SigningAlgorithm.AesCmac)]
    [InlineData(SigningAlgorithm.AesGmac)]
    public void SignAndVerify(SigningAlgorithm algorithm)
    {
        using var signer = new Signer(algorithm, TestData.Noise(16, 7));
        var message = SampleMessage();
        signer.Sign(message);
        Assert.NotEqual(default, Header.Decode(message).Signature);
        Assert.True(signer.Verify(message));
        message[Header.Size] ^= 1;
        Assert.False(signer.Verify(message));
        Assert.False(signer.Verify(message.AsSpan(0, 63)));
        signer.Dispose();
        Assert.Throws<ObjectDisposedException>(() => signer.Verify(message));
    }

    [Fact]
    public void GmacNonceDependsOnTheRole()
    {
        using var signer = new Signer(SigningAlgorithm.AesGmac, TestData.Noise(16, 7));
        var request = SampleMessage();
        signer.Sign(request);
        var response = SampleMessage();
        response[Header.FlagsOffset] |= (byte)HeaderFlags.ServerToRedir;
        signer.Sign(response);
        Assert.NotEqual(Header.Decode(request).Signature, Header.Decode(response).Signature);
    }

    [Theory]
    [InlineData(Cipher.Aes128Ccm)]
    [InlineData(Cipher.Aes128Gcm)]
    [InlineData(Cipher.Aes256Ccm)]
    [InlineData(Cipher.Aes256Gcm)]
    public void EncryptAndDecrypt(Cipher cipher)
    {
        using var key = new EncryptionKey(cipher, TestData.Noise(cipher.KeyLength(), 3));
        var message = SampleMessage();
        var transform = key.Encrypt(0x1234, message);
        Assert.Equal(TransformHeader.Size + message.Length, transform.Length);
        Assert.Equal(0x1234ul, EncryptionKey.TransformSessionId(transform));
        var reader = new WireReader(transform);
        var header = TransformHeader.Decode(ref reader);
        Assert.Equal(TransformHeader.FlagEncrypted, header.Flags);
        Assert.Equal((uint)message.Length, header.OriginalMessageSize);
        Assert.Equal(message, key.Decrypt(transform));

        // The last byte, then the session id, which is authenticated.
        foreach (var position in (int[])[transform.Length - 1, TransformHeader.SessionIdOffset])
        {
            var tampered = transform.ToArray();
            tampered[position] ^= 1;
            Assert.Throws<DecryptionFailedException>(() => key.Decrypt(tampered));
        }

        Assert.Throws<WireFormatException>(() => key.Decrypt(transform.AsSpan(0, transform.Length - 1)));
        Assert.Throws<WireFormatException>(() => key.Decrypt(message));
        Assert.Throws<ArgumentException>(() => new EncryptionKey(cipher, new byte[17]));
    }

    [Fact]
    public void Smb311KeysDependOnThePreauthHash()
    {
        var other = new PreauthHash().Append("x"u8);
        using var a = Derive(new PreauthHash(), Cipher.Aes128Gcm);
        using var b = Derive(other, Cipher.Aes128Gcm);
        Assert.NotEqual(a.GetApplicationKey(), b.GetApplicationKey());
        Assert.NotEqual(a.ClientToServer!.Key.ToArray(), b.ClientToServer!.Key.ToArray());
        Assert.NotEqual(a.ClientToServer!.Key.ToArray(), a.ServerToClient!.Key.ToArray());
        using var wide = Derive(other, Cipher.Aes256Gcm);
        Assert.Equal(32, wide.ClientToServer!.Key.Length);

        static SessionKeys Derive(PreauthHash hash, Cipher cipher) => SessionKeys.Derive(
            Dialect.Smb311, TestData.Noise(16, 27), hash, cipher, SigningAlgorithm.AesCmac);
    }

    [Fact]
    public void Smb2KeysAreTheSessionKey()
    {
        var gssKey = TestData.Noise(32, 5);
        using var keys = SessionKeys.Derive(Dialect.Smb21, gssKey, null, Cipher.Aes128Gcm, SigningAlgorithm.AesCmac);
        Assert.Equal(gssKey[..16], keys.GetApplicationKey());
        Assert.Equal(SigningAlgorithm.HmacSha256, keys.Signer.Algorithm);
        Assert.Null(keys.ClientToServer);
    }

    [Fact]
    public void PreauthChain()
    {
        var first = new PreauthHash().Append("negotiate request"u8);
        var second = first.Append("negotiate response"u8);
        Assert.NotEqual(first, second);
        Assert.Equal(first, new PreauthHash().Append("negotiate request"u8));
    }

    private static byte[] SampleMessage() =>
        new EchoRequest().EncodeRequest(new Header(Command.Echo) { MessageId = 5, Flags = HeaderFlags.Signed });
}
