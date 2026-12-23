using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Kerberos;

/// <summary>The vectors of RFC 3961 A.1, RFC 3962 B and RFC 8009 A.</summary>
public sealed class KerberosCryptoTests
{
    [Theory]
    [InlineData("303132333435", "be072631276b1955")]
    [InlineData("70617373776f7264", "78a07b6caf85fa")]
    [InlineData("526f75676820436f6e73656e7375732c20616e642052756e6e696e6720436f6465", "bb6ed30870b7f0e0")]
    [InlineData("70617373776f7264", "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e")]
    [InlineData(
        "4d41535341434856534554545320494e53544954565445204f4620544543484e4f4c4f4759",
        "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b")]
    [InlineData("51", "518a54a215a8452a518a54a215a8452a518a54a215")]
    [InlineData("6261", "fb25d531ae8974499f52fd92ea9857c4ba24cf297e")]
    [InlineData("6b65726265726f73", "6b65726265726f73")]
    [InlineData("6b65726265726f73", "6b65726265726f737b9b5b2b93132b93")]
    [InlineData("6b65726265726f73", "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4")]
    [InlineData("6b65726265726f73", "6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4")]
    public void Folds(string input, string expected)
    {
        var output = new byte[expected.Length / 2];
        EncryptionType.Fold(Convert.FromHexString(input), output);
        Assert.Equal(expected, Convert.ToHexString(output), ignoreCase: true);
    }

    [Theory]
    [InlineData(
        "password",
        "415448454e412e4d49542e4544557261656275726e",
        1,
        "42263c6e89f4fc28b8df68ee09799f15",
        "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161")]
    [InlineData(
        "password",
        "415448454e412e4d49542e4544557261656275726e",
        2,
        "c651bf29e2300ac27fa469d693bdda13",
        "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff")]
    [InlineData(
        "password",
        "415448454e412e4d49542e4544557261656275726e",
        1200,
        "4c01cd46d632d01e6dbe230a01ed642a",
        "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a")]
    [InlineData(
        "password",
        "1234567878563412",
        5,
        "e9b23d52273747dd5c35cb55be619d8e",
        "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31")]
    [InlineData(
        "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
        "706173732070687261736520657175616c7320626c6f636b2073697a65",
        1200,
        "59d1bb789a828b1aa54ef9c2883f69ed",
        "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34")]
    [InlineData(
        "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX",
        "7061737320706872617365206578636565647320626c6f636b2073697a65",
        1200,
        "cb8005dc5f90179a7f02104c0018751d",
        "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b")]
    [InlineData(
        "\U0001D11E",
        "4558414d504c452e434f4d7069616e697374",
        50,
        "f149c1f2e154a73452d43e7fe62a56e5",
        "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e")]
    public void DerivesTheKeysOfPasswords(string password, string salt, int iterations, string aes128, string aes256)
    {
        var bytes = Convert.FromHexString(salt);
        using var shorter = EncryptionType.Aes128Sha1.DeriveKey(password, bytes, iterations);
        using var longer = EncryptionType.Aes256Sha1.DeriveKey(password, bytes, iterations);
        Assert.Equal(aes128, Convert.ToHexString(shorter.Value), ignoreCase: true);
        Assert.Equal(aes256, Convert.ToHexString(longer.Value), ignoreCase: true);
    }

    [Fact]
    public void DerivesTheKeysOfPasswordsWithSha2()
    {
        byte[] salt = [.. Convert.FromHexString("10DF9DD783E5BC8ACEA1730E74355F61"), .. "ATHENA.MIT.EDUraeburn"u8];
        using var shorter = EncryptionType.Aes128Sha256.DeriveKey("password", salt, 32768);
        using var longer = EncryptionType.Aes256Sha384.DeriveKey("password", salt, 32768);
        Assert.Equal("089BCA48B105EA6EA77CA5D2F39DC5E7", Convert.ToHexString(shorter.Value));
        Assert.Equal(
            "45BD806DBF6A833A9CFFC1C94589A222367A79BC21C413718906E9F578A78467", Convert.ToHexString(longer.Value));
    }

    [Theory]
    [InlineData(
        "4920776f756c64206c696b652074686520",
        "c6353568f2bf8cb4d8a580362da7ff7f97")]
    [InlineData(
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320",
        "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5")]
    [InlineData(
        "4920776f756c64206c696b65207468652047656e6572616c2047617527732043",
        "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584")]
    [InlineData(
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c",
        "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5")]
    [InlineData(
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20",
        "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8")]
    [InlineData(
        "4920776f756c64206c696b65207468652047656e6572616c20476175277320436869636b656e2c20706c656173652c20"
        + "616e6420776f6e746f6e20736f75702e",
        "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc840"
        + "9dad8bbb96c4cdc03bc103e1a194bbd8")]
    public void StealsCipherText(string clear, string encrypted)
    {
        using var aes = EncryptionType.CreateAes("chicken teriyaki"u8);
        var data = Convert.FromHexString(clear);
        CipherTextStealing.Encrypt(aes, data);
        Assert.Equal(encrypted, Convert.ToHexString(data), ignoreCase: true);
        CipherTextStealing.Decrypt(aes, data);
        Assert.Equal(clear, Convert.ToHexString(data), ignoreCase: true);
    }

    [Theory]
    [InlineData(
        19,
        "",
        "ef85fb890bb8472f4dab20394dca781dad877eda39d50c870c0d5a0a8e48c718")]
    [InlineData(
        19,
        "000102030405",
        "84d7f30754ed987bab0bf3506beb09cfb55402cef7e6877ce99e247e52d16ed4421dfdf8976c")]
    [InlineData(
        19,
        "000102030405060708090a0b0c0d0e0f",
        "3517d640f50ddc8ad3628722b3569d2ae07493fa8263254080ea65c1008e8fc295fb4852e7d83e1e7c48c37eebe6b0d3")]
    [InlineData(
        19,
        "000102030405060708090a0b0c0d0e0f1011121314",
        "720f73b18d9859cd6ccb4346115cd336c70f58edc0c4437c5573544c31c813bce1e6d072c186b39a413c2f92ca9b8334a287ffcbfc")]
    [InlineData(
        20,
        "",
        "41f53fa5bfe7026d91faf9be959195a058707273a96a40f0a01960621ac612748b9bbfbe7eb4ce3c")]
    [InlineData(
        20,
        "000102030405",
        "4ed7b37c2bcac8f74f23c1cf07e62bc7b75fb3f637b9f559c7f664f69eab7b6092237526ea0d1f61cb20d69d10f2")]
    [InlineData(
        20,
        "000102030405060708090a0b0c0d0e0f",
        "bc47ffec7998eb91e8115cf8d19dac4bbbe2e163e87dd37f49beca92027764f68cf51f14d798c2273f35df574d1f932e"
        + "40c4ff255b36a266")]
    [InlineData(
        20,
        "000102030405060708090a0b0c0d0e0f1011121314",
        "40013e2df58e8751957d2878bcd2d6fe101ccfd556cb1eae79db3c3ee86429f2b2a602ac86fef6ecb647d6295fae077a"
        + "1feb517508d2c16b4192e01f62")]
    public void DecryptsWithSha2(int type, string clear, string encrypted)
    {
        using var key = GetSampleKey(type);
        Assert.Equal(clear, Convert.ToHexString(key.Decrypt(2, Convert.FromHexString(encrypted))), ignoreCase: true);
    }

    [Theory]
    [InlineData(19, "d78367186643d67b411cba9139fc1dee")]
    [InlineData(20, "45ee791567eefca37f4ac1e0222de80d43c3bfa06699672a")]
    public void ComputesChecksumsWithSha2(int type, string expected)
    {
        using var key = GetSampleKey(type);
        var data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f1011121314");
        Assert.Equal(expected, Convert.ToHexString(key.ComputeChecksum(2, data)), ignoreCase: true);
        Assert.Equal(expected, Convert.ToHexString(key.ComputeChecksum(2, data.AsSpan(..7), data.AsSpan(7))), ignoreCase: true);
        Assert.True(key.VerifyChecksum(2, Convert.FromHexString(expected), data));
        Assert.False(key.VerifyChecksum(3, Convert.FromHexString(expected), data));
        Assert.False(key.VerifyChecksum(2, Convert.FromHexString(expected)[..^1], data));
        Assert.False(key.VerifyChecksum(2, default, data));
    }

    [Theory]
    [InlineData(17)]
    [InlineData(18)]
    [InlineData(19)]
    [InlineData(20)]
    public void RefusesAlteredMessages(int id)
    {
        using var key = KerberosKey.Generate(EncryptionType.Find(id)!);
        foreach (var length in new[] { 0, 1, 15, 16, 17, 31, 32, 33, 100, 1000 })
        {
            var clear = RandomNumberGenerator.GetBytes(length);
            var message = key.Encrypt(5, clear);
            Assert.Equal(length + key.Overhead, message.Length);
            Assert.Equal(clear, key.Decrypt(5, message));
            Assert.NotEqual(message, key.Encrypt(5, clear));
            Refuses(6, message);
            Refuses(5, message[..^1]);
            Refuses(5, [.. message, 0]);
            for (var i = 0; i < message.Length; i += 1 + (length / 40))
            {
                byte[] altered = [.. message];
                altered[i] ^= 0x10;
                Refuses(5, altered);
            }
        }

        for (var length = 0; length < key.Overhead; length++)
        {
            Refuses(5, new byte[length]);
        }

        void Refuses(int usage, byte[] message) => Assert.Equal(
            SecurityError.MessageAltered,
            Assert.Throws<SecurityContextException>(() => key.Decrypt(usage, message)).Error);
    }

    /// <summary>
    /// A KDC, or who speaks for it, tells the count: neither a cheap one nor an endless one is taken.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("00001000")]
    [InlineData("00002710")]
    public void TakesAUsualIterationCount(string parameters)
    {
        var bytes = Convert.FromHexString(parameters);
        using var key = EncryptionType.Aes256Sha1.DeriveKey("password", "salt", bytes);
        using var expected = EncryptionType.Aes256Sha1.DeriveKey(
            "password", Encoding.UTF8.GetBytes("salt"), parameters == "00002710" ? 10000 : 4096);
        Assert.True(key.Value.SequenceEqual(expected.Value));
    }

    [Theory]
    [InlineData("00000000")]
    [InlineData("00000001")]
    [InlineData("00000FFF")]
    [InlineData("00FFFFFF")]
    [InlineData("FFFFFFFF")]
    [InlineData("001000")]
    [InlineData("0000100000")]
    public void RefusesAnUnusualIterationCount(string parameters)
    {
        var error = Record.Exception(
            () => EncryptionType.Aes256Sha1.DeriveKey("password", "salt", Convert.FromHexString(parameters)));
        Assert.True(error is SecurityContextException or WireFormatException, error?.ToString());
    }

    private static KerberosKey GetSampleKey(int type) => new(EncryptionType.Find(type)!, Convert.FromHexString(type == 19
        ? "3705D96080C17728A0E800EAB6E0D23C"
        : "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52"));
}
