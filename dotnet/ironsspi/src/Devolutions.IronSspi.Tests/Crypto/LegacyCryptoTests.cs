using System.Text;
using Devolutions.IronSspi.Crypto;
using Xunit;

namespace Devolutions.IronSspi.Tests.Crypto;

public sealed class LegacyCryptoTests
{
    /// <summary>RFC 1320 A.5.</summary>
    [Theory]
    [InlineData("", "31D6CFE0D16AE931B73C59D7E0C089C0")]
    [InlineData("a", "BDE52CB31DE33E46245E05FBDBD6FB24")]
    [InlineData("abc", "A448017AAF21D8525FC10AE87AA6729D")]
    [InlineData("message digest", "D9130A8164549FE818874806E1C7014B")]
    [InlineData("abcdefghijklmnopqrstuvwxyz", "D79E1C308AA5BBCDEEA8ED63DF412DA9")]
    [InlineData("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "043F8582F241DB351CE627E153E7F0E4")]
    [InlineData(
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890", "E33B4DDC9C38F2199C3E7B164FCC0536")]
    public void Md4HasTheVectorsOfItsRfc(string message, string hash) =>
        Assert.Equal(hash, Convert.ToHexString(Md4.HashData(Encoding.ASCII.GetBytes(message))));

    /// <summary>RFC 6229 2, with a key of each size: the stream at the offsets 0, 240 and 4096.</summary>
    [Theory]
    [InlineData(
        "0102030405", "B2396305F03DC027CCC3524A0A1118A8", "28CB1132C96CE286421DCAADB8B69EAE", "FF25B58995996707E51FBDF08B34D875")]
    [InlineData(
        "0102030405060708090A0B0C0D0E0F10",
        "9AC7CC9A609D1EF7B2932899CDE41B97",
        "065902E4B620F6CC36C8589F66432F2B",
        "A36A4C301AE8AC13610CCBC12256CACC")]
    public void Rc4HasTheVectorsOfItsRfc(string key, string first, string second, string last)
    {
        using var cipher = new Rc4(Convert.FromHexString(key));
        var stream = new byte[4112];

        // In parts of different sizes, which must not matter.
        for (var (at, size) = (0, 1); at < stream.Length; at += size, size += 7)
        {
            cipher.Process(stream.AsSpan(at, Math.Min(size, stream.Length - at)));
        }

        Assert.Equal(first, Convert.ToHexString(stream.AsSpan(0, 16)));
        Assert.Equal(second, Convert.ToHexString(stream.AsSpan(240, 16)));
        Assert.Equal(last, Convert.ToHexString(stream.AsSpan(4096, 16)));
    }

    /// <summary>The vectors of sspi-rs.</summary>
    [Theory]
    [InlineData("key", "message", "6609479E45E81E")]
    [InlineData("0", "message", "E51AD5F3A21CB1")]
    [InlineData("0", "0", "B8")]
    [InlineData("0", "a", "E9")]
    [InlineData("key", "", "")]
    [InlineData(
        "oigjwr984 874Y8 7W68 8&$y*%&78 4  8724JIOGROGN I4UI928 98FRUWNKRJB GRGg ergeowp", "message", "BE74EB88648E6A")]
    [InlineData(
        "key",
        "oigjwr984 874Y8 7W68 8&$y*%&78 4  8724JIOGROGN I4UI928 98FRUWNKRJB GRGg ergeowp",
        "6405538753FD42727C6B304C22042ADDB823DB5E8BD9C5DB4FD98D9B0ED45BAA341D8EB99BBBF0F57C90ADFE643306CACE68711E5EE129BD"
        + "CB296A6DD4C99959E93BCC97EE32B598571C136D350CDE")]
    public void Rc4Encrypts(string key, string message, string expected)
    {
        using var cipher = new Rc4(Encoding.ASCII.GetBytes(key));
        var data = Encoding.ASCII.GetBytes(message);
        cipher.Process(data);
        Assert.Equal(expected, Convert.ToHexString(data));
    }

    [Fact]
    public void ACloneOfRc4GoesOnAlone()
    {
        using var cipher = new Rc4("key"u8);
        cipher.Process(new byte[100]);
        using var clone = cipher.Clone();
        var (one, two) = (new byte[50], new byte[50]);
        cipher.Process(one);
        clone.Process(two);
        Assert.Equal(one, two);
    }
}
