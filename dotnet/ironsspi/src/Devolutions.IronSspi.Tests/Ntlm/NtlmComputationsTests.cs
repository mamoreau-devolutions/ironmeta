using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Ntlm;

public sealed class NtlmComputationsTests
{
    /// <summary>
    /// The common values of MS-NLMP 4.2.1, and the target information of 4.2.4 with the zeros that follow it.
    /// </summary>
    internal static readonly byte[] SpecServerChallenge = Convert.FromHexString("0123456789ABCDEF");
    internal static readonly byte[] SpecClientChallenge = Convert.FromHexString("AAAAAAAAAAAAAAAA");
    internal static readonly byte[] SpecTargetInfo = Convert.FromHexString(
        "02000C0044006F006D00610069006E0001000C005300650072007600650072000000000000000000");

    private static readonly byte[] s_serverChallenge = Convert.FromHexString("A4F1BAA67CDC1A12");
    private static readonly byte[] s_clientChallenge = Convert.FromHexString("20C02B3DC061A773");

    internal static byte[] SpecResponseKey => NtlmComputations.ResponseKey(NtlmComputations.NtHash("Password"), "User", "Domain");

    /// <summary>MS-NLMP 4.2.4.1.1 has the first one; the others are of sspi-rs.</summary>
    [Theory]
    [InlineData("User", "Domain", "Password", "0C868A403BFD7A93A3001EF22EF02E3F")]
    [InlineData("username", "win7", "password", "EFC2C09F06113D7108D0D229FA4DE698")]
    [InlineData("Administrator", "AWAKECODING", "Password123!", "F74648AA78782E920F929AED7F1DD523")]
    [InlineData("Administrator", "AWAKECODING", "", "A0842948A6B9ACA76CF554DB5EC31776")]
    public void MakesTheResponseKey(string user, string domain, string password, string key) =>
        Assert.Equal(key, Convert.ToHexString(NtlmComputations.ResponseKey(NtlmComputations.NtHash(password), user, domain)));

    [Fact]
    public void AnNtHashStandsForItsPassword()
    {
        // MS-NLMP 4.2.2.1.2.
        const string hash = "A4F49C406510BDCAB6824EE7C30FD852";
        Assert.Equal(hash, Convert.ToHexString(NtlmComputations.NtHash("Password")));
        Assert.Equal(hash, Convert.ToHexString(NtlmComputations.NtHash("$NTLM$:" + hash)));
        Assert.Equal(hash, Convert.ToHexString(NtlmComputations.NtHash("$NTLM$:" + hash.ToLowerInvariant())));

        // The prefix counts only as it is, and at the start.
        Assert.NotEqual(hash, Convert.ToHexString(NtlmComputations.NtHash("$ntlm$:" + hash)));
        Assert.NotEqual(hash, Convert.ToHexString(NtlmComputations.NtHash(hash)));
    }

    [Theory]
    [InlineData("")]
    [InlineData("32ed87bd")]
    [InlineData("32ed87bdb5fdc5e9cba885473768")]
    [InlineData("32ed87bdb5fdc5e9cba88547376818d4ff")]
    [InlineData("32ed87bdb5fdc5e9cba88547376818zz")]
    public void RefusesAMalformedNtHash(string hash)
    {
        var error = Assert.Throws<ArgumentException>(() => NtlmComputations.NtHash("$NTLM$:" + hash));
        Assert.True(hash.Length == 0 || !error.Message.Contains(hash, StringComparison.Ordinal));
    }

    /// <summary>MS-NLMP 4.2.4.</summary>
    [Fact]
    public void HasTheVectorsOfTheSpecification()
    {
        var key = SpecResponseKey;
        Assert.Equal(
            "86C35097AC9CEC102554764A57CCCC19AAAAAAAAAAAAAAAA",
            Convert.ToHexString(NtlmComputations.LmResponse(key, SpecServerChallenge, SpecClientChallenge)));
        var response = NtResponse.Encode(key, SpecServerChallenge, SpecClientChallenge, 0, SpecTargetInfo);
        Assert.Equal("68CD0AB851E51C96AABC927BEBEF6A1C", Convert.ToHexString(response.AsSpan(0, 16)));

        var keyExchangeKey = NtlmComputations.KeyExchangeKey(key, response.AsSpan(0, 16));
        Assert.Equal("8DE40CCADBC14A82F15CB0AD0DE95CA3", Convert.ToHexString(keyExchangeKey));
        var sessionKey = Enumerable.Repeat((byte)0x55, 16).ToArray();
        var encrypted = NtlmComputations.ExchangeKey(keyExchangeKey, sessionKey);
        Assert.Equal("C5DAD2544FC9799094CE1CE90BC9D03E", Convert.ToHexString(encrypted));
        Assert.Equal(sessionKey, NtlmComputations.ExchangeKey(keyExchangeKey, encrypted));
    }

    /// <summary>The vectors of sspi-rs.</summary>
    [Fact]
    public void MakesTheResponses()
    {
        var key = SpecResponseKey;
        Assert.Equal(
            "5EC3C52EE75A23457372D82B43EAC42620C02B3DC061A773",
            Convert.ToHexString(NtlmComputations.LmResponse(key, s_serverChallenge, s_clientChallenge)));
        var response = NtResponse.Encode(key, s_serverChallenge, s_clientChallenge, 130_475_779_380_041_523, []);
        Assert.Equal(
            "A838989EDCBECF8DB75C148526A02AF901010000000000003357BDB1078BCF0120C02B3DC061A77300000000",
            Convert.ToHexString(response));
        Assert.Equal(
            "72E53E4B8918C98FDAFBA0740661BC9F",
            Convert.ToHexString(NtlmComputations.KeyExchangeKey(key, response.AsSpan(0, 16))));
    }

    [Fact]
    public void MakesTheMic()
    {
        // As sspi-rs has it, for messages that are not real: the MIC at the offset 64 of the last one counts as zeros.
        var proof = NtResponse.Encode(
            SpecResponseKey, new byte[8], Convert.FromHexString("A5002829CD07E3BC"), 0, NtlmVectors.DomainTargetInfo);
        var sessionKey = NtlmComputations.ExchangeKey(
            NtlmComputations.KeyExchangeKey(SpecResponseKey, proof.AsSpan(0, 16)),
            Convert.FromHexString("0C57C6B50C14C1F064E7CC8BF06D7A13"));
        var mic = NtlmComputations.Mic(sessionKey, [1, 2, 3], [4, 5, 6], NtlmVectors.DomainAuthenticate, 64);
        Assert.Equal("CF406395CFE2504DBB1F7B3E07D4B649", Convert.ToHexString(mic));
        Assert.NotEqual(mic, NtlmComputations.Mic(sessionKey, [1, 2, 3], [5, 5, 6], NtlmVectors.DomainAuthenticate, 64));
    }

    [Fact]
    public void HashesTheChannelBinding()
    {
        // The MD5 of 16 zeros, the length and the data.
        var data = "tls-server-end-point:test"u8.ToArray();
#pragma warning disable CA5351 // It is what MS-NLMP 2.2.2.1 asks for.
        var expected = System.Security.Cryptography.MD5.HashData([.. new byte[16], (byte)data.Length, 0, 0, 0, .. data]);
#pragma warning restore CA5351
        Assert.Equal(expected, ChannelBindingHash.Compute(data));
    }

    [Fact]
    public void RefusesResponsesThatAreNotOfNtlmV2()
    {
        // Of NTLMv1, cut off, of another version, and with malformed pairs.
        var response = NtResponse.Encode(SpecResponseKey, SpecServerChallenge, SpecClientChallenge, 0, SpecTargetInfo);
        _ = NtResponse.Decode(response);
        Assert.Throws<WireFormatException>(() => NtResponse.Decode(new byte[24]));
        Assert.Throws<WireFormatException>(() => NtResponse.Decode(default));
        Assert.Throws<WireFormatException>(() => NtResponse.Decode(response.AsMemory(0, 43)));
        Assert.Throws<WireFormatException>(() => NtResponse.Decode(response.AsMemory(0, 50)));
        foreach (var at in new[] { 16, 17 })
        {
            var other = response.ToArray();
            other[at] = 2;
            Assert.Throws<WireFormatException>(() => NtResponse.Decode(other));
        }
    }

    /// <summary>What Windows was seen to do, for the systems where it cannot be asked.</summary>
    [Theory]
    [InlineData("alice.é.ñ", "ALICE.É.Ñ")]
    [InlineData("straße", "STRASSE", false)]
    [InlineData("straße", "STRAßE")]
    [InlineData("\u03BD\u03AF\u03BA\u03BF\u03C2", "\u039D\u038A\u039A\u039F\u03C2")]
    [InlineData("\u10D2\u10D0", "\u10D2\u10D0")]
    [InlineData("\u0438\u0432\u0430\u043D", "\u0418\u0412\u0410\u041D")]
    [InlineData("\U00010428", "\U00010428")]
    [InlineData("\u019B\u0264\u1C8A", "\u019B\u0264\u1C8A")]
    public void MakesTheCapitalsOfWindows(string name, string capitals, bool same = true) =>
        Assert.Equal(same, WindowsCapitals.ToUpper(name) == capitals);

    /// <summary>
    /// The hash of all of them, as sspi-rs has it from <c>RtlUpcaseUnicodeChar</c>. They are the same on every machine.
    /// </summary>
    [Fact]
    public void EveryCharacterHasTheCapitalOfWindows()
    {
        var capitals = string.Concat(Enumerable.Range(0, char.MaxValue + 1)
            .Select(static value => WindowsCapitals.ToUpper((char)value)));

        Assert.Equal("7FF498A44E45E77374CC7C962B1B92F2", Convert.ToHexString(MD5.HashData(Utf16.GetBytes(capitals))));
    }

    [Theory]
    [InlineData("Élise", "éLISE", true)]
    [InlineData("élise", "elise", false)]
    [InlineData("e\u0301lise", "élise", false)]
    [InlineData("straße", "strasse", false)]
    [InlineData("\u0264", "\uA7CB", false)]
    [InlineData("alice", "alic", false)]
    public void NamesHaveNoCase(string name, string other, bool same)
    {
        Assert.Equal(same, WindowsCapitals.AreSame(name, other));
        Assert.Equal(
            same, WindowsCapitals.NameComparer.GetHashCode(name) == WindowsCapitals.NameComparer.GetHashCode(other));
    }

    [Fact]
    public void KeepsUnpairedSurrogates()
    {
        // A password may be any UTF-16 for Windows.
        const string text = "a\uD800b";
        Assert.Equal([0x61, 0, 0, 0xD8, 0x62, 0], Utf16.GetBytes(text));
        Assert.Equal(text, Utf16.GetString(Utf16.GetBytes(text)));
        Assert.Equal(Encoding.Unicode.GetBytes("é€"), Utf16.GetBytes("é€"));
        Assert.Throws<WireFormatException>(() => Utf16.GetString([1, 2, 3]));
    }
}
