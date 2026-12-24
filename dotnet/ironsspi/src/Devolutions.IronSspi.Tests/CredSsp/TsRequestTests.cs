using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.CredSsp;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>The messages of CredSSP and the credentials in them, with the vectors of sspi-rs.</summary>
public sealed class TsRequestTests
{
    private const string Negotiate =
        "305BA003020106A130302E302CA02A04284E544C4D5353500001000000B78208E2000000000000000000000000000000000601B1"
        + "1D0000000FA5220420221012AD125C7A15FEB64B1FCB94833AC56F664CF3BCE7548A5D9E050A4691DB";

    private const string Challenge =
        "3081B8A003020106A1818C308189308186A081830481804E544C4D53535000020000000800080038000000B78288E2C86F7D24D5"
        + "B06565000000000000000040004000400000000601B11D0000000F56004700500043000200080056004700500043000100080056"
        + "0047005000430004000800560047005000430003000800560047005000430007000800802600E14ACFD40100000000A522042022"
        + "1012AD125C7A15FEB64B1FCB94833AC56F664CF3BCE7548A5D9E050A4691DB";

    private const string Authenticate =
        "308201A9A003020106A18201483082014430820140A082013C048201384E544C4D5353500003000000180018005A000000B600B6"
        + "007200000000000000580000000200020058000000000000005A0000001000100028010000358288E20601B11D0000000F856157"
        + "D0E4871C1A75C871225813AA2261004F1646F0760B220636BA465F56798B899979669F64C9232BDA0AA5ECF11BF8B38DF923BDDA"
        + "3B48BC0101000000000000802600E14ACFD4019979669F64C9232B00000000020008005600470050004300010008005600470050"
        + "00430004000800560047005000430003000800560047005000430007000800802600E14ACFD40106000400020000000A00100000"
        + "00000000000000000000000000000009001E005400450052004D005300520056002F0030002E0030002E0030002E003000000000"
        + "000000000000000000000000007F2B0465223AC5259D8F293068CE6A9DA332043001000000CA1871EF99E5162100000000231FB3"
        + "BEB805190CE1A29D3023D0D42133CB942C5BA46677842E05D94B4698ACA5220420221012AD125C7A15FEB64B1FCB94833AC56F66"
        + "4CF3BCE7548A5D9E050A4691DB";

    private const string ServerProof =
        "305DA003020106A332043001000000CE7A5AF4F7E2571B00000000DACC168FB23445ED026731C16390A85C6B01BC1F8D935E34DE"
        + "66B9B3D7F5A1ABA5220420221012AD125C7A15FEB64B1FCB94833AC56F664CF3BCE7548A5D9E050A4691DB";

    private const string AuthInfo =
        "305AA003020106A22F042D01000000E0BAE3BAC27254E8010000006E037C4C9D024E5EEBA19FAB603297CD95CFFE8F4470796E6C"
        + "CDEA746AA5220420221012AD125C7A15FEB64B1FCB94833AC56F664CF3BCE7548A5D9E050A4691DB";

    private const string WithoutNonce =
        "30820102A003020106A181FA3081F73081F4A081F10481EE4E544C4D53535000020000001E001E003800000035828AE26E803BB7"
        + "F8B9F65C000000000000000098009800560000000A00AB3F0000000F4400450053004B0054004F0050002D004B004D0044005400"
        + "34003200300002001E004400450053004B0054004F0050002D004B004D004400540034003200300001001E004400450053004B00"
        + "54004F0050002D004B004D004400540034003200300004001E004400450053004B0054004F0050002D004B004D00440054003400"
        + "3200300003001E004400450053004B0054004F0050002D004B004D00440054003400320030000700080075C68456D7D8D4010000"
        + "0000";

    private const string WithErrorCode =
        "3065A003020106A332043001000000D8B30C7E37512184000000006C47C8E302599219D199DFBD0FF571613ADF7403EFFCA52316"
        + "233755FF9120D8A4060204C00700EAA5220420F88DD4B7559A94E5E87F2B2F94C23858A984FC07697DF85776C957A31512EB32";

    private const string NegotiateToken =
        "4E544C4D5353500001000000B78208E2000000000000000000000000000000000601B11D0000000F";

    private const string AuthenticateProof =
        "01000000CA1871EF99E5162100000000231FB3BEB805190CE1A29D3023D0D42133CB942C5BA46677842E05D94B4698AC";

    private const string ServerProofValue =
        "01000000CE7A5AF4F7E2571B00000000DACC168FB23445ED026731C16390A85C6B01BC1F8D935E34DE66B9B3D7F5A1AB";

    private const string AuthInfoValue =
        "01000000E0BAE3BAC27254E8010000006E037C4C9D024E5EEBA19FAB603297CD95CFFE8F4470796E6CCDEA746A";

    private const string Nonce =
        "221012AD125C7A15FEB64B1FCB94833AC56F664CF3BCE7548A5D9E050A4691DB";

    private const string LongCredentials =
        "3082014DA003020101A1820144048201403082013CA0020400A17E047C510057004500520054005900550049004F005000410053"
        + "0044004600470048004A004B004C005A0058004300560042004E004D00710077006500720074007900750069006F007000610073"
        + "0064006600670068006A006B006C007A0078006300760062006E006D003100320033003400350036003700380039003000A281B5"
        + "0481B240002300240025005E0026002A00280029005F002B0031003200330034003500360037003800390030002D003D00510057"
        + "004500520054005900550049004F0050007B007D00710077006500720074007900750069006F0070005B005D0061007300640066"
        + "00670068006A006B006C003B004100530044004600470048004A004B004C003A005C0022007C007A0078006300760062006E006D"
        + "002C002E005A0058004300560042004E004D003C003E003F00";

    private const string LongPassword =
        "@#$%^&*()_+1234567890-=QWERTYUIOP{}qwertyuiop[]asdfghjkl;ASDFGHJKL:\\\"|zxcvbnm,.ZXCVBNM<>?";

    /// <summary>What each message has, and the same bytes again.</summary>
    [Theory]
    [InlineData(Negotiate, NegotiateToken, null, null, null, Nonce)]
    [InlineData(Challenge, "*", null, null, null, Nonce)]
    [InlineData(Authenticate, "*", null, AuthenticateProof, null, Nonce)]
    [InlineData(ServerProof, null, null, ServerProofValue, null, Nonce)]
    [InlineData(AuthInfo, null, AuthInfoValue, null, null, Nonce)]
    [InlineData(WithoutNonce, "*", null, null, null, null)]
    [InlineData(WithErrorCode, null, null, "*", 0xC00700EA, "*")]
    public void HasTheBytesOfWindows(
        string message, string? token, string? authInfo, string? proof, uint? errorCode, string? nonce)
    {
        var request = TsRequest.Decode(Convert.FromHexString(message));

        Assert.Equal((TsRequest.CurrentVersion, errorCode), (request.Version, request.ErrorCode));
        Check(token, request.Token);
        Check(authInfo, request.AuthInfo);
        Check(proof, request.PublicKeyProof);
        Check(nonce, request.Nonce);
        Assert.Equal(message, Convert.ToHexString(request.Encode()));
        Assert.True(CredSspMessage.TryGetLength(Convert.FromHexString(message), out var length));
        Assert.Equal(message.Length / 2, length);

        static void Check(string? expected, byte[]? actual)
        {
            if (expected == "*")
            {
                Assert.NotNull(actual);
            }
            else
            {
                Assert.Equal(expected, actual is null ? null : Convert.ToHexString(actual));
            }
        }
    }

    /// <summary>A number of 32 bits is positive to some and negative to others.</summary>
    [Theory]
    [InlineData("300DA003020106A4060204C000006D", 0xC000006D)]
    [InlineData("300EA003020106A407020500C000006D", 0xC000006D)]
    [InlineData("300DA003020105A4060204C000006D", 0xC000006D)]
    [InlineData("300AA003020106A403020100", 0U)]
    public void ReadsErrorCodes(string message, uint expected) =>
        Assert.Equal(expected, TsRequest.Decode(Convert.FromHexString(message)).ErrorCode);

    /// <summary>A later version may have more fields.</summary>
    [Fact]
    public void PassesOverUnknownFields()
    {
        var request = TsRequest.Decode(Convert.FromHexString("300EA003020109A7030201018902FFFF"));

        Assert.Equal(9U, request.Version);
    }

    [Theory]
    [InlineData("")]
    [InlineData("3000")]
    [InlineData("3003020106")]
    [InlineData("3008A006020401000000FF")]
    [InlineData("300BA009020700FFFFFFFFFFFF")]
    [InlineData("300AA003020106A2030101FF")]
    [InlineData("3009A003020106A1023000")]
    [InlineData("3005A003020106FF")]
    public void RefusesMalformedMessages(string message) =>
        Refuses(() => TsRequest.Decode(Convert.FromHexString(message)));

    /// <summary>Wherever a message ends, and whatever a byte is changed to, there is no other error.</summary>
    [Theory]
    [InlineData(Authenticate)]
    [InlineData(WithErrorCode)]
    public void SurvivesAlteredMessages(string message)
    {
        var encoded = Convert.FromHexString(message);
        for (var i = 0; i < encoded.Length; i++)
        {
            Refuses(() => TsRequest.Decode(encoded.AsMemory(0, i)));
            foreach (var change in new byte[] { 0x01, 0x04, 0x20, 0x80, 0xFF })
            {
                var altered = encoded.ToArray();
                altered[i] ^= change;
                try
                {
                    _ = TsRequest.Decode(altered);
                    _ = CredSspMessage.TryGetLength(altered, out _);
                }
                catch (SecurityContextException e)
                {
                    Assert.Equal(SecurityError.InvalidToken, e.Error);
                }
            }
        }
    }

    [Theory]
    [InlineData("", null)]
    [InlineData("30", null)]
    [InlineData("3082", null)]
    [InlineData("308201", null)]
    [InlineData("3000", 2)]
    [InlineData("307F", 129)]
    [InlineData("308180", 131)]
    [InlineData("30820100", 260)]
    [InlineData("308400000001", 7)]
    [InlineData("308301FFFB", CredSspMessage.MaxLength)]
    public void TellsTheLength(string start, int? expected)
    {
        var isKnown = CredSspMessage.TryGetLength(Convert.FromHexString(start), out var length);

        Assert.Equal(expected, isKnown ? length : null);
    }

    [Theory]
    [InlineData("31")]
    [InlineData("3080")]
    [InlineData("30850000000001")]
    [InlineData("30FF")]
    [InlineData("308301FFFC")]
    [InlineData("3084FFFFFFFF")]
    public void RefusesOtherLengths(string start) =>
        Refuses(() => CredSspMessage.TryGetLength(Convert.FromHexString(start), out _));

    [Theory]
    [InlineData("a", "", "1", "301BA003020101A11404123010A0020400A10404026100A20404023100")]
    [InlineData(
        "Username",
        "Domain",
        "Password",
        "3043A003020101A13C043A3038A00E040C44006F006D00610069006E00A112041055007300650072006E0061006D006500"
        + "A2120410500061007300730077006F0072006400")]
    [InlineData(
        "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm1234567890",
        "",
        LongPassword,
        LongCredentials)]
    public void EncodesTheAccount(string user, string domain, string password, string expected)
    {
        var encoded = TsCredentials.Encode(new NetworkCredential(user, password, domain));

        Assert.Equal(expected, Convert.ToHexString(encoded));
        var decoded = TsCredentials.Decode(encoded)!;
        Assert.Equal((user, domain, password), (decoded.UserName, decoded.Domain, decoded.Password));
    }

    [Fact]
    public void EncodesNoAccount()
    {
        var encoded = TsCredentials.Encode(null);

        Assert.Equal("3017A003020101A110040E300CA0020400A1020400A2020400", Convert.ToHexString(encoded));
        Assert.Null(TsCredentials.Decode(encoded));
    }

    /// <summary>The example of MS-CSSP 4.</summary>
    [Fact]
    public void EncodesASmartCard()
    {
        const string expected = "3082010FA003020102A1820106048201023081FFA01A04186200620062006200620062006200620062006200"
            + "62006200A181E03081DDA003020101A22E042C4F004D004E0049004B0045005900200043006100720064004D0061006E0020003300"
            + "780032003100200030" + "00A350044E6C0065002D004D00530053006D00610072007400630061007200640055007300650072002D00"
            + "380062006400610030003100390066002D0031003200360036002D002D0035003300320036003800A45404524D0069006300720"
            + "06F0073006F006600740020004200610073006500200053006D00610072007400200043006100720064002000430072007900700"
            + "074006F002000500072006F0076006900640065007200";
        var encoded = TsCredentials.EncodeSmartCard(new SmartCardCredential
        {
            Pin = "bbbbbbbbbbbb",
            ReaderName = "OMNIKEY CardMan 3x21 0",
            ContainerName = "le-MSSmartcardUser-8bda019f-1266--53268",
            ProviderName = "Microsoft Base Smart Card Crypto Provider",
        });

        Assert.Equal(expected, Convert.ToHexString(encoded));
        Assert.Equal(SecurityError.Other, Assert.Throws<SecurityContextException>(() => TsCredentials.Decode(encoded)).Error);
    }

    [Fact]
    public void EncodesEveryNameOfASmartCard()
    {
        var encoded = TsCredentials.EncodeSmartCard(new SmartCardCredential
        {
            Pin = "1",
            KeySpec = SmartCardCredential.GetKeySpec(TestPki.User),
            CardName = "c",
            ReaderName = "r",
            ContainerName = "k",
            ProviderName = "p",
            UserName = "u",
            Domain = "d",
        });

        Assert.Equal(
            "303EA003020102A13704353033A00404023100A11F301DA003020100A10404026300A20404027200A30404026B00A40404027000"
            + "A20404027500A30404026400",
            Convert.ToHexString(encoded));
        using var rsa = TestPki.IssueUser("rsa");
        Assert.Equal(1, SmartCardCredential.GetKeySpec(rsa));
        Assert.DoesNotContain("1234", new SmartCardCredential { Pin = "1234" }.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The domain is a field of its own, and nothing replaces half a surrogate.</summary>
    [Fact]
    public void EncodesTheNamesAsWindowsHasThem()
    {
        var decoded = TsCredentials.Decode(TsCredentials.Encode(new NetworkCredential("EXAMPLE\\alice", "\uD83D!")))!;

        Assert.Equal(("alice", "EXAMPLE", "\uD83D!"), (decoded.UserName, decoded.Domain, decoded.Password));
    }

    [Theory]
    [InlineData("3017A003020102A110040E300CA0020400A1020400A2020400", SecurityError.Other)]
    [InlineData("3017A003020106A110040E300CA0020400A1020400A2020400", SecurityError.Other)]
    [InlineData("3017A003020107A110040E300CA0020400A1020400A2020400", SecurityError.Other)]
    [InlineData("3017A003020101A110040E300CA0020400A1020400A20204", SecurityError.InvalidToken)]
    [InlineData("3018A003020101A111040F300DA0020400A103040161A2020400", SecurityError.InvalidToken)]
    [InlineData("3013A003020101A10C040A3008A0020400A1020400", SecurityError.InvalidToken)]
    [InlineData("3005A003020101", SecurityError.InvalidToken)]
    public void RefusesOtherCredentials(string encoded, SecurityError expected)
    {
        var exception = Assert.Throws<SecurityContextException>(() => TsCredentials.Decode(Convert.FromHexString(encoded)));

        Assert.Equal(expected, exception.Error);
    }

    [Fact]
    public void TextsHaveNoSecrets()
    {
        var request = new TsRequest { Token = Encoding.ASCII.GetBytes("token"), Nonce = [1, 2, 3] };

        Assert.Equal("TsRequest { Version = 6 }", request.ToString());
    }

    private static void Refuses(Func<object> read) =>
        Assert.Equal(SecurityError.InvalidToken, Assert.Throws<SecurityContextException>(() => _ = read()).Error);
}
