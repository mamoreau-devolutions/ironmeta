using System.Text;
using Devolutions.IronRadius.Pdu;
using Xunit;

namespace Devolutions.IronRadius.Tests.Pdu;

public sealed class MsChapTests
{
    private const string Password = "clientPass";

    /// <summary>The example of RFC 2759, section 9.2.</summary>
    [Fact]
    public void Example()
    {
        var challenge = "[]|}{?/><,`!2&&("u8;
        var peerChallenge = "!@#$%^&*()_+:3|~"u8;
        Assert.Equal(
            Convert.FromHexString("D02E4386BCE91226"), MsChap.ChallengeHash(peerChallenge, challenge, @"DOMAIN\User"));
        var (attributes, expected) = MsChap.Respond("User", Password, 7, challenge, peerChallenge);
        Assert.Equal("S=407A5589115FD0D6209F510FE9C04566932CDA56", expected);
        Assert.Equal(
            Convert.FromHexString("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"),
            attributes.FindMicrosoft(MsChap.Response)![26..]);

        Assert.True(MsChap.Verify(attributes, "User", Password, out var success));
        Assert.True(MsChap.CheckSuccess([success!], expected));
        Assert.Null(MsChap.CheckSuccess(attributes, expected));
        Assert.False(MsChap.Verify(attributes, "User", "other", out success));
        Assert.Null(success);
        Assert.False(MsChap.Verify(attributes, "Other", Password, out _));
        Assert.Null(MsChap.Verify([attributes[0]], "User", Password, out _));
        var shorter = RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, MsChap.Response, new byte[49]);
        Assert.Throws<RadiusException>(() => MsChap.Verify([attributes[0], shorter], "User", Password, out _));
        shorter = RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, MsChap.Success, "\u0007S=40"u8);
        Assert.False(MsChap.CheckSuccess([shorter], expected));
    }

    [Theory]
    [InlineData("\u0007E=648 R=0 C=00 V=3 M=expired", "E=648 R=0 C=00 V=3 M=expired")]
    [InlineData("E=648 R=0", "E=648 R=0")]
    public void Errors(string value, string expected) => Assert.Equal(
        expected,
        MsChap.Error([RadiusAttribute.ForVendor(
            RadiusAttribute.Microsoft, MsChap.ErrorKind, Encoding.ASCII.GetBytes(value))]));

    /// <summary>The weak keys of DES, which .NET refuses: each undoes itself, and semi-weak ones undo their partner.</summary>
    [Theory]
    [InlineData("00000000000000", "00000000000000")]
    [InlineData("FFFFFFFFFFFFFF", "FFFFFFFFFFFFFF")]
    [InlineData("F0F0F0F0F0F0F0", null)]
    [InlineData("0123456789ABCD", null)]
    public void WeakKeys(string key, string? partner)
    {
        var block = Convert.FromHexString("0011223344556677");
        var encrypted = MsChap.EncryptDes(Convert.FromHexString(key), block);
        Assert.Equal(8, encrypted.Length);
        Assert.NotEqual(block, encrypted);
        if (partner is not null)
        {
            Assert.Equal(block, MsChap.EncryptDes(Convert.FromHexString(partner), encrypted));
        }
    }

    /// <summary>A published value for the key of zeros.</summary>
    [Fact]
    public void KeyOfZeros() =>
        Assert.Equal(Convert.FromHexString("8CA64DE9C1B123A7"), MsChap.EncryptDes(new byte[7], new byte[8]));
}
