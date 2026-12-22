using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class LoginTests
{
    [Fact]
    public void PasswordObfuscation()
    {
        // [MS-TDS] 4.2: "a" becomes 0xB3 0xA5.
        var bytes = TdsStrings.Utf16Bytes("a");
        Login7.ObfuscatePassword(bytes);
        Assert.Equal([0xB3, 0xA5], bytes);
        Login7.DeobfuscatePassword(bytes);
        Assert.Equal([0x61, 0x00], bytes);
    }

    [Fact]
    public void RoundTrips()
    {
        var login = Sample();
        var bytes = login.Encode();
        Assert.Equal(bytes.Length, BinaryPrimitives.ReadInt32LittleEndian(bytes));

        var decoded = Login7.Decode(bytes);
        Assert.Equal("host", decoded.HostName);
        Assert.Equal("sa", decoded.UserName);
        Assert.Equal("p@ss", decoded.Password);
        Assert.Equal("new", decoded.ChangePassword);
        Assert.Equal("master", decoded.Database);
        Assert.Equal([1, 2, 3], decoded.Sspi);
        Assert.True(decoded.OptionFlags2.HasFlag(OptionFlags2.IntegratedSecurityOn));
        Assert.True(decoded.OptionFlags3.HasFlag(OptionFlags3.Extension | OptionFlags3.ChangePassword));
        Assert.Equal(
            [(FeatureId.Utf8Support, 1), (FeatureId.JsonSupport, 1)],
            decoded.Features.Select(feature => (feature.Id, feature.Data[0])));
        Assert.Equal(bytes, decoded.Encode());
    }

    [Fact]
    public void ThePasswordIsWhereItSaysAndNotInTheText()
    {
        var login = Sample();
        var bytes = login.Encode();
        var password = bytes[(login.PasswordEnd - 8)..login.PasswordEnd];
        Login7.DeobfuscatePassword(password);
        Assert.Equal("p@ss", TdsStrings.DecodeUtf16(password));
        Assert.DoesNotContain("p@ss", login.ToString());
    }

    [Fact]
    public void ALongSspiTokenUsesTheLongLength()
    {
        var login = new Login7 { Sspi = new byte[70_000] };
        login.Sspi[^1] = 7;
        Assert.Equal(login.Sspi, Login7.Decode(login.Encode()).Sspi);
    }

    [Fact]
    public void MalformedLoginsAreRefused()
    {
        var bytes = Sample().Encode();
        for (var length = 0; length < bytes.Length; length++)
        {
            Assert.ThrowsAny<WireFormatException>(() => Login7.Decode(bytes.AsSpan(0, length)));
        }

        // The offset of the user name, out of the message.
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(40), ushort.MaxValue);
        Assert.Throws<WireFormatException>(() => Login7.Decode(bytes));
    }

    [Fact]
    public void SessionRecoveryRoundTrips()
    {
        var feature = new SessionRecoveryFeature(
            new SessionRecoveryData
            {
                Database = "master",
                Collation = Collation.Default,
                Language = "us_english",
                States = [new SessionStateEntry(0, [1, 2]), new SessionStateEntry(9, new byte[300])],
            },
            new SessionRecoveryData { Database = "inventory", States = [new SessionStateEntry(0, [3])] });
        var decoded = SessionRecoveryFeature.Decode(feature.Encode());
        Assert.Equal("us_english", decoded.Initial.Language);
        Assert.Equal(Collation.Default, decoded.Initial.Collation);
        Assert.Equal(300, decoded.Initial.States[1].Value.Length);
        Assert.Equal("inventory", decoded.Current.Database);
        Assert.Null(decoded.Current.Language);
        Assert.Null(decoded.Current.Collation);
        Assert.Equal(feature.Encode(), decoded.Encode());
    }

    private static Login7 Sample() => new()
    {
        HostName = "host",
        UserName = "sa",
        Password = "p@ss",
        ChangePassword = "new",
        AppName = "app",
        ServerName = "server",
        Database = "master",
        Sspi = [1, 2, 3],
        Features = [FeatureExt.Utf8Support(), FeatureExt.JsonSupport(1)],
    };
}
