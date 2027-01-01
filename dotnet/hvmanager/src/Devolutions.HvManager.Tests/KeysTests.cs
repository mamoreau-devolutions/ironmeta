using System.Text;
using Devolutions.HvManager.Core;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class KeysTests
{
    [Fact]
    public void OctetStringsHaveTheirLengthOnlyOverDcom()
    {
        var key = Encoding.UTF8.GetBytes("<Protector/>");
        var sent = HyperVClient.WithLength(key);
        Assert.Equal(new byte[] { 0, 0, 0, 16, (byte)'<' }, sent[..5]);
        Assert.Equal(key, HyperVClient.Octets(sent));
        Assert.Equal(key, HyperVClient.WinRmOctets(Value.Text(Convert.ToBase64String(key))));
    }

    [Fact]
    public void NoKeyIsNotAnUnknownOne()
    {
        Assert.Empty(Assert.IsType<byte[]>(HyperVClient.Octets(new byte[] { 0, 0, 0, 4 })));
        Assert.Empty(Assert.IsType<byte[]>(HyperVClient.WinRmOctets(Value.Text(""))));
        Assert.Null(HyperVClient.WinRmOctets(Value.Null));
        Assert.Null(HyperVClient.WinRmOctets(Value.Text("not base64!")));
    }
}
