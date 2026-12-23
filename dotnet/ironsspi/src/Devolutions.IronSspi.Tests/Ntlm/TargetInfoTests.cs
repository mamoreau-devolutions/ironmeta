using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Ntlm;

public sealed class TargetInfoTests
{
    private const long Timestamp = 130_475_779_380_041_523;

    [Fact]
    public void AChallengeHasTheNamesAndTheTime()
    {
        // Each name is there, even when it is empty: Windows wants that.
        Assert.Equal(
            "02000000" + "01000000" + "04000000" + "03000000" + "070008003357BDB1078BCF01" + "00000000",
            Convert.ToHexString(TargetInfo.ForChallenge(new NtlmServerNames(), Timestamp)));
        var names = new NtlmServerNames("D", "PC", "d.a");
        Assert.Equal(
            "020002004400" + "0100040050004300" + "0400060064002E006100" + "03000000" + "070008003357BDB1078BCF01" + "00000000",
            Convert.ToHexString(TargetInfo.ForChallenge(names, Timestamp)));
    }

    [Fact]
    public void ReadsTheListOfAServer()
    {
        var pairs = TargetInfo.Read(NtlmVectors.LocalTargetInfo);
        Assert.Equal(
            [AvId.NetBiosDomainName, AvId.NetBiosComputerName, AvId.DnsDomainName, AvId.DnsComputerName, AvId.Timestamp],
            pairs.Select(static pair => pair.Id));
        Assert.Equal("win7", Encoding.Unicode.GetString(TargetInfo.Find(pairs, AvId.DnsComputerName)!.Value.Span));
        Assert.Equal(
            0x01CB_B06C_1A9B_8DA9, BinaryPrimitives.ReadInt64LittleEndian(TargetInfo.Find(pairs, AvId.Timestamp)!.Value.Span));
        Assert.Null(TargetInfo.Find(pairs, AvId.Flags));
    }

    /// <summary>
    /// The oracle is MS-NLMP 3.1.5.1.2: MsvAvFlags with the bit of the MIC, MsvAvChannelBindings, then MsvAvTargetName
    /// without a null character. Windows sends them in that order.
    /// </summary>
    [Fact]
    public void AClientAddsItsOwnPairs()
    {
        // The target name of the server is not the one that the client wants.
        var list = Convert.FromHexString("070008000102030405060708" + "090002007800" + "00000000");
        var hash = ChannelBindingHash.Compute("tls-server-end-point:test"u8);
        Assert.Equal(
            "070008000102030405060708"
            + "0600040002000000"
            + "0A001000" + Convert.ToHexString(hash)
            + "09000C0048005400540050002F006100"
            + "00000000" + "00000000",
            Convert.ToHexString(TargetInfo.ForAuthenticate(TargetInfo.Read(list), hash, "HTTP/a")));
        Assert.Equal(
            "070008000102030405060708" + "0600040002000000" + "00000000" + "00000000",
            Convert.ToHexString(TargetInfo.ForAuthenticate(TargetInfo.Read(list), [], string.Empty)));
    }

    [Fact]
    public void AClientTakesOnlyNamesAndTheTimeFromTheServer()
    {
        (int Id, byte[] Value)[] taken =
        [
            (2, [0x44, 0]), (1, [0x43, 0]), (4, [0x64, 0]), (3, [0x63, 0]), (5, [0x74, 0]), (7, Of(1, 8)),
        ];
        (int Id, byte[] Value)[] others =
        [
            (6, [1, 0, 0, 0]), (8, Of(2, 48)), (9, [0x78, 0]), (10, Of(3, 16)), (11, Of(5, 7)), (0x7777, []), (7, Of(4, 8)),
        ];
        var expected = Answer(List(taken));
        Assert.Equal(expected, Answer(List([.. taken, .. others])));
        Assert.Equal(expected, Answer([.. List(taken), .. List(others)]));

        static byte[] Of(byte value, int count) => [.. Enumerable.Repeat(value, count)];
        static byte[] Answer(byte[] list) => TargetInfo.ForAuthenticate(TargetInfo.Read(list), Of(9, 16), "HTTP/a");
        static byte[] List((int Id, byte[] Value)[] pairs) =>
        [
            .. pairs.SelectMany(static pair => (byte[])
                [(byte)pair.Id, (byte)(pair.Id >> 8), (byte)pair.Value.Length, 0, .. pair.Value]),
            0, 0, 0, 0,
        ];
    }

    [Theory]
    [InlineData("06000300000000")]
    [InlineData("0700070000000000000000")]
    [InlineData("0000010000")]
    [InlineData("0800010000")]
    [InlineData("0A00010000")]
    [InlineData("0700040000000000")]
    [InlineData("010004000000")]
    [InlineData("77000100")]
    [InlineData("010000")]
    [InlineData("01000300000000")]
    public void RefusesMalformedPairs(string list) =>
        Assert.Throws<WireFormatException>(() => TargetInfo.Read(Convert.FromHexString(list)));

    [Fact]
    public void KeepsPairsThatAreNotDefined()
    {
        var pair = Assert.Single(TargetInfo.Read(new byte[] { 0xA1, 0, 1, 0, 5 }));
        Assert.Equal(0xA1, (int)pair.Id);
        Assert.Equal([5], pair.Value.ToArray());
    }
}
