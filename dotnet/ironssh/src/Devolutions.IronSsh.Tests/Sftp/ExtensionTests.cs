using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Sftp;

public class ExtensionTests
{
    [Fact]
    public void Requests()
    {
        var rename = new SftpExtendedRequest.PosixRename("a", "bc").ToRequest();
        Assert.Equal("posix-rename@openssh.com", rename.Name);
        Assert.Equal(Hex.Bytes("00000001 61 00000002 6263"), rename.Data);
        var copy = new SftpExtendedRequest.CopyData([1], 2, 0, [3], 4).ToRequest();
        Assert.Equal("copy-data", copy.Name);
        Assert.Equal(
            Hex.Bytes("00000001 01 0000000000000002 0000000000000000 00000001 03 0000000000000004"),
            copy.Data);
        var limits = new SftpExtendedRequest.Limits().ToRequest();
        Assert.Equal("limits@openssh.com", limits.Name);
        Assert.Empty(limits.Data);

        // The packet goes through the decoder of all requests.
        var packet = new SftpExtendedRequest.ExpandPath("~").ToRequest().EncodePacket(9);
        var (id, decoded) = SftpRequest.DecodePacket(packet.AsSpan(4));
        Assert.Equal(9U, id);
        Assert.Equal("expand-path@openssh.com", Assert.IsType<SftpRequest.Extended>(decoded).Name);
    }

    [Fact]
    public void EveryRequestDecodesBack()
    {
        SftpExtendedRequest[] requests =
        [
            new SftpExtendedRequest.PosixRename("a", "b"),
            new SftpExtendedRequest.Statvfs("/"),
            new SftpExtendedRequest.Fstatvfs([1, 2]),
            new SftpExtendedRequest.Hardlink("x", "y"),
            new SftpExtendedRequest.Fsync([3]),
            new SftpExtendedRequest.Lsetstat("l", new SftpAttributes { Size = 7 }),
            new SftpExtendedRequest.Limits(),
            new SftpExtendedRequest.ExpandPath("~"),
            new SftpExtendedRequest.CopyData([1], 2, 3, [4], 5),
            new SftpExtendedRequest.HomeDirectory("u"),
        ];
        Assert.Equal(SftpExtensions.All.Order(), requests.Select(request => request.ExtensionName).Order());
        foreach (var request in requests)
        {
            var encoded = request.ToRequest();
            var decoded = SftpExtendedRequest.FromRequest(encoded);
            Assert.IsType(request.GetType(), decoded);
            Assert.Equal(encoded.Data, decoded.ToRequest().Data);
        }

        Assert.Null(SftpExtendedRequest.FromRequest(new SftpRequest.Extended("other@example.com", [])));
        Assert.Throws<WireFormatException>(
            () => SftpExtendedRequest.FromRequest(new SftpRequest.Extended(SftpExtensions.PosixRename, [0, 0, 0, 9])));
    }

    [Fact]
    public void Replies()
    {
        var statistics = new SftpStatVfs
        {
            BlockSize = 4096,
            FragmentSize = 512,
            Blocks = 1000,
            BlocksAvailable = 10,
            MaxNameLength = 255,
        };
        Assert.Equal(statistics, SftpStatVfs.Decode(statistics.Encode()));
        Assert.Equal(5120UL, statistics.AvailableBytes);
        Assert.Equal(512_000UL, statistics.TotalBytes);
        Assert.Equal(ulong.MaxValue, (statistics with { Blocks = ulong.MaxValue }).TotalBytes);
        Assert.Throws<WireFormatException>(() => SftpStatVfs.Decode(new byte[80]));
        var limits = new SftpLimits(1, 2, 3, 4);
        Assert.Equal(limits, SftpLimits.Decode(limits.Encode()));
        Assert.Throws<WireFormatException>(() => SftpLimits.Decode(new byte[31]));
    }
}
