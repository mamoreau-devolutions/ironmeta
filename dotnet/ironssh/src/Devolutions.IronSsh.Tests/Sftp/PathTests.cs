using System.Text;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Sftp;

/// <summary>Paths that are not UTF-8 keep their bytes.</summary>
public class PathTests
{
    [Theory]
    [InlineData("")]
    [InlineData("/srv/données/\U0001F600")]
    [InlineData(@"C:\x\y")]
    [InlineData(@"a\\b")]
    [InlineData(@"\xe9")]
    [InlineData(@"\x7F")]
    [InlineData(@"\x8")]
    [InlineData("\uFFFD")]
    public void TextStaysAsItIs(string path)
    {
        Assert.True(SftpPath.IsUtf8(path));
        Assert.Equal(Encoding.UTF8.GetBytes(path), SftpPath.GetBytes(path));
        Assert.Equal(path, SftpPath.FromBytes(SftpPath.GetBytes(path)));
        Assert.Equal(path, SftpPath.ToDisplay(path));
    }

    /// <summary>Every name comes back as its bytes, and is shown in its own way.</summary>
    [Fact]
    public void NoTwoNamesAreAlike()
    {
        byte[][] parts =
        [
            [.. "\\"u8], [.. "x"u8], [.. "E9"u8], [0xE9], [.. "\\xE9"u8], [.. "\\\\xE9"u8], [0xC3], [0xA9], [.. "\uFFFD"u8],
            [0xED, 0xB3, 0xA9], [0xF0, 0x9F, 0x98],
        ];
        var shown = new Dictionary<string, string>();
        for (var i = 0; i < parts.Length * parts.Length * parts.Length * parts.Length; i++)
        {
            byte[] name =
            [
                .. parts[i % parts.Length], .. parts[i / parts.Length % parts.Length],
                .. parts[i / parts.Length / parts.Length % parts.Length], .. parts[i / parts.Length / parts.Length / parts.Length],
            ];
            var path = SftpPath.FromBytes(name);
            Assert.Equal(name, SftpPath.GetBytes(path));
            Assert.Equal(path, shown.GetValueOrDefault(SftpPath.ToDisplay(path), path));
            shown[SftpPath.ToDisplay(path)] = path;
        }

        Assert.Equal(@"caf\xE9\\", SftpPath.ToDisplay("caf\uDCE9\\"));
        Assert.Equal(@"caf\\xE9", SftpPath.ToDisplay(@"caf\xE9"));
    }

    /// <summary>Half a character that stands for no byte is no path.</summary>
    [Fact]
    public void HalfACharacter() => Assert.All(
        ["\uD83D", "a\uDC41", "\uDCE9\uD83D"],
        path => Assert.Throws<EncoderFallbackException>(() => new SftpRequest.Stat(path).EncodePacket(1)));

    [Fact]
    public void Packets()
    {
        const string Path = "/caf\uDCE9";
        var packet = new SftpRequest.Stat(Path).EncodePacket(1);
        Assert.Equal([.. "/caf"u8, 0xE9], packet[^5..]);
        SftpRequest[] requests =
        [
            new SftpRequest.Open(Path, SftpOpenFlags.Read, SftpAttributes.None), new SftpRequest.Stat(Path),
            new SftpRequest.Lstat(Path), new SftpRequest.Opendir(Path), new SftpRequest.Remove(Path), new SftpRequest.Rmdir(Path),
            new SftpRequest.Mkdir(Path, SftpAttributes.None), new SftpRequest.Setstat(Path, SftpAttributes.None),
            new SftpRequest.Realpath(Path), new SftpRequest.Readlink(Path), new SftpRequest.Rename(Path, "\uDCFF"),
            new SftpRequest.Symlink("\uDC80", Path),
        ];
        Assert.All(requests, request =>
        {
            var packet = request.EncodePacket(7);
            Assert.Equal(packet, SftpRequest.DecodePacket(packet[4..]).Request.EncodePacket(7));
        });
        SftpExtendedRequest[] extended =
        [
            new SftpExtendedRequest.PosixRename(Path, "\uDCFF"), new SftpExtendedRequest.Hardlink("\uDCFF", Path),
            new SftpExtendedRequest.Statvfs(Path), new SftpExtendedRequest.Lsetstat(Path, SftpAttributes.None),
            new SftpExtendedRequest.ExpandPath(Path),
        ];
        Assert.All(extended, request =>
            Assert.Equal(request.ToRequest().Data, SftpExtendedRequest.FromRequest(request.ToRequest())!.ToRequest().Data));
        var name = new SftpName(Path, "x", SftpAttributes.None);
        var answer = (SftpResponse.Name)SftpResponse.DecodePacket(new SftpResponse.Name([name]).EncodePacket(1)[4..]).Response;
        Assert.Equal(Path, Assert.Single(answer.Entries).FileName);
        Assert.Equal(@"/caf\xE9", name.DisplayName);
    }
}
