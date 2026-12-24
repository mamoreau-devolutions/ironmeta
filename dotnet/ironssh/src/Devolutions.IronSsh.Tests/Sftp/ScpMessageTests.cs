using System.Text;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Sftp;

public class ScpMessageTests
{
    [Fact]
    public void Lines()
    {
        foreach (var (message, line) in new (ScpMessage, string)[]
        {
            (new ScpMessage.Times(1_183_828_267, 5), "T1183828267 0 5 0"),
            (new ScpMessage.File(0x1A4, 299, "a name \uDCE9"), "C0644 299 a name \u00E9"),
            (new ScpMessage.Directory(0x5ED, "dir"), "D2755 0 dir"),
            (new ScpMessage.EndDirectory(), "E"),
        })
        {
            var bytes = Encoding.Latin1.GetBytes(line);
            Assert.Equal([.. bytes, (byte)'\n'], message.Encode()!);
            Assert.Equal(message, ScpMessage.Decode(bytes));
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("X")]
    [InlineData("E ")]
    [InlineData("T1 0 2")]
    [InlineData("T1 0 2 0 3")]
    [InlineData("T-1 0 2 0")]
    [InlineData("C0644 +5 a")]
    [InlineData("C0644 5")]
    [InlineData("C0644 5 ")]
    [InlineData("C0648 5 a")]
    [InlineData("C 5 a")]
    [InlineData("C77777777 5 a")]
    [InlineData("C0644 5 ..")]
    [InlineData("C0644 5 .")]
    [InlineData("C0644 5 a/b")]
    [InlineData("D0755 0 ../x")]
    [InlineData("C0644 18446744073709551616 a")]
    public void WhatIsNotAMessage(string line) => Assert.Null(ScpMessage.Decode(Encoding.UTF8.GetBytes(line)));

    [Fact]
    public void Names()
    {
        foreach (var name in new[] { "..", "a/b", "a\nb", "" })
        {
            Assert.Null(new ScpMessage.Directory(0, name).Encode());
        }

        // Names that mean something else on Windows.
        var directory = Path.GetTempPath();
        foreach (var name in new[] { "a:b", @"..\a", "NUL", "aux.txt", "a.", "...", "a " })
        {
            if (OperatingSystem.IsWindows() && !(name == "aux.txt" && Path.GetFullPath(Path.Combine(directory, name)).EndsWith(name, StringComparison.Ordinal)))
            {
                Assert.Equal(SshError.Scp, Assert.Throws<SshException>(() => ScpTree.GetLocalPath(directory, name)).Error);
            }
        }

        Assert.Throws<SshException>(() => ScpTree.GetLocalPath(directory, "\uDCE9"));
        Assert.Equal(Path.Combine(directory, "a b.txt"), ScpTree.GetLocalPath(directory, "a b.txt"));
    }

    [Theory]
    [InlineData("/tmp/a-b_c.txt", "/tmp/a-b_c.txt")]
    [InlineData("C:/x", "C:/x")]
    [InlineData("", "''")]
    [InlineData("it's $HOME", @"'it'\''s $HOME'")]
    [InlineData("~/a", "'~/a'")]
    [InlineData("é", "'é'")]
    public void Quoting(string path, string quoted) => Assert.Equal(quoted, ScpMessage.QuoteForShell(path));
}
