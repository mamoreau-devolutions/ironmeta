using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Pdu;

public class IdentificationTests
{
    [Fact]
    public void Encode()
    {
        Assert.Equal("SSH-2.0-IronSSH_0.1\r\n"u8.ToArray(), new Identification("IronSSH_0.1").ToArray());
        Assert.Equal("SSH-2.0-IronSSH_0.1 Devolutions", new Identification("IronSSH_0.1", "Devolutions").ToLine());
        foreach (var invalid in (string[])["bad-name", "bad name", "", new string('x', 250)])
        {
            Assert.Throws<InvalidOperationException>(() => new Identification(invalid).ToArray());
        }

        Assert.Throws<InvalidOperationException>(() => new Identification("x", "a\nb").ToArray());
    }

    [Fact]
    public void ParseOpenSsh()
    {
        var input = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\nrest"u8;
        Assert.True(Identification.TryReadLine(input, out var identification, out var consumed));
        Assert.Equal(input.Length - 4, consumed);
        Assert.Equal(new Identification("OpenSSH_9.6p1", "Ubuntu-3ubuntu13"), identification);
        Assert.True(identification!.IsSsh2);
        Assert.Equal("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13", identification.ToLine());
    }

    /// <summary>A lone LF, a dash in the software version, and SSH-1.99.</summary>
    [Fact]
    public void LenientParsing()
    {
        Assert.True(Identification.TryReadLine("SSH-1.99-Cisco-1.25\n"u8, out var identification, out _));
        Assert.Equal("Cisco-1.25", identification!.SoftwareVersion);
        Assert.True(identification.IsSsh2);
        Assert.True(Identification.TryReadLine("SSH-1.5-old\r\n"u8, out identification, out _));
        Assert.False(identification!.IsSsh2);
    }

    [Fact]
    public void LinesBeforeTheIdentification()
    {
        var input = "Welcome\r\nSSH-2.0-x\r\n"u8;
        Assert.True(Identification.TryReadLine(input, out var identification, out var consumed));
        Assert.Null(identification);
        Assert.Equal(9, consumed);
        Assert.True(Identification.TryReadLine(input[consumed..], out identification, out _));
        Assert.Equal(new Identification("x"), identification);
    }

    [Fact]
    public void IncompleteAndTooLong()
    {
        Assert.False(Identification.TryReadLine("SS"u8, out _, out _));
        Assert.False(Identification.TryReadLine("SSH-2.0-x"u8, out _, out _));
        foreach (var invalid in (string[])
        [
            "SSH-2.0-" + new string('x', 300), new string('x', 9000), "SSH-2.0\r\n", "SSH--x\r\n", "SSH-2.0-\r\n",
            "SSH-2.0- c\r\n",
        ])
        {
            Assert.Throws<WireFormatException>(
                () => Identification.TryReadLine(Encoding.UTF8.GetBytes(invalid), out _, out _));
        }

        Assert.Throws<WireFormatException>(
            () => Identification.TryReadLine([.. "SSH-2.0-"u8, 0xff, (byte)'\n'], out _, out _));
    }
}
