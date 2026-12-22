using Devolutions.IronPosh.Psrp;
using Xunit;

namespace Devolutions.IronPosh.Tests.Psrp;

public class OutOfProcessPacketTests
{
    private static readonly Guid Id = Guid.Parse("9f0e6c4e-7a5b-4a7e-8b57-2f5e6d1c0a9b");

    [Fact]
    public void Packets_are_those_of_PowerShell()
    {
        Assert.Equal(
            $"<Data Stream='PromptResponse' PSGuid='{Id}'>AQID</Data>",
            new OutOfProcessPacket(OutOfProcessPacketKind.Data, Id, PsrpStream.PromptResponse, new byte[] { 1, 2, 3 }).Encode());
        Assert.Equal($"<Command PSGuid='{Id}' />", new OutOfProcessPacket(OutOfProcessPacketKind.Command, Id).Encode());
    }

    [Fact]
    public void Packets_survive()
    {
        foreach (var kind in Enum.GetValues<OutOfProcessPacketKind>())
        {
            var data = kind == OutOfProcessPacketKind.Data ? new byte[] { 4, 5 } : [];
            var packet = OutOfProcessPacket.Decode(new OutOfProcessPacket(kind, Id, Data: data).Encode());
            Assert.Equal((kind, Id), (packet.Kind, packet.Id));
            Assert.Equal(data, packet.Data.ToArray());
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("Welcome!")]
    [InlineData("<Other PSGuid='9f0e6c4e-7a5b-4a7e-8b57-2f5e6d1c0a9b' />")]
    [InlineData("<Close />")]
    [InlineData("<Data Stream='Default' PSGuid='9f0e6c4e-7a5b-4a7e-8b57-2f5e6d1c0a9b'>???</Data>")]
    [InlineData("<Data Stream='Default' PSGuid='9f0e6c4e-7a5b-4a7e-8b57-2f5e6d1c0a9b'>AAAA")]
    [InlineData("<Data Stream='Default' PSGuid='9f0e6c4e-7a5b-4a7e-8b57-2f5e6d1c0a9b'><a/></Data>")]
    public void Other_lines_are_errors(string line) =>
        Assert.Throws<PsrpException>(() => OutOfProcessPacket.Decode(line));
}
