using System.Buffers.Binary;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronSmb.Tests;

public sealed class SmbTransportTests
{
    private const int Copied = 16 * 1024;

    /// <summary>
    /// The header of a frame goes with its payload, of which only the start is copied: the rest of a large one goes as it is.
    /// </summary>
    [Theory]
    [InlineData(0, 4)]
    [InlineData(1, 5)]
    [InlineData(Copied, 4 + Copied)]
    [InlineData(Copied + 1, 4 + Copied, 1)]
    [InlineData(1024 * 1024, 4 + Copied, (1024 * 1024) - Copied)]
    public async Task TheHeaderGoesWithThePayload(int length, params int[] writes)
    {
        var payload = TestData.Pattern(length, 7);
        await using var stream = new CountingStream();
        await SmbTransport.WriteFrameAsync(stream, payload);
        Assert.Equal(writes, stream.Writes);
        var written = stream.ToArray();
        Assert.Equal((uint)length, BinaryPrimitives.ReadUInt32BigEndian(written));
        Assert.True(payload.AsSpan().SequenceEqual(written.AsSpan(4)));
    }

    private sealed class CountingStream : MemoryStream
    {
        public List<int> Writes { get; } = [];

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Writes.Add(buffer.Length);
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
    }
}
