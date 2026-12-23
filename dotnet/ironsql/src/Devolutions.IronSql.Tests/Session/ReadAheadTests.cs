using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>What was received before a reset is read, however little was asked for first.</summary>
public sealed class ReadAheadTests
{
    [Theory]
    [InlineData(0, true)]
    [InlineData(0, false)]
    [InlineData(8, true)]
    [InlineData(8, false)]
    public async Task Keeps_the_last_words_of_a_server(int first, bool async)
    {
        var ahead = new ReadAhead(new ResetStream(100));
        Assert.Equal(first, await Read(first));
        Assert.True(ahead.HasData);
        Assert.Equal(100 - first, await Read(4096));
        Assert.False(ahead.HasData);
        await Assert.ThrowsAsync<IOException>(async () => await Read(8));

        async ValueTask<int> Read(int count) =>
            async ? await ahead.ReadAsync(new byte[count]) : ahead.Read(new byte[count]);
    }

    /// <summary>A connection that is reset right after its only segment: what the first read leaves is lost.</summary>
    private sealed class ResetStream(int length) : MemoryStream
    {
        private bool _isReset;

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_isReset)
            {
                throw new IOException("reset");
            }

            _isReset = true;
            return Math.Min(length, buffer.Length);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            new(Read(buffer.Span));
    }
}
