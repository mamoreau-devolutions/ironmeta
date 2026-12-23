using Xunit;

namespace Devolutions.IronPosh.Tests;

/// <summary>A stream to a server that says nothing, or does not even read.</summary>
public class SilentServerTests
{
    /// <summary>Takes nothing, or takes all and answers nothing.</summary>
    private sealed class SilentStream(bool isTaking) : Stream
    {
        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            await Task.Delay(isTaking ? 0 : Timeout.Infinite, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Silent_server_does_not_open_a_session(bool isTaking)
    {
        await using var stream = new SilentStream(isTaking);
        var e = await Assert.ThrowsAsync<RunspacePoolException>(() => RunspacePool.OpenAsync(
            new OutOfProcessTransport(stream), new() { OpenTimeout = TimeSpan.FromSeconds(1) }).WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Contains("within 1 seconds", e.Message, StringComparison.Ordinal);

        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => RunspacePool.OpenAsync(
            new OutOfProcessTransport(stream), cancellationToken: cancellation.Token).WaitAsync(TimeSpan.FromSeconds(10)));
    }
}
