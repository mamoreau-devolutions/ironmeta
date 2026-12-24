using Xunit;

namespace Devolutions.IronWmi.Tests.Events;

/// <summary>Reads a subscription an item at a time, and gives up when nothing comes.</summary>
internal sealed class EventReader<T>(Func<CancellationToken, IAsyncEnumerable<T>> read) : IAsyncDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private CancellationTokenSource _stop = new();
    private IAsyncEnumerator<T>? _items;

    public async Task<T> NextAsync()
    {
        _items ??= read(_stop.Token).GetAsyncEnumerator();
        Assert.True(await _items.MoveNextAsync().AsTask().WaitAsync(Limit));
        return _items.Current;
    }

    /// <summary>Nothing comes for a while. The next read is a new one.</summary>
    /// <param name="milliseconds">For how long.</param>
    /// <param name="isReady">Whether it was connected, which can take longer on a busy machine.</param>
    public async Task SilenceAsync(int milliseconds = 60, Func<bool>? isReady = null)
    {
        var next = NextAsync();
        for (var i = 0; i == 0 || (isReady?.Invoke() == false && i < 1000); i++)
        {
            await Task.Delay(milliseconds);
        }

        Assert.False(next.IsCompleted);
        await _stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => next);
        await DisposeAsync();
        _stop = new CancellationTokenSource();
        _items = null;
    }

    public async ValueTask DisposeAsync()
    {
        if (_items is not null)
        {
            await _items.DisposeAsync().AsTask().WaitAsync(Limit);
        }

        _stop.Dispose();
    }
}
