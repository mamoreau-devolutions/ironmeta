using System.Collections.Concurrent;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronMeta.Core;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>
/// A request that the server reads only after the client lost its connection, asked for the answer over another one, had it, and
/// went on: it must not run again.
/// </summary>
public partial class LateRequestTests
{
    [GeneratedRegex("OperationID[^>]*mustUnderstand=\"true\"")]
    private static partial Regex Repeated();

    /// <param name="action">What the late request does.</param>
    /// <param name="forgets">
    /// Whether the server does no more than the specification asks, as that of Windows: it forgets a request with the next one on
    /// its connection. Then it is for the client not to send one there.
    /// </param>
    [Theory]
    [InlineData("Send", false)]
    [InlineData("Receive", false)]
    [InlineData("Command", false)]
    [InlineData("Send", true)]
    [InlineData("Receive", true)]
    public async Task Late_request_does_not_run_again(string action, bool forgets)
    {
        var runs = new ConcurrentDictionary<string, int>();
        var isOpen = false;
        var late = new LateRequest(
            r => Volatile.Read(ref isOpen) && r.Contains($"windows/shell/{action}<", StringComparison.Ordinal),
            r => Repeated().IsMatch(r),
            forgets);
        await using var server = new TestShellServer(() => new SimulatedPowerShell(async (pipeline, cancellationToken) =>
        {
            runs.AddOrUpdate(pipeline.Text, 1, (_, n) => n + 1);
            if (pipeline.Text != "count")
            {
                await Exercise.RunAsync(pipeline, cancellationToken);
                return;
            }

            for (var i = 0; i < 40; i++)
            {
                await pipeline.WriteAsync(i);
                await Task.Delay(25, cancellationToken);
            }
        }))
        {
            RobustConnections = true,
            OnConnect = late.Connect,
        };
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options(1) with { RobustConnections = true }));
        Volatile.Write(ref isOpen, true);
        if (action == "Send")
        {
            await using var running = await pool.StartAsync(Exercise.Command("sum"), true);
            for (var i = 1; i <= 8; i++)
            {
                await running.WriteInputAsync(i);
            }

            await running.CompleteInputAsync();
            Assert.Equal(36, Assert.IsType<OutputRecord>(Assert.Single(await running.ReadAllAsync().ToListAsync())).Value.AsInt32());
        }

        var output = (await pool.InvokeAsync(Exercise.Command("count"))).Output;
        Assert.Equal(Enumerable.Range(0, 40).Cast<int?>(), output.Select(o => o.AsInt32()));
        Assert.True(late.IsDelivered);
        Assert.Equal(1, runs["count"]);
    }
}

/// <summary>Loses the connection of the first request it chooses, and gives that request to the server later.</summary>
/// <param name="isLate">Chooses the request.</param>
/// <param name="isRepeated">Whether a later request is the same again, not another one.</param>
/// <param name="forgets">
/// Whether the server no longer knows the late request if another one came over the connection that had its repetition: it then
/// gets it with another number.
/// </param>
internal sealed partial class LateRequest(Func<string, bool> isLate, Func<string, bool> isRepeated, bool forgets)
{
    [GeneratedRegex("(?<=OperationID[^>]*>uuid:)[0-9A-Fa-f-]{36}")]
    private static partial Regex Number();

    private readonly object _gate = new();
    private (Stream Stream, byte[] Request)? _held;
    private bool _wasHeld;
    private int _next;
    private Stream? _last;
    private bool _isForgotten;

    public bool IsDelivered { get; private set; }

    public string Answer { get; private set; } = "";

    public ConnectedStream Connect(ConnectedStream connected) => connected with { Stream = new Connection(connected.Stream, this) };

    private bool Hold(Stream stream, ReadOnlyMemory<byte> request, string text)
    {
        lock (_gate)
        {
            if (_wasHeld || !isLate(text))
            {
                return false;
            }

            _wasHeld = true;
            _held = (stream, request.ToArray());
            return true;
        }
    }

    /// <summary>With the second request after the answer, the server knows that the client has it.</summary>
    private async Task DeliverAsync(Stream stream, string text)
    {
        (Stream Stream, byte[] Request) held;
        lock (_gate)
        {
            if (_held is not { } waiting)
            {
                return;
            }

            if (isRepeated(text))
            {
                _last = stream;
                return;
            }

            _isForgotten |= stream == _last;
            if (++_next < 2)
            {
                return;
            }

            (held, _held) = (waiting, null);
        }

        if (forgets && _isForgotten)
        {
            var request = Encoding.UTF8.GetString(held.Request);
            Assert.Matches(Number(), request);
            held.Request = Encoding.UTF8.GetBytes(Number().Replace(request, Guid.NewGuid().ToString("D")));
        }

        await held.Stream.WriteAsync(held.Request);
        using var limit = new CancellationTokenSource(1000);
        try
        {
            var answer = new byte[8192];
            Answer = Encoding.UTF8.GetString(answer, 0, await held.Stream.ReadAsync(answer, limit.Token));
        }
        catch (OperationCanceledException)
        {
        }

        held.Stream.Dispose();
        IsDelivered = true;
    }

    private sealed class Connection(Stream inner, LateRequest late) : Stream
    {
        private readonly TaskCompletionSource _cut = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_cut.Task.IsCompleted)
            {
                return 0;
            }

            // Its own room: what comes after the cut is not for the client.
            var own = new byte[buffer.Length];
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var reading = inner.ReadAsync(own, stop.Token).AsTask();
            if (await Task.WhenAny(reading, _cut.Task) != reading)
            {
                await stop.CancelAsync();
                await reading.ContinueWith(_ => { }, TaskScheduler.Default);
                return 0;
            }

            var count = await reading;
            own.AsSpan(0, count).CopyTo(buffer.Span);
            return count;
        }

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var text = Encoding.UTF8.GetString(buffer.Span);
            if (late.Hold(inner, buffer, text))
            {
                _cut.TrySetResult();
                return;
            }

            await late.DeliverAsync(inner, text);
            await inner.WriteAsync(buffer, cancellationToken);
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_cut.Task.IsCompleted)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
