using System.Diagnostics;
using System.IO.Pipelines;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.Tests.Server;
using Xunit;

namespace Devolutions.IronPosh.Automation.Tests;

using RunspacePool = System.Management.Automation.Runspaces.RunspacePool;

/// <summary>
/// A server that answers before PowerShell is ready for it. On its own: PowerShell traces nothing for one thread while it
/// does for another.
/// </summary>
[Collection(nameof(OpeningTests))]
[CollectionDefinition(nameof(OpeningTests), DisableParallelization = true)]
public class OpeningTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Holds up this thread once it has created the transport, before the session is ready for answers. PowerShell traces
    /// what it does there, before and after, and has no other way to tell of it.
    /// </summary>
    private sealed class Holdup : TraceListener
    {
        private readonly PSTraceSource _source;
        private readonly PSTraceSourceOptions _options;
        private readonly int _thread = Environment.CurrentManagedThreadId;

        public Holdup()
        {
            _source = (PSTraceSource)typeof(PowerShell).Assembly
                .GetType("System.Management.Automation.Remoting.ClientRemoteSessionDSHandlerStateMachine", throwOnError: true)!
                .GetField("s_trace", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
            _options = _source.Options;
            _source.Listeners.Add(this);
            _source.Options = PSTraceSourceOptions.All;
        }

        public bool IsDone { get; private set; }

        public override void Write(string? message)
        {
            if (!IsDone && Environment.CurrentManagedThreadId == _thread
                && message?.Contains("event = NegotiationSendCompleted", StringComparison.Ordinal) == true)
            {
                IsDone = true;
                Thread.Sleep(500);
            }
        }

        public override void WriteLine(string? message) => Write(message);

        protected override void Dispose(bool disposing)
        {
            _source.Options = _options;
            _source.Listeners.Remove(this);
            base.Dispose(disposing);
        }
    }

    /// <summary>Gives the first messages of the session in one block, as servers may.</summary>
    private sealed class Together(IPsrpTransport inner) : IPsrpTransport
    {
        private int _count = 3;

        public int MaxFragmentSize => inner.MaxFragmentSize;

        public bool ExpectsSessionData { get; set; }

        public Task OpenAsync(Guid poolId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            inner.OpenAsync(poolId, block, cancellationToken);

        public Task SendAsync(Guid pipelineId, PsrpStream stream, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            inner.SendAsync(pipelineId, stream, block, cancellationToken);

        public Task CreatePipelineAsync(Guid pipelineId, ReadOnlyMemory<byte> block, CancellationToken cancellationToken) =>
            inner.CreatePipelineAsync(pipelineId, block, cancellationToken);

        public Task SignalAsync(Guid pipelineId, CancellationToken cancellationToken) =>
            inner.SignalAsync(pipelineId, cancellationToken);

        public Task ClosePipelineAsync(Guid pipelineId, CancellationToken cancellationToken) =>
            inner.ClosePipelineAsync(pipelineId, cancellationToken);

        public Task CloseAsync(CancellationToken cancellationToken) => inner.CloseAsync(cancellationToken);

        public async ValueTask<PsrpBlock?> ReceiveAsync(CancellationToken cancellationToken)
        {
            if (_count == 0)
            {
                return await inner.ReceiveAsync(cancellationToken);
            }

            var all = new List<byte>();
            for (; _count > 0; _count--)
            {
                all.AddRange((await inner.ReceiveAsync(cancellationToken))!.Value.Data.ToArray());
            }

            return new PsrpBlock(Guid.Empty, all.ToArray());
        }

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    /// <summary>
    /// PowerShell handles the states of a session on the thread that opens it, and closes the session when a message
    /// overtakes them.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Answers_wait_until_PowerShell_is_ready(bool isTogether)
    {
        using var pool = RunspaceFactory.CreateRunspacePool(1, 2, new TransportConnectionInfo("here", () =>
        {
            var server = new SimulatedPowerShell(Exercise.RunAsync);
            return isTogether ? new Together(server) : server;
        }));
        Task opening;
        using (var holdup = new Holdup())
        {
            // This is held up until the server has answered.
            opening = pool.OpenAsync();
            Assert.True(holdup.IsDone);
        }

        await opening.WaitAsync(Limit);
        Assert.Equal("text", (await ServerTests.InvokeAsync(pool, p => p.AddCommand("echo").AddArgument("text")))[0].BaseObject);
        Assert.Equal(RunspacePoolState.Opened, pool.RunspacePoolStateInfo.State);
    }

    [Fact]
    public async Task Silent_server_does_not_open_a_session()
    {
        var info = new TransportConnectionInfo(
            "here", () => new OutOfProcessTransport(new Pipe().Reader.AsStream(), Stream.Null))
        { OpenTimeout = 1000 };
        using var pool = RunspaceFactory.CreateRunspacePool(1, 1, info);
        var e = await Assert.ThrowsAnyAsync<RuntimeException>(() => pool.OpenAsync().WaitAsync(TimeSpan.FromSeconds(20)));
        Assert.Contains("within 1000 milliseconds", e.ToString(), StringComparison.Ordinal);
    }
}
