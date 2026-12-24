using System.Collections.Concurrent;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

/// <summary>The end of a client while it works, and what its options do over each transport.</summary>
public partial class WmiQueryClientTests
{
    private static readonly Failing Unreachable = new(new SocketException((int)SocketError.ConnectionRefused));

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task TheContextOfTheOptionsGoesOverBoth(WmiTransport transport)
    {
        var contexts = new ConcurrentQueue<string>();
        var repository = CreateRepository();
        repository.OnMethod(Namespace, "Win32_Process", "Create", call =>
        {
            contexts.Enqueue(string.Join(',', call.Context.Select(c => $"{c.Name}={c.Value}")));
            return [("ReturnValue", Value.Text("0"))];
        });
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var options = transport == WmiTransport.WinRm ? winRm.Client() : winRm.Client() with { Connector = Unreachable };
        await using var client = await WmiQueryClient.ConnectAsync(
            options, dcom.Client with { Context = new WbemContext().Set("Of", new ContextValue.Bstr("options")) });
        Assert.Equal(transport, client.Transport);
        await client.InvokeAsync("Win32_Process", "Create");
        await client.WithContext(new WbemContext().Set("Of", new ContextValue.Bstr("call"))).InvokeAsync("Win32_Process", "Create");
        await client.WithContext(null).InvokeAsync("Win32_Process", "Create");
        Assert.Equal(["Of=options", "Of=call", ""], contexts);
    }

    /// <summary>A client that ends while it logs in to another namespace leaves no login, and nobody waits any more.</summary>
    [Fact]
    public async Task DisposingEndsTheLogins()
    {
        await using var dcom = new DcomHost();
        var gate = new Gate(dcom);
        var winRm = new IronWmi.WinRm.WinRmOptions { ServerName = "testserver", Credential = DcomHost.Account, Connector = Unreachable };
        var client = await WmiQueryClient.ConnectAsync(winRm, dcom.Client with { Connector = gate });
        gate.IsClosed = true;
        var first = client.QueryAsync("SELECT * FROM Win32_Tpm", "root\\cimv2\\security").CountAsync().AsTask();
        await gate.Reached.Task.WaitAsync(TimeSpan.FromSeconds(30));
        var second = client.QueryAsync("SELECT * FROM Win32_Tpm", "root\\cimv2\\security").CountAsync().AsTask();
        await client.DisposeAsync();
        gate.Open.TrySetResult();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => first.WaitAsync(TimeSpan.FromSeconds(30)));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => second.WaitAsync(TimeSpan.FromSeconds(30)));
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => await client.QueryAsync("SELECT * FROM Win32_Process").CountAsync());
        Assert.All(gate.Streams, s => Assert.True(s.IsDisposed));
    }

    /// <summary>Holds the connections back, whatever becomes of the client.</summary>
    private sealed class Gate(IStreamConnector connector) : IStreamConnector
    {
        public bool IsClosed { get; set; }

        public TaskCompletionSource Reached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Open { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ConcurrentQueue<Watched> Streams { get; } = [];

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            if (IsClosed)
            {
                Reached.TrySetResult();
                await Open.Task;
            }

            var connected = await connector.ConnectAsync(host, port, CancellationToken.None);
            var stream = new Watched(connected.Stream);
            Streams.Enqueue(stream);
            return new ConnectedStream(stream);
        }
    }

    private sealed class Watched(Stream inner) : Stream
    {
        public bool IsDisposed { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.WriteAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            IsDisposed = true;
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
