using System.Collections.Concurrent;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;
using Devolutions.IronSmb.Server;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The pipes that an application adds to the server, and the shares it describes.</summary>
public class PipeRequestTests
{
    /// <summary>A pipe that a task serves answers later, as one that asks another server would.</summary>
    [Fact]
    public async Task AsyncPipesAnswerLater()
    {
        using var ready = new SemaphoreSlim(0);
        var ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = StartWith("slow", AsyncPipe.Create(async (end, _) =>
        {
            await foreach (var request in end.Incoming.ReadAllAsync(CancellationToken.None))
            {
                await ready.WaitAsync(CancellationToken.None);
                end.Send([.. request.Reverse()]);
            }

            ended.SetResult();
        }));
        var (ipc, pipe) = await OpenAsync(server, "slow");
        await AnswersAsync(pipe.TransceiveAsync("abc"u8.ToArray(), 4096), "cba"u8.ToArray());
        await pipe.WriteAsync(0, "xyz"u8.ToArray());
        await AnswersAsync(pipe.ReadBlockAsync(0, 4096), "zyx"u8.ToArray());
        await pipe.CloseAsync();
        await ended.Task.WaitAsync(TestServer.Patience);

        async Task AnswersAsync(Task<ReadOnlyMemory<byte>> waiting, byte[] expected)
        {
            await ipc.Session.Client.EchoAsync();
            Assert.False(waiting.IsCompleted);
            ready.Release();
            Assert.Equal(expected, (await waiting.WaitAsync(TestServer.Patience)).ToArray());
        }
    }

    /// <summary>A new message does not go to a read that came after one that waits.</summary>
    [Fact]
    public async Task ReadsAreAnsweredInOrder()
    {
        var pipe = new QuietPipe();
        await using var server = StartWith("quiet", () => pipe);
        var (ipc, file) = await OpenAsync(server, "quiet");
        var first = file.ReadBlockAsync(0, 100);
        await ipc.Session.Client.EchoAsync();
        Assert.False(first.IsCompleted);
        pipe.Messages.Enqueue("one"u8.ToArray());
        using var source = new CancellationTokenSource();
        var second = file.ReadBlockAsync(0, 100, source.Token);
        Assert.Equal("one"u8.ToArray(), (await first.WaitAsync(TestServer.Patience)).ToArray());
        await ipc.Session.Client.EchoAsync();
        Assert.False(second.IsCompleted);
        await source.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);
    }

    [Fact]
    public async Task SharesAreListedWithTheirRemarks()
    {
        await using var server = LocalServer.Start(customize: options => options with
        {
            Shares =
            [
                .. options.Shares,
                new SmbShare("public", options.Shares[0].Path) { Remark = "For everyone" },
            ],
        });
        foreach (var dialect in Dialects.All)
        {
            var session = await server.AuthenticateAsync(o => o.WithDialectRange(dialect, dialect));
            Assert.Equal(
                [
                    new ShareInfo1("data", ShareTypes.DiskTree, ""),
                    new ShareInfo1("IPC$", ShareTypes.Ipc | ShareTypes.Special, "Remote IPC"),
                    new ShareInfo1("public", ShareTypes.DiskTree, "For everyone"),
                ],
                (await session.ListSharesAsync()).OrderBy(share => share.Name, StringComparer.OrdinalIgnoreCase));
        }
    }

    /// <summary>About 40 KiB, so about ten RPC fragments.</summary>
    [Fact]
    public async Task ManySharesTakeSeveralFragments()
    {
        await using var server = LocalServer.Start(customize: options => options with
        {
            Shares =
            [
                .. Enumerable.Range(0, 300).Select(i => new SmbShare($"share-{i:D3}", options.Shares[0].Path)
                {
                    Remark = $"remark number {i} {new string('x', 40)}",
                }),
            ],
        });
        var session = await server.AuthenticateAsync(o => o with { Encryption = EncryptionMode.Required });
        var shares = await session.ListSharesAsync();
        Assert.Equal(301, shares.Count);
        var last = Assert.Single(shares, share => share.Name == "share-299");
        Assert.StartsWith("remark number 299 x", last.Remark, StringComparison.Ordinal);
    }

    private static LocalServer StartWith(string name, Func<IPipeHandler> pipe) => LocalServer.Start(
        customize: options => options with { Pipes = new Dictionary<string, Func<IPipeHandler>> { [name] = pipe } });

    private static async Task<(SmbTree Ipc, SmbFile Pipe)> OpenAsync(TestServer server, string name)
    {
        var ipc = await server.ConnectTreeAsync(share: "IPC$");
        return (ipc, await ipc.OpenAsync(name, SmbOpenOptions.Pipe));
    }

    /// <summary>A pipe whose messages the test puts there, without telling the connection.</summary>
    private sealed class QuietPipe : IPipeHandler
    {
        public ConcurrentQueue<byte[]> Messages { get; } = new();

        public void Write(ReadOnlySpan<byte> data)
        {
        }

        public byte[]? NextMessage() => Messages.TryDequeue(out var message) ? message : null;
    }
}
