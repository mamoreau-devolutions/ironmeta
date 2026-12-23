using System.Text.RegularExpressions;
using Devolutions.IronMeta.Security;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;
using Devolutions.IronPosh.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronPosh.Tests.Server;

/// <summary>A client that wants the streams compressed, as Windows' does. Ours does not, so its messages are changed.</summary>
public partial class CompressedShellTests
{
    [GeneratedRegex("(<rsp:Stream[^>]*>)([^<]+)")]
    private static partial Regex Stream();

    [Fact]
    public async Task Streams_are_compressed_when_the_client_asks_for_it()
    {
        var service = new CompressingClient(ShellCompression.Name, ShellCompression.Wrap);
        await using var server = new TestShellServer(service);
        var host = new Exercise.Host();
        await using var pool = await RunspacePool.OpenAsync(
            new WinRmShellTransport(server.Options()), new() { MaxRunspaces = 3, Host = host });
        await Exercise.CheckAsync(pool, host);
        Assert.Contains("<rsp:CompressionMode>XpressCompression<", service.Created, StringComparison.Ordinal);
        Assert.Empty(server.Failures);
    }

    /// <summary>Windows' client reads the parts of the answer in this order, and wants the address that it used.</summary>
    [Fact]
    public async Task Answer_has_what_the_client_of_Windows_wants()
    {
        var service = new CompressingClient(null, data => data.ToArray());
        await using var server = new TestShellServer(service);
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()));
        Assert.Matches("<s:Body><x:ResourceCreated .*<a:Address>http[^<]*/wsman.*</x:ResourceCreated><rsp:Shell>", service.Created);
        Assert.Contains("<rsp:CompressionMode>NoCompression<", service.Created, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_compression_is_refused()
    {
        await using var server = new TestShellServer(new CompressingClient("zip", ShellCompression.Wrap));
        var error = await Assert.ThrowsAsync<WinRmFaultException>(
            () => RunspacePool.OpenAsync(new WinRmShellTransport(server.Options())));
        Assert.Contains("zip", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Data_that_is_not_compressed_right_is_refused()
    {
        await using var server = new TestShellServer(new CompressingClient(ShellCompression.Name, data => data[..3].ToArray()));
        await using var pool = await RunspacePool.OpenAsync(new WinRmShellTransport(server.Options()));
        var error = await Assert.ThrowsAnyAsync<PowerShellException>(() => pool.InvokeAsync(Exercise.Command("sum"), [1, 2]));
        Assert.Contains("compressed data is not valid", error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Changes what our client sends, and what it gets.</summary>
    private sealed class CompressingClient(string? compression, Func<ReadOnlySpan<byte>, byte[]> compress) : IWinRmService, IAsyncDisposable
    {
        private readonly WinRmShellService _service = new(() => new SimulatedPowerShell(Exercise.RunAsync));

        public string Created { get; private set; } = "";

        public IWinRmSession OpenSession(ClientIdentity identity) => new Session(this, _service.OpenSession(identity));

        public ValueTask DisposeAsync() => _service.DisposeAsync();

        private sealed class Session(CompressingClient client, IWinRmSession inner) : IWinRmSession
        {
            public async Task<string> RespondAsync(string envelope, CancellationToken cancellationToken)
            {
                var isCreate = envelope.Contains("transfer/Create<", StringComparison.Ordinal);
                if (client.IsCompressed)
                {
                    envelope = isCreate
                        ? envelope.Replace("</s:Header>", client.Header, StringComparison.Ordinal)
                        : client.Change(envelope, data => client.Compress(data));
                }

                var answer = await inner.RespondAsync(envelope, cancellationToken);
                if (isCreate)
                {
                    client.Created = answer;
                }

                return client.IsCompressed ? client.Change(answer, data => ShellCompression.Unwrap(data)) : answer;
            }

            public ValueTask DisposeAsync() => inner.DisposeAsync();
        }

        private bool IsCompressed => compression is not null;

        private string Header =>
            $"<rsp:CompressionType xmlns:rsp=\"{Shell.Namespace}\" s:mustUnderstand=\"true\">{compression}</rsp:CompressionType></s:Header>";

        private byte[] Compress(byte[] data) => compress(data);

        private string Change(string envelope, Func<byte[], byte[]> change) => Stream().Replace(
            envelope, m => m.Groups[1].Value + Convert.ToBase64String(change(Convert.FromBase64String(m.Groups[2].Value))));
    }
}
