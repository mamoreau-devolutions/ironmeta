using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>SMB 3.1.1 compression ([MS-SMB2] 2.2.42, 3.1.4.4, 3.1.5.3), as seen on the wire.</summary>
public abstract class CompressedTrafficTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : CompressedTrafficTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        public static TheoryData<CompressionAlgorithm, bool> Algorithms => new()
        {
            { CompressionAlgorithm.Lz77, true },
            { CompressionAlgorithm.Lz77Huffman, true },
            { CompressionAlgorithm.Lznt1, true },
            { CompressionAlgorithm.Lz4, true },
            { CompressionAlgorithm.Lz77, false },
            { CompressionAlgorithm.Lz77Huffman, false },
            { CompressionAlgorithm.Lznt1, false },
            { CompressionAlgorithm.Lz4, false },
        };

        [Theory]
        [MemberData(nameof(Algorithms))]
        public async Task EveryAlgorithmChainedAndUnchained(CompressionAlgorithm algorithm, bool chained)
        {
            await using var server = LocalServer.Start(customize: options => options with
            {
                Compression = CompressionContext.Supported with { Chained = chained },
            });
            var wire = new Wire();
            var tree = await server.ConnectTreeAsync(o => o with
            {
                Connector = wire.Connector,
                Compression = [algorithm, CompressionAlgorithm.PatternV1],
                CompressData = true,
            });
            var negotiated = Assert.IsType<CompressionContext>(tree.Session.Client.ConnectionInfo.Compression);
            Assert.Equal(chained, negotiated.Chained);
            Assert.Equal(algorithm, negotiated.Algorithms[0]);
            Assert.True(tree.CompressesData, "the client asked for it");
            await ExerciseAsync(tree, Compressible(300_000));
            Assert.True(wire.CompressedRequests > 0);
            Assert.True(wire.CompressedResponses > 0);
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : CompressedTrafficTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    private static ServerSetup Compressing { get; } = new() { Shares = [new(TestServer.Share) { Compress = true }] };

    [SkippableFact]
    public async Task SharesThatAskForItCompressReadsAndWrites()
    {
        await using var server = await StartAsync(Compressing);
        var wire = new Wire();
        var tree = await server.ConnectTreeAsync(o => o with { Connector = wire.Connector });
        var negotiated = Assert.IsType<CompressionContext>(tree.Session.Client.ConnectionInfo.Compression);
        Assert.True(negotiated.Chained);
        Assert.Equal(CompressionAlgorithms.Supported, negotiated.Algorithms);
        Assert.True(tree.CompressesData);
        var data = Compressible(3 << 20);
        await ExerciseAsync(tree, data);
        Same(data, await File.ReadAllBytesAsync(server.PathOf("file.bin")));
        Assert.True(wire.CompressedRequests > 0);
        Assert.True(wire.CompressedResponses > 0);
        Assert.InRange(wire.RequestBytes, 0, data.Length / 4);
        Assert.InRange(wire.ResponseBytes, 0, data.Length / 4);

        // Data that does not compress goes as it is.
        await ExerciseAsync(tree, TestData.Pattern(1 << 20, 5));
    }

    [SkippableFact]
    public async Task PatternV1AloneCompressesRuns()
    {
        await using var server = await StartAsync(Compressing);
        var wire = new Wire();
        var tree = await server.ConnectTreeAsync(
            o => o with { Connector = wire.Connector, Compression = [CompressionAlgorithm.PatternV1] });
        await ExerciseAsync(tree, new byte[1 << 20]);
        Assert.True(wire.CompressedRequests > 0);
        Assert.InRange(wire.RequestBytes, 0, 10_000);
    }

    // Compressed, then encrypted: the wire shows only encrypted frames, and few bytes.
    [SkippableFact]
    public async Task CompressionInsideEncryption()
    {
        await using var server = await StartAsync(Compressing);
        var wire = new Wire();
        var tree = await server.ConnectTreeAsync(
            o => o with { Connector = wire.Connector, Encryption = EncryptionMode.Required });
        Assert.True(tree.IsEncrypted);
        var data = Compressible(2 << 20);
        await ExerciseAsync(tree, data);
        Assert.Equal((0, 0), (wire.CompressedRequests, wire.CompressedResponses));
        Assert.InRange(wire.RequestBytes, 0, data.Length / 4);
        Assert.InRange(wire.ResponseBytes, 0, data.Length / 4);
    }

    [SkippableFact]
    public async Task NoCompressionUnlessBothSidesWantIt()
    {
        await using var compressing = await StartAsync(Compressing);
        await PlainAsync(compressing, o => o with { Compression = [] });
        await PlainAsync(compressing, o => o.WithDialectRange(Dialect.Smb202, Dialect.Smb302));
        await using var plain = await StartAsync(new() { Compression = false });
        await PlainAsync(plain, o => o with { CompressData = true });

        static async Task PlainAsync(TestServer server, Func<SmbClientOptions, SmbClientOptions> customize)
        {
            var wire = new Wire();
            var tree = await server.ConnectTreeAsync(o => customize(o) with { Connector = wire.Connector });
            Assert.Null(tree.Session.Client.ConnectionInfo.Compression);
            Assert.False(tree.CompressesData);
            await ExerciseAsync(tree, Compressible(500_000));
            Assert.Equal((0, 0), (wire.CompressedRequests, wire.CompressedResponses));
        }
    }

    /// <summary>Text that compresses well, then a run that Pattern_V1 picks up.</summary>
    private static byte[] Compressible(int length) => [.. TestData.Words(length / 2, 5), .. new byte[length / 2]];

    private static async Task ExerciseAsync(SmbTree tree, byte[] data)
    {
        await tree.WriteAllBytesAsync("file.bin", data);
        Same(data, await tree.ReadAllBytesAsync("file.bin"));
    }

    /// <summary>Counts what crosses the connections of a client.</summary>
    private sealed class Wire
    {
        private int _compressedRequests;
        private int _compressedResponses;
        private int _requestBytes;
        private int _responseBytes;

        public Wire() => Connector = new RelayConnector
        {
            OnRequest = frame =>
            {
                Count(frame, ref _compressedRequests, ref _requestBytes);
                return true;
            },
            OnResponse = frame =>
            {
                Count(frame, ref _compressedResponses, ref _responseBytes);
                return frame;
            },
        };

        public RelayConnector Connector { get; }

        public int CompressedRequests => Volatile.Read(ref _compressedRequests);

        public int CompressedResponses => Volatile.Read(ref _compressedResponses);

        public int RequestBytes => Volatile.Read(ref _requestBytes);

        public int ResponseBytes => Volatile.Read(ref _responseBytes);

        private static void Count(byte[] frame, ref int compressed, ref int bytes)
        {
            Interlocked.Add(ref bytes, frame.Length);
            if (FrameKinds.Detect(frame) == FrameKind.Compressed)
            {
                Interlocked.Increment(ref compressed);
            }
        }
    }
}
